"""Platform composition root: settings, database, providers, simulator state, inventory."""
from __future__ import annotations

import copy
import json
from pathlib import Path

from sqlalchemy import delete, select, update

from . import audit
from .auth.tokens import SimIdP, TokenVerifier, oidc_key_resolver
from .config import ROOT, Settings
from .db import Base, make_engine, make_sessionmaker
from .models import AccessGrant, Asset, Identity, Integration, SimState
from .providers import simulator
from .providers.backup import BackupEngine
from .providers.labfs import LabFS
from .providers.pki import LocalPKI
from .timeutil import iso, parse, utcnow


class ConflictError(Exception):
    pass


class Live:
    def __init__(self, settings: Settings):
        self.labfs = LabFS(settings.lab_fs)
        self.pki = LocalPKI(settings.var_dir / "pki")
        self.backup = BackupEngine(settings.var_dir / "backups")
        self.demo_probe = None  # set by providers.demoprobe.attach()


class Platform:
    def __init__(self, settings: Settings | None = None):
        self.settings = settings or Settings()
        self.engine = make_engine(self.settings.database_url)
        self.Session = make_sessionmaker(self.engine)
        self.live = Live(self.settings)
        from .controls.engine import load_catalog
        self.catalog = load_catalog()
        if self.settings.simulation:
            self.idp = SimIdP(self.settings.var_dir / "secrets", self.settings.sim_issuer, self.settings.oidc_audience)
            self.verifier = TokenVerifier(self.settings.sim_issuer, self.settings.oidc_audience,
                                          lambda _t: self.idp.public_key)
        else:
            self.idp = None
            if not (self.settings.oidc_issuer and self.settings.oidc_jwks_url):
                raise RuntimeError("non-simulation profiles require SF_OIDC_ISSUER and SF_OIDC_JWKS_URL (fail closed)")
            self.verifier = TokenVerifier(self.settings.oidc_issuer, self.settings.oidc_audience,
                                          oidc_key_resolver(self.settings.oidc_jwks_url, self.settings.connector_timeout_s))

    # ---------------- schema / state ----------------
    def create_schema(self):
        Base.metadata.create_all(self.engine)

    def state_row(self, db) -> SimState:
        row = db.get(SimState, 1)
        if row is None:
            raise RuntimeError("environment not seeded; run `make seed`")
        return row

    def state(self, db) -> dict:
        return copy.deepcopy(self.state_row(db).data)

    def save_state(self, db, data: dict, expected_version: int) -> int:
        res = db.execute(update(SimState).where(SimState.id == 1, SimState.version == expected_version)
                         .values(data=data, version=expected_version + 1, updated_at=utcnow()))
        if res.rowcount != 1:
            raise ConflictError("environment state changed concurrently")
        db.expire_all()
        return expected_version + 1

    def now(self, db):
        return parse(self.state_row(db).data["clock"])

    # ---------------- seeding ----------------
    def seed(self, db, seed: int | None = None, actor: str = "system") -> dict:
        seed = self.settings.seed if seed is None else seed
        st = simulator.build_seed_state(seed)
        row = db.get(SimState, 1)
        if row is None:
            db.add(SimState(id=1, version=1, seed=seed, data=st, updated_at=utcnow()))
        else:
            row.data, row.version, row.seed, row.updated_at = st, row.version + 1, seed, utcnow()
        db.flush()
        for model in (Asset, Identity, AccessGrant):
            db.execute(delete(model))
        now = parse(st["clock"])
        inv = import_inventory(db, discovery_records(st), "sim-discovery", now)
        sync_identities(db, st, now)
        self.live.labfs.seed()
        live_cert = None
        if self.live.pki.available:
            live_cert = self.live.pki.issue("demo-app", "demo-app.lab.internal", days=6)
        register_integrations(db, self)
        from .controls.engine import sync_controls
        sync_controls(db, self.catalog)
        audit.append(db, actor, "environment.seed", "sim_state", 1, {"seed": seed, "assets": inv})
        return {"seed": seed, "inventory": inv, "identities": len(st["identities"]),
                "live_certificate": bool(live_cert), "clock": st["clock"]}


# ---------------- inventory ----------------
def discovery_records(state: dict) -> list[dict]:
    return [{k: a[k] for k in ("external_id", "hostname", "ip", "department", "owner", "criticality", "zone",
                               "asset_type", "os", "os_version", "environment", "lifecycle", "classification")}
            for a in state["assets"].values()]


def netbox_to_records(payload: dict) -> list[dict]:
    """Map a NetBox /api/dcim/devices/ style payload (fixture) to inventory records."""
    out = []
    for d in payload.get("results", []):
        cf = d.get("custom_fields") or {}
        ip = ((d.get("primary_ip") or {}).get("address") or "").split("/")[0] or None
        out.append({"external_id": cf.get("sf_external_id"), "hostname": d["name"], "ip": ip,
                    "department": (d.get("tenant") or {}).get("name"), "owner": cf.get("owner"),
                    "criticality": cf.get("criticality"), "zone": cf.get("zone"),
                    "asset_type": (d.get("role") or {}).get("slug"), "os": (d.get("platform") or {}).get("name"),
                    "os_version": cf.get("os_version"), "environment": "lab",
                    "lifecycle": (d.get("status") or {}).get("value", "active").replace("active", "in_service"),
                    "classification": "simulated"})
    return out


REQUIRED = ("hostname", "department", "criticality", "zone", "asset_type")


def import_inventory(db, records: list[dict], source: str, now) -> dict:
    """Idempotent import. Match order: external_id, then hostname. NetBox is authoritative for
    ownership/criticality when it supplies them; discovery is authoritative for technical fields."""
    created = updated = merged = 0
    rejected = []
    seen_batch: dict[str, str] = {}
    for r in records:
        missing = [k for k in REQUIRED if not r.get(k)]
        if missing:
            rejected.append({"hostname": r.get("hostname"), "reason": f"missing {missing}"})
            continue
        key = r.get("external_id") or r["hostname"]
        if key in seen_batch:
            merged += 1
        a = None
        if r.get("external_id"):
            a = db.scalars(select(Asset).where(Asset.external_id == r["external_id"])).first()
        if a is None:
            a = db.scalars(select(Asset).where(Asset.hostname == r["hostname"])).first()
        if a is None:
            n = db.scalar(select(Asset.id).order_by(Asset.id.desc()).limit(1))
            nxt = int(n.split("-")[1]) + 1 if n else 1
            a = Asset(id=f"AST-{nxt:04d}", external_id=r.get("external_id") or f"EXT-{r['hostname'].upper()}",
                      hostname=r["hostname"], ip=r.get("ip"), department=r["department"], owner=r.get("owner"),
                      criticality=r["criticality"], zone=r["zone"], asset_type=r["asset_type"], os=r.get("os"),
                      os_version=r.get("os_version"), environment=r.get("environment", "lab"),
                      lifecycle=r.get("lifecycle", "in_service"), classification=r.get("classification", "simulated"),
                      sources=[source], first_seen=now, last_seen=now, version=1)
            db.add(a)
            db.flush()
            created += 1
        else:
            if key not in seen_batch:
                updated += 1
            if source == "netbox":
                a.owner = r.get("owner") or a.owner
                a.criticality = r.get("criticality") or a.criticality
            else:
                for k in ("ip", "os", "os_version", "zone", "asset_type", "lifecycle"):
                    if r.get(k):
                        setattr(a, k, r[k])
                if a.owner is None and r.get("owner"):
                    a.owner = r["owner"]
            a.last_seen = now
            if source not in a.sources:
                a.sources = a.sources + [source]
            a.version += 1
        seen_batch[key] = a.id
    db.flush()
    total = db.scalar(select(Asset.id).order_by(Asset.id.desc()).limit(1))
    return {"created": created, "updated": updated, "duplicates_merged": merged, "rejected": rejected,
            "source": source, "last_asset_id": total}


def sync_identities(db, state: dict, now) -> dict:
    db.execute(delete(Identity))
    db.execute(delete(AccessGrant))
    for u, i in state["identities"].items():
        db.add(Identity(username=u, department=i["department"], kind=i["kind"], enabled=i["enabled"],
                        owner=i.get("owner") or None, groups=i["groups"], last_login=parse(i.get("last_login")),
                        synced_at=now))
    for gid, g in state["grants"].items():
        db.add(AccessGrant(id=gid, username=g["username"], resource=g["resource"], privileged=g["privileged"],
                           approval_ref=g.get("approval_ref"), expires_at=parse(g.get("expires")), synced_at=now))
    db.flush()
    return {"identities": len(state["identities"]), "grants": len(state["grants"])}


def register_integrations(db, platform: Platform) -> None:
    manifest = load_manifest()
    for t in manifest["tools"]:
        row = db.get(Integration, t["name"])
        detail = {k: t.get(k) for k in ("status", "classification", "version", "adapter", "notes")}
        if row is None:
            db.add(Integration(name=t["name"], capability=t["capability"], status=t["status"], detail=detail,
                               last_checked=utcnow()))
        else:
            row.status, row.detail, row.last_checked = t["status"], detail, utcnow()
    db.flush()


def load_manifest() -> dict:
    import yaml
    return yaml.safe_load((ROOT / "integrations" / "manifest.yaml").read_text())


def load_fixture(name: str) -> bytes:
    p = (ROOT / "lab" / "fixtures" / name).resolve()
    if (ROOT / "lab" / "fixtures").resolve() not in p.parents:
        raise ValueError("fixture path escapes fixture directory")
    return p.read_bytes()


def load_json_fixture(name: str) -> dict:
    return json.loads(load_fixture(name))


__all__ = ["Platform", "ConflictError", "import_inventory", "netbox_to_records", "sync_identities", "iso", "Path"]
