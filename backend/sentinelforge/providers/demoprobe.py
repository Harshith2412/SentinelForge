"""Benign security probe of the live demo app (APP-01..05) + spool collector.

Only the loopback demo app is probed: the URL must resolve to 127.0.0.1 (scope.validate_url).
"""
from __future__ import annotations

import json
import os

import httpx

from ..events import EventIn, ingest
from ..scope import ScopeError, validate_url
from ..timeutil import utcnow


def collect_spool(platform, db, offset: int) -> tuple[int, list]:
    spool = platform.settings.var_dir / "spool" / "demo-app-events.jsonl"
    if not spool.exists():
        return 0, []
    results = []
    with spool.open() as fh:
        fh.seek(offset)
        for line in fh:
            try:
                results.append(ingest(db, EventIn(**json.loads(line)), utcnow(), "collector"))
            except (ValueError, TypeError) as e:
                results.append({"rejected": str(e)[:100]})
        end = fh.tell()
    return end, results


def attach(platform):
    url = os.getenv("SF_DEMO_APP_URL")

    def client():
        if url:
            validate_url(url, allow_loopback_ports={int(os.getenv("SF_DEMO_PORT", "8081"))})
            return httpx.Client(base_url=url, timeout=platform.settings.connector_timeout_s, follow_redirects=False), "tcp-loopback"
        from fastapi.testclient import TestClient

        from ..demoapp import create_demo_app
        return TestClient(create_demo_app(platform.verifier, platform.settings.var_dir / "spool" / "demo-app-events.jsonl")), "asgi-inprocess"

    def probe(ctx):
        if "demo_probe" in ctx.cache:
            return ctx.cache["demo_probe"]
        spool = platform.settings.var_dir / "spool" / "demo-app-events.jsonl"
        offset = spool.stat().st_size if spool.exists() else 0
        try:
            c, transport = client()
        except ScopeError:
            ctx.cache["demo_probe"] = None
            return None
        idp = platform.idp
        ev = {}
        try:
            with c:
                if c.get("/health").status_code != 200:
                    raise httpx.ConnectError("unhealthy")
                eng, fin, adm = idp.issue("ana.eng"), idp.issue("fin.analyst"), idp.issue("sf.admin")
                h = lambda t: {"Authorization": f"Bearer {t}"}  # noqa: E731
                r_none = c.get("/api/records/Engineering").status_code
                r_bad = c.get("/api/records/Engineering", headers=h(eng[:-4] + "AAAA")).status_code
                r_ok = c.get("/api/records/Engineering", headers=h(eng)).status_code
                r_cross = c.get("/api/records/Engineering", headers=h(fin)).status_code
                r_adm_no = c.get("/admin/config", headers=h(eng)).status_code
                r_adm_ok = c.get("/admin/config", headers=h(adm)).status_code
                r_inj = c.post("/api/records", headers=h(eng), json={"dept": "Engineering", "title": "x' OR 1=1;--", "amount": -1}).status_code
                r_good = c.post("/api/records", headers=h(eng), json={"dept": "Engineering", "title": "ok", "amount": 5}).status_code
        except (httpx.HTTPError, OSError):
            ctx.cache["demo_probe"] = None
            return None
        _, ingested = collect_spool(platform, ctx.db, offset)
        ok_ingest = [r for r in ingested if "event" in r]
        ev = {"auth_required": {"no_token": r_none, "tampered_token": r_bad, "valid_token": r_ok},
              "dept_isolation": {"cross_dept": r_cross, "own_dept": r_ok},
              "admin_requires_role": {"analyst": r_adm_no, "admin": r_adm_ok},
              "input_validation": {"malformed": r_inj, "valid": r_good},
              "event_forwarding": {"spooled_and_ingested": len(ok_ingest)}}
        res = {"transport": transport, "evidence": ev,
               "auth_required": r_none == 401 and r_bad == 401 and r_ok == 200,
               "dept_isolation": r_cross == 403 and r_ok == 200,
               "admin_requires_role": r_adm_no == 403 and r_adm_ok == 200,
               "input_validation": r_inj == 422 and r_good == 201,
               "event_forwarding": len(ok_ingest) >= 3}
        ctx.cache["demo_probe"] = res
        return res

    platform.live.demo_probe = probe
    return probe
