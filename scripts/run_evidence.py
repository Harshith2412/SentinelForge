#!/usr/bin/env python3
"""Reproducible evaluation pipeline -> evidence/runs/<UTC timestamp>/

Everything written here is observed during this execution. Nothing is copied from earlier runs
except test-runner outputs (junit/coverage), which are copied with their own file timestamps and
labelled as such. Runtime state (DB, keys, vault) lives in a separate var/ directory and is NOT
copied; only redacted artifacts are.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform as pyplatform
import shutil
import statistics
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from fastapi.testclient import TestClient  # noqa: E402

from sentinelforge import evidence as evmod  # noqa: E402
from sentinelforge.api.app import create_app  # noqa: E402
from sentinelforge.config import Settings  # noqa: E402
from sentinelforge.core import Platform  # noqa: E402

COMMANDS: list[dict] = []


def tree_id() -> str:
    h = hashlib.sha256()
    for p in sorted(ROOT.rglob("*")):
        rel = p.relative_to(ROOT).as_posix()
        if p.is_file() and not rel.startswith(("var/", "evidence/runs/", ".git/")) and "__pycache__" not in rel \
                and not rel.endswith(".zip"):
            h.update(rel.encode() + b"\0" + hashlib.sha256(p.read_bytes()).digest())
    return h.hexdigest()


def git_id() -> str | None:
    r = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else None


class Runner:
    def __init__(self, var: Path, seed: int):
        self.platform = Platform(Settings(profile="simulation", var_dir=var, seed=seed))
        self.app = create_app(self.platform)
        self.c = TestClient(self.app)
        self.tok = {}

    def call(self, method, path, user="sf.admin", expect=(200, 201, 202), headers=None, **kw):
        if user not in self.tok:
            self.tok[user] = self.platform.idp.issue(user, ttl=3600)
        t0 = time.perf_counter()
        r = self.c.request(method, path, headers={"Authorization": f"Bearer {self.tok[user]}", **(headers or {})}, **kw)
        COMMANDS.append({"call": f"{method} {path}", "as": user, "http_status": r.status_code,
                         "expected": list(expect), "ok": r.status_code in expect,
                         "ms": round((time.perf_counter() - t0) * 1000, 2)})
        if r.status_code not in expect:
            raise RuntimeError(f"{method} {path} -> {r.status_code}: {r.text[:300]}")
        return r.json() if "json" in r.headers.get("content-type", "") else r.text

    def remediate(self, wf, target, params=None):
        p = self.call("POST", "/api/v1/plans", "olu.operator", json={"workflow": wf, "target": target, "params": params or {}})
        if p["status"] == "pending_approval":
            self.call("POST", f"/api/v1/plans/{p['id']}/approve", "amara.approver",
                      json={"decision": "approved", "plan_hash": p["plan_hash"], "comment": "evidence pipeline"})
        return p, self.call("POST", f"/api/v1/plans/{p['id']}/execute?wait=true", "olu.operator",
                            headers={"Idempotency-Key": uuid.uuid4().hex})


def dump(path: Path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(evmod.redact(obj), indent=2, sort_keys=True, default=str))


def pct(values, q):
    v = sorted(values)
    k = (len(v) - 1) * q
    lo, hi = int(k), min(int(k) + 1, len(v) - 1)
    return round(v[lo] + (v[hi] - v[lo]) * (k - lo), 3)


def main():
    seed = int(os.environ.get("SF_SEED", "1337"))
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run = ROOT / "evidence" / "runs" / stamp
    var = ROOT / "var" / f"evidence-run-{stamp}"
    run.mkdir(parents=True)
    t_start = time.time()
    r = Runner(var, seed)
    with r.platform.Session() as s:
        seeded = r.platform.seed(s)
        s.commit()

    meta = {"run_id": stamp, "started_utc": datetime.now(timezone.utc).isoformat(), "profile": "simulation",
            "database": "sqlite (PostgreSQL NOT exercised)", "seed": seed, "command": " ".join(sys.argv),
            "git_commit": git_id(), "working_tree_sha256": tree_id(),
            "host": {"arch": pyplatform.machine(), "system": pyplatform.platform(), "python": pyplatform.python_version(),
                     "cpus": os.cpu_count(), "timezone": time.strftime("%Z")},
            "tools": {"openssl": subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout.strip()},
            "seed_result": seeded,
            "classification_note": "Results are SIMULATED unless the record says LIVE_LOCAL/CONTRACT_TESTED. "
                                   "No LIVE_CLOUD results exist."}
    import importlib.metadata as md
    meta["python_packages"] = {p: md.version(p) for p in ("fastapi", "sqlalchemy", "pydantic", "pyjwt", "cryptography",
                                                          "httpx", "defusedxml", "pytest", "alembic", "uvicorn")}

    # ---- inventory + pre assessment
    dump(run / "inventory" / "assets.json", r.call("GET", "/api/v1/assets?limit=500"))
    dump(run / "inventory" / "identities.json", r.call("GET", "/api/v1/identities"))
    pre = r.call("POST", "/api/v1/assess", json={})
    dump(run / "assessment" / "pre.json", {"summary": pre, "evaluations": r.call("GET", f"/api/v1/evaluations?run_id={pre['run_id']}&limit=1000")})
    r.call("POST", "/api/v1/findings/import", "ana.eng", json={"format": "nuclei", "fixture": "nuclei-scan-1.jsonl",
                                                               "exploit_fixture": "exploit-attributes-SYNTHETIC.json"})
    r.call("POST", "/api/v1/findings/import", "ana.eng", json={"format": "openvas", "fixture": "openvas-report.xml"})
    r.call("POST", "/api/v1/findings/import", "ana.eng", json={"format": "suricata", "fixture": "suricata-eve.jsonl"})
    r.call("POST", "/api/v1/events/heartbeat-sweep")
    f_pre = r.call("GET", "/api/v1/findings?status=active&limit=1000")
    dump(run / "findings" / "pre.json", f_pre)

    # ---- canonical remediation demo + forced failures
    jobs = []
    plan_list = [("WF-01", "asset:ops-ws-01", {"owner": "t.nakamura"}), ("WF-02", "identity:tmp_contractor", {}),
                 ("WF-02", "identity:old_jdoe", {}), ("WF-03", "identity:eng_mallory", {"group": "domain-admins"}),
                 ("WF-03", "asset:it-ws-01", {"member": "eng_mallory"}), ("WF-05", "vpn:VPN-003", {}), ("WF-05", "vpn:VPN-002", {}),
                 ("WF-06", "env:network", {}), ("WF-09", "asset:eng-ws-02", {}), ("WF-10", "asset:fin-app-01", {"package": "openssl"}),
                 ("WF-11", "asset:eng-build-01", {"port": 6379}), ("WF-12", "asset:sf-labfs-live", {}),
                 ("WF-13", "secret:SEC-DBCRED", {}), ("WF-13", "secret:SEC-APIKEY", {}), ("WF-14", "cert:CERT-API", {}),
                 ("WF-14", "cert:LIVE-demo-app", {}), ("WF-15", "asset:hr-app-01", {})]
    for wf, tgt, prm in plan_list:
        p, j = r.remediate(wf, tgt, prm)
        jobs.append({"workflow": wf, "target": tgt, "plan": p["id"], "job": j["id"], "status": j["status"],
                     "attempts": j["attempts"], "evidence": j["result"].get("evidence")})
    # forced failures: post-condition failure -> rollback; rollback failure -> escalation
    r.call("POST", "/api/v1/sim/inject", json={"name": "add_listener", "args": {"asset": "ops-mon-01", "port": 6000}})
    r.call("POST", "/api/v1/sim/inject", json={"name": "config_drift", "args": {"asset": "fin-app-01", "version": "v9"}})
    for wf, tgt, prm in [("WF-11", "asset:ops-mon-01", {"port": 6000, "_inject": "postcondition_failure"}),
                         ("WF-15", "asset:fin-app-01", {"_inject": "postcondition_and_rollback_failure"})]:
        p, j = r.remediate(wf, tgt, prm)
        jobs.append({"workflow": wf, "target": tgt, "plan": p["id"], "job": j["id"], "status": j["status"],
                     "forced_failure": prm["_inject"], "rollback": j["rollback"], "evidence": j["result"].get("evidence")})
    # backup + isolated restore (live)
    r.call("POST", "/api/v1/backup/run", "olu.operator")
    p, j = r.remediate("WF-17", "env:backup")
    jobs.append({"workflow": "WF-17", "target": "env:backup", "plan": p["id"], "job": j["id"], "status": j["status"],
                 "restore": next(s for s in j["steps"] if s["name"] == "apply:1")["detail"].get("result")})
    p, j = r.remediate("WF-18", "env:findings")
    jobs.append({"workflow": "WF-18", "target": "env:findings", "plan": p["id"], "job": j["id"], "status": j["status"]})
    dump(run / "remediation" / "jobs-summary.json", jobs)
    dump(run / "remediation" / "jobs-detail.json", r.call("GET", "/api/v1/jobs?limit=500"))
    dump(run / "remediation" / "plans.json", r.call("GET", "/api/v1/plans?limit=500"))
    dump(run / "incidents.json", r.call("GET", "/api/v1/incidents"))

    post = r.call("POST", "/api/v1/assess", json={})
    dump(run / "assessment" / "post.json", {"summary": post, "evaluations": r.call("GET", f"/api/v1/evaluations?run_id={post['run_id']}&limit=1000")})
    f_post = r.call("GET", "/api/v1/findings?status=active&limit=1000")
    f_all = r.call("GET", "/api/v1/findings?limit=1000")
    dump(run / "findings" / "post.json", f_post)
    dump(run / "findings" / "all.json", f_all)

    def prio(items):
        out = {}
        for f in items:
            k = (f["risk"] or {}).get("priority", "unscored")
            out[k] = out.get(k, 0) + 1
        return dict(sorted(out.items()))
    comparison = {"assessment_pre": pre["counts"]["status"], "assessment_post": post["counts"]["status"],
                  "coverage_pre": pre["counts"]["coverage"], "coverage_post": post["counts"]["coverage"],
                  "by_domain_pre": pre["counts"]["by_domain"], "by_domain_post": post["counts"]["by_domain"],
                  "open_findings_pre": f_pre["total"], "open_findings_post": f_post["total"],
                  "priority_pre": prio(f_pre["items"]), "priority_post": prio(f_post["items"]),
                  "findings_by_status_final": {s: sum(1 for f in f_all["items"] if f["status"] == s)
                                               for s in ("open", "in_progress", "reopened", "risk_accepted", "closed")},
                  "note": "Pre/post reflect SIMULATED environment plus LIVE_LOCAL checks; seeded defects, not real incidents."}
    dump(run / "comparison.json", comparison)
    dump(run / "compliance.json", r.call("GET", "/api/v1/reports/compliance", "audrey.auditor"))
    (run / "compliance.csv").write_text(r.call("GET", "/api/v1/reports/compliance?format=csv", "audrey.auditor"))
    (run / "summary.md").write_text(r.call("GET", "/api/v1/reports/summary", "audrey.auditor"))
    audit = r.call("GET", "/api/v1/audit?limit=2000", "audrey.auditor")
    dump(run / "audit-chain.json", {"chain": audit["chain"], "entries": len(audit["items"]),
                                    "head_hash_anchor": audit["chain"].get("head")})
    dump(run / "alerts.json", r.call("GET", "/api/v1/alerts"))

    # ---- measurements
    meas = {"environment": meta["host"], "transport": "in-process ASGI (fastapi TestClient); no network stack",
            "limitations": "single small lab dataset, 1 vCPU sandbox, SQLite; not representative of production scale"}
    t = []
    for _ in range(5):
        t0 = time.perf_counter()
        a = r.call("POST", "/api/v1/assess", json={})
        t.append(time.perf_counter() - t0)
    meas["assessment_throughput"] = {"method": "full assessment (all 62 controls, all targets) via API, sequential",
                                     "samples": 5, "evaluations_per_run": a["evaluations"], "raw_seconds": [round(x, 4) for x in t],
                                     "median_seconds": round(statistics.median(t), 4),
                                     "evaluations_per_second_median": round(a["evaluations"] / statistics.median(t), 1)}
    for path in ("/api/v1/status", "/api/v1/assets?limit=50", "/api/v1/findings?status=active&limit=50"):
        lat = []
        for _ in range(50):
            t0 = time.perf_counter()
            r.c.get(path, headers={"Authorization": f"Bearer {r.tok['sf.admin']}"})
            lat.append((time.perf_counter() - t0) * 1000)
        meas.setdefault("api_latency_ms", {})[path] = {"samples": 50, "p50": pct(lat, .5), "p95": pct(lat, .95),
                                                       "max": round(max(lat), 3), "raw": [round(x, 3) for x in lat]}
    # observation -> alert (wall-clock processing) using service identity
    o2a = []
    for n in range(20):
        t0 = time.perf_counter()
        res = r.call("POST", "/api/v1/events", "svc.collector", expect=(202,), json={
            "event_id": f"meas-{n}", "source": "edr-sim", "category": "endpoint", "type": "heartbeat.missing", "severity": "high",
            "source_ts": "2026-12-01T12:00:00Z", "asset": f"meas-host-{n}"})
        o2a.append((time.perf_counter() - t0) * 1000)
        assert res["alerts"]
    meas["observation_to_alert_ms"] = {"method": "POST event -> response containing created alert id (ingest+rule+persist)",
                                       "samples": 20, "p50": pct(o2a, .5), "p95": pct(o2a, .95), "raw": [round(x, 3) for x in o2a]}
    jd = r.call("GET", "/api/v1/jobs?limit=500")["items"]
    dur = [j["result"]["elapsed_ms"] for j in jd if "elapsed_ms" in j.get("result", {})]
    meas["approved_change_to_verification"] = {"method": "perf_counter from execution start (after approval checks) to job record incl. apply, independent re-assessment, rollback if any, evidence",
                                               "unit": "ms", "samples": len(dur), "raw_ms": dur,
                                               "median_ms": statistics.median(dur) if dur else None,
                                               "p95_ms": pct(dur, .95) if dur else None}
    rest = []
    for _ in range(5):
        snap = r.call("POST", "/api/v1/backup/run", "olu.operator")
        dest = var / "measure-restore" / uuid.uuid4().hex
        res = r.platform.live.backup.restore(snap["id"], dest)
        assert res["ok"]
        rest.append(res["restore_seconds"])
    meas["backup_restore"] = {"classification": "LIVE_LOCAL", "method": "tar.gz SQLite snapshot -> isolated dir; checksum, integrity_check, row counts",
                              "samples": 5, "raw_seconds": rest, "median_seconds": statistics.median(rest)}
    meas["rollback_outcomes"] = {"forced_failures": [j for j in jobs if j.get("forced_failure")],
                                 "counts": {s: sum(1 for j in jd if j["status"] == s) for s in ("succeeded", "rolled_back", "needs_attention", "failed")}}
    meas["risk_and_findings_before_after"] = {k: comparison[k] for k in ("open_findings_pre", "open_findings_post", "priority_pre", "priority_post")}
    dump(run / "metrics" / "measurements.json", meas)
    (run / "metrics" / "prometheus.txt").write_text(r.call("GET", "/metrics"))

    # ---- scenarios (isolated environments)
    from sentinelforge.scenarios import run_all
    t0 = time.time()
    scn = run_all()
    dump(run / "scenarios" / "results.json", scn)
    scen_counts = {"pass": sum(1 for x in scn if x["result"] == "PASS"), "fail": sum(1 for x in scn if x["result"] == "FAIL"),
                   "skip": 0, "total": len(scn), "seconds": round(time.time() - t0, 1)}

    # ---- integrations, tests, evidence store
    shutil.copy(ROOT / "integrations" / "manifest.yaml", run / "integration-manifest.yaml")
    tr = ROOT / "var" / "test-results"
    tests = {"copied": False}
    if tr.exists():
        (run / "tests").mkdir(exist_ok=True)
        for f in tr.iterdir():
            shutil.copy2(f, run / "tests" / f.name)
        tests = {"copied": True, "source": "var/test-results (produced by `make test`)",
                 "files": {f.name: datetime.fromtimestamp(f.stat().st_mtime, timezone.utc).isoformat() for f in tr.iterdir()}}
    shutil.copytree(r.platform.settings.evidence_store, run / "evidence-store")

    # ---- safety: no secret material may leave var/
    secrets = evmod.known_secret_values(r.platform.settings)
    leaks = []
    for p in run.rglob("*"):
        if p.is_file():
            txt = p.read_text(errors="replace")
            if any(v in txt for v in secrets) or any(pt.search(txt) for pt in evmod.SECRET_PATTERNS[:2]):
                leaks.append(str(p.relative_to(run)))
    meta.update({"finished_utc": datetime.now(timezone.utc).isoformat(), "duration_s": round(time.time() - t_start, 1),
                 "scenarios": scen_counts, "tests": tests, "secret_leak_scan": {"files_flagged": leaks, "values_checked": len(secrets)},
                 "api_calls": len(COMMANDS), "api_calls_unexpected_status": sum(1 for c in COMMANDS if not c["ok"])})
    dump(run / "commands.json", COMMANDS)
    dump(run / "metadata.json", meta)
    lines = []
    for p in sorted(run.rglob("*")):
        if p.is_file() and p.name != "SHA256SUMS":
            lines.append(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(run).as_posix()}")
    (run / "SHA256SUMS").write_text("\n".join(lines) + "\n")
    latest = ROOT / "evidence" / "runs" / "LATEST"
    latest.write_text(stamp + "\n")
    r.c.close()
    shutil.rmtree(var, ignore_errors=True)
    print(json.dumps({"run_dir": str(run.relative_to(ROOT)), "scenarios": scen_counts, "leaks": leaks,
                      "jobs": [(j["workflow"], j["status"]) for j in jobs]}, indent=1))
    return 0 if not leaks and scen_counts["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
