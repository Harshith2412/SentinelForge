"""Integration: migrations, API operations, persistence, reporting. SQLite only (PostgreSQL not validated)."""
import json
import subprocess
import sys
from pathlib import Path

from sqlalchemy import create_engine, inspect

from sentinelforge import models  # noqa: F401 - registers all tables on Base.metadata
from sentinelforge.db import Base

BACKEND = Path(__file__).resolve().parents[2] / "backend"


def _alembic(tmp_path, *args):
    env = {"SF_VAR_DIR": str(tmp_path), "SF_DATABASE_URL": f"sqlite:///{tmp_path / 'm.db'}", "PATH": "/usr/bin:/bin"}
    return subprocess.run([sys.executable, "-m", "alembic", "-c", "alembic.ini", *args], cwd=BACKEND, env=env,
                          capture_output=True, text=True, timeout=120)


def test_migration_upgrade_matches_models_and_downgrades(tmp_path):
    assert _alembic(tmp_path, "upgrade", "head").returncode == 0
    eng = create_engine(f"sqlite:///{tmp_path / 'm.db'}")
    tables = set(inspect(eng).get_table_names()) - {"alembic_version"}
    eng.dispose()  # release the SQLite connection before running further migrations
    assert tables == set(Base.metadata.tables)
    chk = _alembic(tmp_path, "check")
    assert chk.returncode == 0, chk.stdout + chk.stderr  # no model/migration drift
    assert _alembic(tmp_path, "downgrade", "base").returncode == 0
    eng2 = create_engine(f"sqlite:///{tmp_path / 'm.db'}")
    left = set(inspect(eng2).get_table_names())
    eng2.dispose()
    assert left <= {"alembic_version"}


def test_health_ready_and_openapi(api):
    assert api.c.get("/health").json()["profile"] == "simulation"
    assert api.c.get("/ready").status_code == 200
    spec = api.c.get("/api/docs/openapi.json").json()
    assert "/api/v1/plans/{pid}/execute" in spec["paths"]


def test_asset_pagination_and_filters(api):
    r = api.req("GET", "/api/v1/assets?limit=5&offset=5").json()
    assert r["total"] == 24 and len(r["items"]) == 5 and r["items"][0]["id"] == "AST-0006"
    assert api.req("GET", "/api/v1/assets?unowned=true").json()["total"] == 1
    assert {a["zone"] for a in api.req("GET", "/api/v1/assets?zone=db").json()["items"]} == {"db"}
    assert api.req("GET", "/api/v1/assets?limit=0").status_code == 422


def test_assessment_counts_are_consistent(api):
    r = api.req("POST", "/api/v1/assess", json={}).json()
    st = r["counts"]["status"]
    assert sum(st.values()) == r["evaluations"]
    cov = r["counts"]["coverage"]
    assert cov["denominator"] == st["pass"] + st["fail"] + st["unknown"] + st["exception"]
    runs = api.req("GET", "/api/v1/runs").json()
    assert runs[0]["id"] == r["run_id"]


def test_finding_import_triage_and_risk_queue(api):
    r = api.req("POST", "/api/v1/findings/import", json={"format": "nuclei", "fixture": "nuclei-scan-1.jsonl"}).json()
    assert r["created"] == 3
    items = api.req("GET", "/api/v1/findings?source=nuclei").json()["items"]
    scores = [f["risk"]["score"] for f in items]
    assert scores == sorted(scores, reverse=True)
    t = api.req("PATCH", f"/api/v1/findings/{items[0]['id']}", "ana.eng", json={"owner": "e.vance", "status": "in_progress"})
    assert t.status_code == 200 and t.json()["owner"] == "e.vance"
    assert api.req("PATCH", f"/api/v1/findings/{items[0]['id']}", "ana.eng", json={"owner": "ghost"}).status_code == 422


def test_import_requires_exactly_one_source(api):
    assert api.req("POST", "/api/v1/findings/import", json={"format": "nuclei"}).status_code == 422
    bad = api.req("POST", "/api/v1/findings/import", json={"format": "openvas", "content": "<report><results>"})
    assert bad.status_code == 422


def test_inline_content_import(api):
    line = json.dumps({"template-id": "t1", "info": {"name": "n", "severity": "medium"}, "host": "10.66.20.22", "ip": "10.66.20.22"})
    r = api.req("POST", "/api/v1/findings/import", json={"format": "nuclei", "content": line}).json()
    assert r["created"] == 1 and r["assets"] == ["eng-git-01"]


def test_end_to_end_plan_job_evidence_via_api(api):
    p = api.plan_approved("WF-15", "asset:hr-app-01")
    j = api.execute(p["id"]).json()
    assert j["status"] == "succeeded" and j["result"]["evidence"].startswith("jobs/")
    detail = api.req("GET", f"/api/v1/jobs/{j['id']}").json()
    assert [s["name"] for s in detail["steps"]][0] == "precheck" and "verify" in [s["name"] for s in detail["steps"]]
    ev = api.req("GET", "/api/v1/evidence").json()
    assert ev["verification"]["mismatched"] == [] and any(e["path"] == j["result"]["evidence"] for e in ev["items"])


def test_worker_processes_queued_jobs(api):
    p = api.plan_approved("WF-11", "asset:eng-build-01", {"port": 6379})
    q = api.req("POST", f"/api/v1/plans/{p['id']}/execute", "olu.operator", headers={"Idempotency-Key": "w1"}).json()
    assert q["status"] == "queued"
    assert api.req("POST", "/api/v1/worker/run-once", "olu.operator").json()["processed"] == ["succeeded"]


def test_exception_lifecycle_via_api(api):
    e = api.req("POST", "/api/v1/exceptions", "ana.eng", json={"control_id": "END-04", "target_id": "asset:eng-build-01",
                "owner": "e.vance", "justification": "redis needed until sprint 4", "days": 5}).json()
    assert api.req("POST", f"/api/v1/exceptions/{e['id']}/approve", "ana.eng").status_code == 403
    assert api.req("POST", f"/api/v1/exceptions/{e['id']}/approve", "amara.approver").status_code == 200
    r = api.req("POST", "/api/v1/assess", json={"controls": ["END-04"], "targets": ["asset:eng-build-01"]}).json()
    assert r["counts"]["status"]["exception"] == 1
    assert api.req("POST", "/api/v1/exceptions", "ana.eng", json={"control_id": "END-04", "target_id": "asset:*",
                   "owner": "x", "justification": "too broad scope", "days": 5}).status_code == 422


def test_compliance_exports(api):
    api.req("POST", "/api/v1/assess", json={})
    j = api.req("GET", "/api/v1/reports/compliance", "audrey.auditor").json()
    assert len(j["rows"]) == 62 and "not an audit" in j["disclaimer"]
    csv = api.req("GET", "/api/v1/reports/compliance?format=csv", "audrey.auditor").text
    assert csv.splitlines()[0].startswith("control,title") and len(csv.splitlines()) == 63
    md = api.req("GET", "/api/v1/reports/summary", "audrey.auditor").text
    assert "Profile: **simulation**" in md


def test_backup_endpoint_live(api):
    r = api.req("POST", "/api/v1/backup/run", "olu.operator").json()
    assert r["archive_sha256"] and r["counts"]["asset"] == 24


def test_metrics_exposition(api):
    api.req("GET", "/api/v1/status")
    m = api.req("GET", "/metrics").text
    assert 'sf_http_requests_total{route="/api/v1/status",class="2xx"}' in m and 'sf_profile_info{profile="simulation"} 1' in m


def test_ui_served_and_unknown_files_refused(api):
    assert api.c.get("/ui/").status_code == 200 and api.c.get("/ui/app.js").status_code == 200
    assert api.c.get("/ui/../config.py").status_code == 404 and api.c.get("/ui/secret.txt").status_code == 404


def test_status_reports_classification(api):
    s = api.req("GET", "/api/v1/status").json()
    assert s["assets_by_classification"] == {"live_local": 2, "simulated": 22} and s["audit_chain"]["ok"]


def test_reports_use_latest_full_run_not_verification_recheck(api):
    full = api.req("POST", "/api/v1/assess", json={}).json()
    p = api.plan_approved("WF-11", "asset:eng-build-01", {"port": 6379})
    assert api.execute(p["id"]).json()["status"] == "succeeded"  # creates a partial verification run
    c = api.req("GET", "/api/v1/reports/compliance").json()
    s = api.req("GET", "/api/v1/status").json()
    assert c["run_id"] == full["run_id"] == s["last_assessment"]["run_id"]
    assert c["coverage"]["denominator"] > 300
