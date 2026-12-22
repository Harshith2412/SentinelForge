#!/usr/bin/env python3
"""Generate code-derived documentation so it cannot drift from the implementation:
control catalog, risk model, API reference + OpenAPI, integration guide, traceability CSV, status matrix,
and (from the latest evidence run) the vulnerability assessment and incident reports."""
from __future__ import annotations

import csv
import inspect
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from sentinelforge import risk  # noqa: E402
from sentinelforge.auth.rbac import PERMISSIONS  # noqa: E402
from sentinelforge.workflows.defs import WORKFLOWS  # noqa: E402

CAT = yaml.safe_load((ROOT / "security/controls/catalog.yaml").read_text())
MANIFEST = yaml.safe_load((ROOT / "integrations/manifest.yaml").read_text())["tools"]
RUN = ROOT / "evidence" / "runs" / (ROOT / "evidence/runs/LATEST").read_text().strip()


def matrix_ids():
    src = (ROOT / "backend/tests/test_controls_matrix.py").read_text()
    ids = {}
    for c in CAT["controls"]:
        cid = c["id"]
        if f'("{cid}",' in src:
            ids[cid] = [f"test_control_positive[{cid}]", f"test_control_negative[{cid}]"]
    ids.setdefault("INV-01", ["test_inv01_pos_neg"])
    ids.setdefault("INV-02", ["test_inv02_pos_neg"])
    db = (ROOT / "backend/tests/test_db_controls.py").read_text()
    for c in CAT["controls"]:
        key = c["id"].lower().replace("-", "")
        for line in db.splitlines():
            if line.startswith("def test_") and key in line:
                ids.setdefault(c["id"], []).append(line.split("(")[0][4:])
    return ids


def scenario_results():
    return {x["id"]: x for x in json.loads((RUN / "scenarios/results.json").read_text())}


def control_catalog(ids):
    L = ["# Control catalog", "", f"Catalog version {CAT['catalog_version']}. Source: `security/controls/catalog.yaml`. "
         "Evaluators: `backend/sentinelforge/controls/evaluators.py`. Mappings are author-assigned framework IDs, not a certified mapping.", "",
         "Statuses: pass, fail, unknown (missing or failed observation — never counted as pass), not_applicable, exception (failing but covered "
         "by an approved, scoped, unexpired exception).", "", "Parameters: `" + json.dumps(CAT["params"]) + "`", "",
         "| ID | Title | Severity | Targets | Evidence | Remediation | CSF 2.0 | SP 800-53 | Tests |", "|---|---|---|---|---|---|---|---|---|"]
    for c in CAT["controls"]:
        L.append(f"| {c['id']} | {c['title']} | {c['severity']} | {', '.join(c['targets'])}{' ' + json.dumps(c['applies']) if c.get('applies') else ''} | "
                 f"{c['evidence']} | {c.get('remediation') or 'manual'} | {' '.join(c['csf'])} | {' '.join(c['sp800_53'])} | {'<br>'.join(ids.get(c['id'], ['(evaluated in scenarios only)']))} |")
    (ROOT / "docs/security/control-catalog.md").write_text("\n".join(L) + "\n")


def risk_doc():
    ex = risk.compute(type("F", (), {"severity": "high", "cvss": 7.5, "epss": 0.42, "kev": True})(),
                      type("A", (), {"criticality": "high", "zone": "app"})())
    ex2 = risk.compute(type("F", (), {"severity": "medium", "cvss": None, "epss": None, "kev": None})(), None)
    (ROOT / "docs/security/risk-model.md").write_text(
        "# Risk model risk-v1\n\n```\n" + inspect.getdoc(risk) + "\n```\n\n## Worked examples (computed by the code)\n\n"
        f"High CVSS 7.5, KEV true, EPSS 0.42 (synthetic fixture) on a high-criticality app-zone asset:\n```\n{json.dumps(ex, indent=1)}\n```\n\n"
        f"Medium severity, no CVSS/EPSS/KEV, asset unknown:\n```\n{json.dumps(ex2, indent=1)}\n```\n\n"
        "Thresholds: P1 at 90 or above, P2 at 60 or above, P3 at 30 or above, otherwise P4. Limitations: the weights are lab assumptions and are not calibrated. "
        "EPSS/KEV in this repository come only from a labelled synthetic fixture. A score change is recorded as a new RiskAssessment row.\n")


def api_docs():
    from fastapi.testclient import TestClient

    import tempfile

    from sentinelforge.api.app import create_app
    from sentinelforge.config import Settings
    from sentinelforge.core import Platform
    with tempfile.TemporaryDirectory() as d:
        spec = TestClient(create_app(Platform(Settings(var_dir=Path(d))))).get("/api/docs/openapi.json").json()
    (ROOT / "docs/api/openapi.json").write_text(json.dumps(spec, indent=1))
    L = ["# API reference", "", "The machine-readable spec is `docs/api/openapi.json`, exported from the running app by `scripts/generate_docs.py`.", "",
         "## Authentication", "`Authorization: Bearer <RS256 JWT>`. The verifier checks iss, aud, signature, exp, iat and sub. In the simulation profile, tokens come from "
         "`POST /sim-idp/token {\"username\": ...}` (rate limited to 30 per minute per client). In other profiles they come from the configured OIDC provider.", "",
         "## Errors", "Errors return `{\"error\": <message>}`, or `{\"error\": \"validation failed\", \"details\": [...]}` with status 422. Unhandled errors return 500 with "
         "`{\"error\": \"internal error\", \"correlation_id\"}` and no stack traces. Every response carries `X-Correlation-ID` and `X-SentinelForge-Profile`.", "",
         "## Pagination", "List endpoints accept `limit` (bounded) and `offset` and return `total`.", "",
         "## Idempotency and workflow semantics", "`POST /api/v1/plans/{id}/execute` requires an `Idempotency-Key` header. Repeating the same key returns the same job with "
         "`duplicate_submission: true`. A different key for a plan that already has a job returns 409. Approval requires the exact `plan_hash`. "
         "Revising a plan (`PATCH`, with an optimistic `version`) creates a new hash and voids earlier approvals. `?wait=true` executes inline; "
         "otherwise `POST /api/v1/worker/run-once` processes the queue.", "",
         "## Permissions (server-side)", "| Permission | Roles |", "|---|---|"]
    L += [f"| {p} | {', '.join(sorted(r))} |" for p, r in PERMISSIONS.items()]
    L += ["", "Service identities additionally need the `events:write` scope claim. Department scope filters list results and "
          "returns 404 for out-of-scope objects.", "", "## Endpoints", "| Method | Path | Summary |", "|---|---|---|"]
    for path, ops in sorted(spec["paths"].items()):
        for m, op in ops.items():
            L.append(f"| {m.upper()} | `{path}` | {op.get('summary', '')} |")
    L += ["", "## Examples", "```bash",
          "TOKEN=$(curl -s -X POST localhost:8080/sim-idp/token -H 'content-type: application/json' -d '{\"username\":\"olu.operator\"}' | jq -r .access_token)",
          "curl -s -X POST localhost:8080/api/v1/plans -H \"authorization: Bearer $TOKEN\" -H 'content-type: application/json' \\",
          "     -d '{\"workflow\":\"WF-11\",\"target\":\"asset:eng-build-01\",\"params\":{\"port\":6379}}'",
          "curl -s -X POST 'localhost:8080/api/v1/plans/1/execute?wait=true' -H \"authorization: Bearer $TOKEN\" -H 'Idempotency-Key: 7c1e'", "```"]
    (ROOT / "docs/api/README.md").write_text("\n".join(L) + "\n")
    return spec


def integration_guide():
    L = ["# Integration guide", "", "Statuses: live-verified (executed here), fixture-tested (CONTRACT_TESTED against fixtures or test doubles), "
         "simulated, deployable-not-run (config written but not executed), alternative (replaced by another tool, with justification), deferred.", ""]
    for t in MANIFEST:
        L += [f"## {t['name']} — {t['status']} ({t['classification']})", "", f"- Capability: {t['capability']}; profile: {t['profile']}",
              f"- Adapter: {t['adapter'] or 'none'}", f"- Version observed: {t['version'] or 'not run'}; license: {t['license']}",
              f"- Upstream: {t['upstream'] or 'n/a'}", f"- Notes and limitations: {t['notes'] or '—'}"]
        if t["commands"]:
            L.append("- Commands: " + "; ".join(f"`{c}`" for c in t["commands"]))
        L.append("")
    L += ["## Adapter contract (all integrations)", "",
          "- Transport: file or report import over the authenticated API, HTTPS (OIDC JWKS), or loopback HTTP (demo app).",
          "- Validation: schema-checked input, a size cap, inventory scope checks, and DTD-forbidden XML.",
          "- Timeouts: 5 s for connectors. Retries are bounded at 3 and must be idempotent.",
          "- Evidence: the raw report digest and a normalized result are stored with SHA-256. Secret-like fields are redacted.",
          "- Cleanup: imports are read-only toward the source system. No integration writes back to external tools."]
    (ROOT / "docs/integration-guide.md").write_text("\n".join(L) + "\n")


def traceability(ids, scn):
    rows = [("requirement", "description", "code_path", "test_ids", "evidence", "profile", "status", "notes")]
    R = rows.append
    R(("REQ-ASSET-20", "20+ assets with classification", "backend/sentinelforge/providers/simulator.py", "test_status_reports_classification", "inventory/assets.json", "simulation", "met", "24 assets: 22 simulated, 2 live_local"))
    for c in CAT["controls"]:
        R((f"REQ-CTL-{c['id']}", c["title"], "backend/sentinelforge/controls/evaluators.py", ";".join(ids.get(c["id"], [])),
           "assessment/pre.json;assessment/post.json", "simulation", "met" if ids.get(c["id"]) else "met (scenario only)", ""))
    for w in WORKFLOWS.values():
        R((f"REQ-{w.id}", w.title, "backend/sentinelforge/workflows/defs.py", f"test_workflow_executes_and_verifies[{w.id}]" if w.id not in ("WF-08", "WF-16", "WF-17") else
           {"WF-08": "test_wf08_release_requires_healthy_agent", "WF-16": "test_wf16_closes_only_after_proof_of_fix", "WF-17": "S26"}[w.id],
           "remediation/jobs-summary.json", "simulation", "met", f"reversible={w.reversible}"))
    for sid, x in scn.items():
        R((f"REQ-SCN-{sid}", x["title"], "backend/sentinelforge/scenarios.py", f"test_scenario[{sid}]", "scenarios/results.json",
           "simulation", "met" if x["result"] == "PASS" else "failed", x["classification"]))
    for t in MANIFEST:
        R((f"REQ-INT-{t['name']}", t["capability"], t["adapter"] or "", "", "integration-manifest.yaml", t["profile"],
           {"live-verified": "met (live)", "fixture-tested": "partial (contract only)", "simulated": "partial (simulated)"}.get(t["status"], "not met"), t["status"]))
    for rid, desc, code, test, status in [
        ("REQ-SEC-OIDC", "OIDC verification iss/aud/sig/exp", "auth/tokens.py", "test_token_rejections;test_oidc_keycloak_style_realm_roles_contract", "met (contract for Keycloak)"),
        ("REQ-SEC-RBAC", "Server-side RBAC and dept scope", "auth/rbac.py;api/app.py", "test_rbac_matrix;test_cross_department_object_access_is_404", "met"),
        ("REQ-SEC-AUDIT", "Tamper-evident audit", "audit.py", "test_audit_chain_verifies_and_detects_tamper", "met (tamper-evident, not immutable)"),
        ("REQ-SEC-SSRF", "Target scope / SSRF", "scope.py", "test_scope_url_blocks_metadata_and_unlisted_loopback;S30", "met"),
        ("REQ-DB-PG", "PostgreSQL validation", "compose.yaml", "", "not met (PostgreSQL unavailable)"),
        ("REQ-UI-SCREENSHOT", "Screenshots of running UI", "backend/sentinelforge/ui", "test_ui_served_and_unknown_files_refused", "not met (no browser)"),
        ("REQ-CLOUD", "Cloud-ready templates", "infrastructure/opentofu", "", "partial (written; tofu validate not run)"),
    ]:
        R((rid, desc, code, test, "", "simulation", status, ""))
    with (ROOT / "docs/traceability.csv").open("w", newline="") as fh:
        csv.writer(fh).writerows(rows)
    return rows


def status_matrix(rows, scn):
    L = ["# Status matrix", "", f"Generated from the code and from evidence run `{RUN.name}`. The full per-item list is in `docs/traceability.csv` ({len(rows) - 1} rows).", ""]
    counts = {}
    for r in rows[1:]:
        counts[r[6]] = counts.get(r[6], 0) + 1
    L += ["| Acceptance status | Items |", "|---|---|", *[f"| {k} | {v} |" for k, v in sorted(counts.items())], "",
          "## Items not met or partial", "", "| Requirement | Status | Notes |", "|---|---|---|"]
    L += [f"| {r[0]} | {r[6]} | {r[7]} |" for r in rows[1:] if not r[6].startswith("met")]
    L += ["", "## Scenarios", "", "| ID | Result | Class |", "|---|---|---|", *[f"| {k} {v['title']} | {v['result']} | {v['classification']} |" for k, v in scn.items()]]
    (ROOT / "docs/STATUS_MATRIX.md").write_text("\n".join(L) + "\n")


def run_reports(scn):
    fs = json.loads((RUN / "findings/all.json").read_text())["items"]
    scanner = [f for f in fs if f["source"] in ("nuclei", "openvas")]
    L = ["# Vulnerability assessment report (lab, fixture-based)", "", f"Evidence run: `{RUN.name}`. Profile: simulation.", "",
         "## Scope and method", "Scope: the fictional SentinelForge lab inventory (10.66.0.0/16 plus two loopback live assets). The method was to import hand-written "
         "Nuclei JSONL and Greenbone-format XML fixtures; **no scanner was executed** and no host was probed over a network. Out-of-inventory records were rejected. "
         "Findings were deduplicated across tools by CVE and scored with risk-v1. EPSS/KEV values come from a labelled SYNTHETIC fixture.", "",
         "## Findings", "| ID | Title | Asset | Severity | CVSS | EPSS | KEV | Priority (score) | Status | Verification |", "|---|---|---|---|---|---|---|---|---|---|"]
    for f in scanner:
        r = f["risk"] or {}
        L.append(f"| {f['id']} | {f['title']} | {f['asset']} | {f['severity']} | {f['cvss'] if f['cvss'] is not None else 'unknown'} | "
                 f"{f['epss'] if f['epss'] is not None else 'unknown'} | {f['kev'] if f['kev'] is not None else 'unknown'} | {r.get('priority')} ({r.get('score')}) | {f['status']} | {f['verification_ref'] or '—'} |")
    L += ["", "## Business risk and recommendations",
          "- Outdated OpenSSL on Finance application hosts (fin-app-01) puts customer-facing Finance services at risk. Remediated by WF-10. Closure needs a fix check "
          "observing an OpenSSL version at or above baseline (proof-of-fix).",
          "- Unauthenticated Redis on eng-build-01: data exposure and possible code execution on the build server. The listener was closed by WF-11. Until a rescan "
          "confirms it, the finding stays open (no rescan fixture asserts the fix).",
          "", "## Limitations", "Fixture-based contract testing only. Results describe the parser and workflow behaviour, not the security of any real system."]
    (ROOT / "reports/vulnerability-assessment.md").write_text("\n".join(L) + "\n")
    inc = json.loads((RUN / "incidents.json").read_text())["items"]
    L = ["# Incident reports (lab exercises)", "", f"Evidence run: `{RUN.name}`. These are injected or seeded lab exercises, not real incidents. Timestamps are on the simulated clock.", ""]
    for i in inc:
        L += [f"## Incident #{i['id']}: {i['title']}", f"Type {i['type']}, severity {i['severity']}, status {i['status']}, runbook `{i['runbook']}`.", "",
              "| Time | Actor | Event | Detail |", "|---|---|---|---|"]
        L += [f"| {t['at']} | {t['actor']} | {t['event']} | {json.dumps(t.get('detail') or t.get('note'))[:160]} |" for t in i["timeline"]]
        L.append("")
    L += ["## Scenario-based incident exercises (each in an isolated environment)", ""]
    for sid in ("S29", "S33", "S34", "S35"):
        x = scn[sid]
        L += [f"### {sid}: {x['title']} — {x['result']}", f"Expected: {x['expected']}", "",
              "Observed: `" + json.dumps({k: v for k, v in x["observed"].items() if k != "checks"}, default=str)[:600] + "`", "",
              "Checks: " + "; ".join(f"{c['check']} = {'ok' if c['ok'] else 'FAILED'}" for c in x["observed"]["checks"]), ""]
    L += ["## Lessons learned", "- Verification by an independent control (not by the step that made the change) caught the injected post-condition failure in S29.",
          "- WF-13 originally lacked a consumer-version postcondition. A test found that an injected fault could leave the secret and its consumers on different versions "
          "while SEC-02/SEC-03 still passed. A postcondition was added (see CHANGELOG)."]
    (ROOT / "reports/incident-reports.md").write_text("\n".join(L) + "\n")


if __name__ == "__main__":
    ids = matrix_ids()
    scn = scenario_results()
    control_catalog(ids)
    risk_doc()
    api_docs()
    integration_guide()
    rows = traceability(ids, scn)
    status_matrix(rows, scn)
    run_reports(scn)
    print(f"docs generated; traceability rows={len(rows) - 1}")
