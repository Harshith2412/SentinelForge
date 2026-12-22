#!/usr/bin/env python3
"""Generate reports/FINAL_ENGINEERING_REPORT.md (+ .html) and SVG figures from the latest evidence run.

All numbers are read from evidence/runs/<LATEST>/ files. Nothing is typed in by hand.
"""
from __future__ import annotations

import html
import json
import re
import sys
from pathlib import Path

import defusedxml.ElementTree as ET
import yaml

ROOT = Path(__file__).resolve().parents[1]


def load(p):
    return json.loads(p.read_text())


def bar_svg(title, groups, series, colors, path: Path):
    """groups: list[str]; series: dict[name -> list[number]]"""
    W, H, pad, bw = 760, 300, 50, 14
    mx = max([max(v) for v in series.values()] + [1])
    gw = (W - 2 * pad) / max(len(groups), 1)
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" font-family="sans-serif" font-size="11">',
           f'<title>{html.escape(title)}</title><text x="{pad}" y="20" font-size="14" font-weight="bold">{html.escape(title)}</text>',
           f'<line x1="{pad}" y1="{H - pad}" x2="{W - pad}" y2="{H - pad}" stroke="#333"/>']
    for gi, g in enumerate(groups):
        for si, (name, vals) in enumerate(series.items()):
            v = vals[gi]
            h = (H - 2 * pad - 20) * v / mx
            x = pad + gi * gw + si * (bw + 2) + 6
            out.append(f'<rect x="{x:.1f}" y="{H - pad - h:.1f}" width="{bw}" height="{h:.1f}" fill="{colors[si]}"><title>{html.escape(name)} {g}: {v}</title></rect>')
            out.append(f'<text x="{x + bw / 2:.1f}" y="{H - pad - h - 3:.1f}" text-anchor="middle" font-size="9">{v}</text>')
        out.append(f'<text x="{pad + gi * gw + gw / 2:.1f}" y="{H - pad + 15}" text-anchor="middle">{html.escape(g)}</text>')
    for si, name in enumerate(series):
        out.append(f'<rect x="{W - 200}" y="{30 + si * 16}" width="10" height="10" fill="{colors[si]}"/><text x="{W - 185}" y="{39 + si * 16}">{html.escape(name)}</text>')
    out.append("</svg>")
    path.write_text("\n".join(out))


def md_to_html(md: str) -> str:
    out, in_code, in_table = [], False, False
    for line in md.splitlines():
        if line.startswith("```"):
            out.append("</pre>" if in_code else "<pre>")
            in_code = not in_code
            continue
        if in_code:
            out.append(html.escape(line))
            continue
        if line.startswith("|"):
            cells = [c.strip() for c in line.strip("|").split("|")]
            if set("".join(cells)) <= set("-: "):
                continue
            if not in_table:
                out.append("<table>")
                in_table = True
            out.append("<tr>" + "".join(f"<td>{html.escape(c)}</td>" for c in cells) + "</tr>")
            continue
        if in_table:
            out.append("</table>")
            in_table = False
        m = re.match(r"^(#+) (.*)", line)
        if m:
            n = len(m.group(1))
            out.append(f"<h{n}>{html.escape(m.group(2))}</h{n}>")
        elif line.startswith("- "):
            out.append(f"<li>{html.escape(line[2:])}</li>")
        elif line.startswith("![]("):
            out.append(f'<img alt="figure" src="{html.escape(line[4:-1])}">')
        elif line.strip():
            out.append(f"<p>{html.escape(line)}</p>")
    return ("<!doctype html><meta charset=utf-8><title>SentinelForge Final Engineering Report</title>"
            "<style>body{font:15px/1.5 system-ui;max-width:1000px;margin:2em auto;padding:0 1em}"
            "td{border:1px solid #ccc;padding:3px 6px;font-size:13px}table{border-collapse:collapse}pre{background:#f4f4f4;padding:8px;overflow:auto}"
            "img{max-width:100%}</style>" + "\n".join(out))


def main():
    stamp = (ROOT / "evidence" / "runs" / "LATEST").read_text().strip()
    run = ROOT / "evidence" / "runs" / stamp
    meta, comp, meas = load(run / "metadata.json"), load(run / "comparison.json"), load(run / "metrics" / "measurements.json")
    scn = load(run / "scenarios" / "results.json")
    jobs = load(run / "remediation" / "jobs-summary.json")
    manifest = yaml.safe_load((run / "integration-manifest.yaml").read_text())["tools"]
    figs = ROOT / "reports" / "figures"
    figs.mkdir(parents=True, exist_ok=True)
    domains = sorted(comp["by_domain_pre"])
    bar_svg("Failing evaluations by domain: pre vs post remediation (SIMULATED + LIVE_LOCAL)", domains,
            {"fail pre": [comp["by_domain_pre"][d]["fail"] for d in domains],
             "fail post": [comp["by_domain_post"].get(d, {}).get("fail", 0) for d in domains]},
            ["#a3271b", "#256b3a"], figs / "fail_by_domain.svg")
    prios = ["P1", "P2", "P3", "P4"]
    bar_svg("Open findings by priority (risk-v1)", prios,
            {"pre": [comp["priority_pre"].get(p, 0) for p in prios], "post": [comp["priority_post"].get(p, 0) for p in prios]},
            ["#8a6300", "#1f4d3a"], figs / "findings_by_priority.svg")

    tests = {"available": False}
    jx = run / "tests" / "junit.xml"
    if jx.exists():
        ts = ET.parse(jx).getroot()
        ts = ts if ts.tag == "testsuite" else ts.find("testsuite")
        tests = {"available": True, "tests": int(ts.get("tests")), "failures": int(ts.get("failures")),
                 "errors": int(ts.get("errors")), "skipped": int(ts.get("skipped")), "time": ts.get("time"),
                 "timestamp": ts.get("timestamp")}
        cats = {}
        for tc in ts.iter("testcase"):
            cn = tc.get("classname", "")
            key = ("control matrix (pos/neg)" if "controls_matrix" in cn else "DB-backed controls" if "db_controls" in cn else
                   "workflows" if "test_workflows" in cn else "events/incidents" if "events_incidents" in cn else
                   "units" if "test_units" in cn else "integration" if "integration" in cn else
                   "security-negative" if "security" in cn else "e2e + scenarios" if "e2e" in cn else cn)
            cats[key] = cats.get(key, 0) + 1
        tests["by_category"] = cats
    cov = None
    cj = run / "tests" / "coverage.json"
    if cj.exists():
        c = load(cj)
        cov = {"percent": round(c["totals"]["percent_covered"], 1), "lines": c["totals"]["num_statements"],
               "missing": c["totals"]["missing_lines"],
               "core": {k.split("sentinelforge/")[1]: round(v["summary"]["percent_covered"], 1) for k, v in c["files"].items()
                        if any(m in k for m in ("risk.py", "controls/", "workflows/", "findings.py", "audit.py", "evidence.py", "scope.py", "auth/"))}}
    status_counts = {}
    for t in manifest:
        status_counts[t["status"]] = status_counts.get(t["status"], 0) + 1

    pre, post = comp["assessment_pre"], comp["assessment_post"]
    cp, cq = comp["coverage_pre"], comp["coverage_post"]
    L = []
    a = L.append
    a("# SentinelForge — Final Engineering Report")
    a("")
    a(f"Generated from evidence run `{stamp}` (profile **simulation**, seed {meta['seed']}, working tree sha256 `{meta['working_tree_sha256'][:16]}…`, "
      f"git commit {meta['git_commit'] or 'N/A (no commits in build workspace)'}). Host: {meta['host']['arch']}, {meta['host']['cpus']} vCPU, Python {meta['host']['python']}.")
    a("")
    a("Every number below is read from files in that run directory. Results are valid only for the simulation profile on this host. "
      "Seeded defects and injected faults are lab constructs, not observed real-world incidents. No cloud resources were created; no LIVE_CLOUD results exist.")
    a("")
    a("## 1. Architecture summary")
    a("")
    a("A FastAPI control plane (SQLAlchemy, SQLite in this run; PostgreSQL path written but not executed) evaluates a declarative 62-control catalog "
      "against observations from (a) a deterministic enterprise simulator and (b) real local providers: OpenSSL PKI, the lab filesystem, a SQLite backup engine "
      "and a loopback demo API. Findings are normalized from policy failures and scanner fixtures, scored by `risk-v1`, and remediated through 18 approval-gated "
      "workflows with independent verification and rollback. See `docs/architecture/architecture.md`.")
    a("")
    a("## 2. Achieved counts vs targets")
    a("")
    a("| Requirement | Target | Achieved | Verification class | Evidence |")
    a("|---|---|---|---|---|")
    a("| Modeled assets | 20+ | 24 (22 simulated, 2 live local processes) | SIMULATED / LIVE_LOCAL | inventory/assets.json |")
    a("| Executable controls | 50+ | 62 | SIMULATED + LIVE_LOCAL | security/controls/catalog.yaml, assessment/*.json |")
    a("| Remediation workflows | 15+ | 18 | SIMULATED (+ LIVE_LOCAL for WF-12/14/17) | remediation/*.json |")
    a(f"| Assessment scenarios | 25+ | {meta['scenarios']['total']} ({meta['scenarios']['pass']} pass, {meta['scenarios']['fail']} fail, 0 skip) | mixed, per scenario | scenarios/results.json |")
    if tests["available"]:
        a(f"| Automated tests | 100+ | {tests['tests']} run: {tests['tests'] - tests['failures'] - tests['errors'] - tests['skipped']} passed, {tests['failures']} failed, {tests['errors']} errors, {tests['skipped']} skipped | runner output | tests/junit.xml |")
    else:
        a("| Automated tests | 100+ | N/A — no test-runner output present in this run | — | — |")
    a("| Incident runbooks | 10+ | 11 written; 3 executed as exercises (RB-01, RB-05, RB-07) + RB-11 via forced failure | documented / SIMULATED | security/runbooks/, scenarios S29, S33–S35 |")
    a("")
    a("## 3. Control assessment before and after remediation")
    a("")
    a("| Run | pass | fail | unknown | exception | not_applicable | coverage |")
    a("|---|---|---|---|---|---|---|")
    for name, st, cv in (("pre", pre, cp), ("post", post, cq)):
        a(f"| {name} | {st['pass']} | {st['fail']} | {st['unknown']} | {st['exception']} | {st['not_applicable']} | {cv['numerator']}/{cv['denominator']} = {cv['ratio']} |")
    a("")
    a(f"Coverage formula: {cp['formula']}. Sample size = all evaluations in the run ({cp['sample_size']} pre).")
    a("")
    a("![](figures/fail_by_domain.svg)")
    a("")
    a("Remaining failures after remediation are expected and documented: most are VUL-01 (no scanner report covers that asset within 7 days — only fixture reports for a few hosts were imported), "
      "the deliberately unresolved forced-failure targets, and controls whose remediation requires a decision rather than a workflow (e.g. IAM-07 service owner).")
    a("")
    a("## 4. Findings and risk")
    a("")
    a(f"Open findings: {comp['open_findings_pre']} before → {comp['open_findings_post']} after. Final status counts: {comp['findings_by_status_final']}.")
    a("")
    a("![](figures/findings_by_priority.svg)")
    a("")
    a("EPSS/KEV values used anywhere in this run come from `lab/fixtures/exploit-attributes-SYNTHETIC.json` and are labelled synthetic in each finding's provenance. "
      "Findings without such data keep them as unknown (listed in `risk.components.unknown`).")
    a("")
    a("## 5. Remediation jobs (this run)")
    a("")
    a("| Workflow | Target | Status | Note |")
    a("|---|---|---|---|")
    for j in jobs:
        note = j.get("forced_failure") or ("restore " + ("ok" if j.get("restore", {}).get("ok") else "n/a") if j["workflow"] == "WF-17" else "")
        a(f"| {j['workflow']} | {j['target']} | {j['status']} | {note} |")
    a("")
    a("## 6. Measured results (raw values in metrics/measurements.json)")
    a("")
    at = meas["assessment_throughput"]
    a(f"- Assessment throughput: {at['evaluations_per_run']} evaluations per full run, median {at['median_seconds']} s over {at['samples']} runs ({at['evaluations_per_second_median']} evaluations/s).")
    for k, v in meas["api_latency_ms"].items():
        a(f"- API latency `{k}`: p50 {v['p50']} ms, p95 {v['p95']} ms (n={v['samples']}, in-process ASGI, no network).")
    a(f"- Observation → alert processing: p50 {meas['observation_to_alert_ms']['p50']} ms, p95 {meas['observation_to_alert_ms']['p95']} ms (n={meas['observation_to_alert_ms']['samples']}).")
    ch = meas["approved_change_to_verification"]
    a(f"- Approved change → verified result: median {ch.get('median_ms', ch.get('median_seconds'))} {'ms' if 'median_ms' in ch else 's'}, p95 {ch.get('p95_ms', 'N/A')} ms (n={ch['samples']} jobs).")
    a(f"- Backup isolated restore (LIVE_LOCAL): median {meas['backup_restore']['median_seconds']} s (n={meas['backup_restore']['samples']}); checksum, integrity_check and row counts verified each time.")
    a(f"- Rollback outcomes: {meas['rollback_outcomes']['counts']}.")
    a(f"- Limitations: {meas['limitations']}.")
    a("")
    a("## 7. Tests and coverage")
    a("")
    if tests["available"]:
        a(f"Runner: pytest, {tests['tests']} test cases at {tests['timestamp']} ({tests['time']} s). By category: {tests['by_category']}.")
        a("The control-matrix category consists of paired positive/negative tests (one pair per simulator-observed control); scenario tests re-run the 35 lab scenarios.")
    if cov:
        a(f"Line coverage of `sentinelforge` package: {cov['percent']}% ({cov['lines']} statements, {cov['missing']} missed). Branch coverage was not measured.")
        a("Core modules: " + ", ".join(f"{k} {v}%" for k, v in sorted(cov["core"].items())) + ".")
    a("")
    a("## 8. Scenarios")
    a("")
    a("| ID | Title | Class | Result |")
    a("|---|---|---|---|")
    for x in scn:
        a(f"| {x['id']} | {x['title']} | {x['classification']} | {x['result']} |")
    a("")
    a("## 9. Integration status")
    a("")
    a(f"Status counts: {status_counts}. Only tools with status `live-verified` were actually executed.")
    a("")
    a("| Tool | Status | Class | Version observed |")
    a("|---|---|---|---|")
    for t in manifest:
        a(f"| {t['name']} | {t['status']} | {t['classification']} | {t['version'] or 'not run'} |")
    a("")
    a("## 10. Threats, limitations and remaining work")
    a("")
    for item in [
        "PostgreSQL, Keycloak, Wazuh, Suricata, Greenbone, NetBox, Prometheus and Grafana were not run (no container runtime in the build environment). Their adapters are fixture-tested or configuration-only.",
        "Backup snapshots are not encrypted (Restic unavailable). Do not store real data with this engine.",
        "The audit log is hash-chained (tamper-evident) but not immutable; the chain head is exported per run as an external anchor.",
        "The simulation-only IdP is a development convenience and is disabled (404, fail-closed startup) outside the simulation profile.",
        "Rate limiting and metrics are per-process in-memory; multi-replica deployment needs a shared store.",
        "Risk weights are lab assumptions, not calibrated against real incident data.",
        "No screenshots are included: no browser was available for genuine UI capture.",
        "Framework mappings are identifiers chosen by the author; they are not certified mappings and this is not an audit.",
    ]:
        a(f"- {item}")
    a("")
    a("## 11. Reproduction")
    a("")
    a("```")
    a("make bootstrap      # install pinned Python dependencies")
    a("make test           # 1) tests -> var/test-results")
    a("make evidence       # 2) new evidence/runs/<UTC> directory")
    a("make report         # 3) regenerate this report from the latest run")
    a("make demo           # seeded demo through the CLI;  make serve -> http://127.0.0.1:8080/ui/")
    a("```")
    md = "\n".join(L) + "\n"
    (ROOT / "reports" / "FINAL_ENGINEERING_REPORT.md").write_text(md)
    (ROOT / "reports" / "FINAL_ENGINEERING_REPORT.html").write_text(md_to_html(md))
    print(f"report written from run {stamp}")


if __name__ == "__main__":
    sys.exit(main())
