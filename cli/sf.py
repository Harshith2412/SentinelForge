#!/usr/bin/env python3
"""SentinelForge CLI. Every command goes through the HTTP API so server-side RBAC always applies.

Transport: --url http://127.0.0.1:8080 (running server) or --inproc (in-process ASGI app over the
local var/ directory; same API, same auth). Credentials: simulation IdP (--user) or SF_TOKEN (OIDC).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from pathlib import Path

import warnings

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
warnings.filterwarnings("ignore", message=".*httpx.*starlette.testclient.*")  # dependency deprecation; see BUILD_STATE


class Client:
    def __init__(self, args):
        self.user = args.user
        if args.inproc:
            from fastapi.testclient import TestClient

            from sentinelforge.api.app import create_app
            from sentinelforge.core import Platform
            self.platform = Platform()
            self.http = TestClient(create_app(self.platform))
        else:
            import httpx
            self.platform = None
            self.http = httpx.Client(base_url=args.url, timeout=60, follow_redirects=False)
        self.token = os.environ.get("SF_TOKEN")

    def headers(self):
        if not self.token:
            r = self.http.post("/sim-idp/token", json={"username": self.user})
            if r.status_code != 200:
                die(f"login failed for {self.user}: {r.status_code} {r.text}")
            self.token = r.json()["access_token"]
        return {"Authorization": f"Bearer {self.token}"}

    def call(self, method, path, **kw):
        hdr = {**self.headers(), **kw.pop("headers", {})}
        r = self.http.request(method, path, headers=hdr, **kw)
        try:
            body = r.json()
        except ValueError:
            body = r.text
        if r.status_code >= 400:
            die(f"{method} {path} -> {r.status_code}: {body}", code=2 if r.status_code in (401, 403) else 1)
        return body


def die(msg, code=1):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(code)


def out(obj, args):
    if isinstance(obj, str):
        print(obj)
    else:
        print(json.dumps(obj, indent=2 if not args.compact else None, default=str))


def main(argv=None):
    ap = argparse.ArgumentParser(prog="sf", description=__doc__.splitlines()[0])
    ap.add_argument("--url", default=os.environ.get("SF_URL", "http://127.0.0.1:8080"))
    ap.add_argument("--inproc", action="store_true", help="use in-process app over local var/ (no server needed)")
    ap.add_argument("--user", default=os.environ.get("SF_USER", "sf.admin"), help="simulation IdP user")
    ap.add_argument("--compact", action="store_true")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="platform overview")
    s = sub.add_parser("seed", help="reset simulated environment (admin, simulation only)")
    s.add_argument("--seed", type=int)
    i = sub.add_parser("import", help="import inventory or scanner report")
    i.add_argument("kind", choices=["sim-discovery", "netbox", "nuclei", "openvas", "suricata"])
    i.add_argument("--fixture")
    i.add_argument("--file", help="local report file (nuclei/openvas/suricata)")
    i.add_argument("--exploit-fixture")
    a = sub.add_parser("assess", help="run control assessment")
    a.add_argument("--control", action="append")
    a.add_argument("--target", action="append")
    f = sub.add_parser("findings", help="list prioritised findings")
    f.add_argument("--status", default="active")
    f.add_argument("--limit", type=int, default=20)
    p = sub.add_parser("preview", help="create remediation plan and print dry run")
    p.add_argument("workflow")
    p.add_argument("target")
    p.add_argument("--params", default="{}")
    p.add_argument("--finding", type=int)
    ap_ = sub.add_parser("approve", help="approve the exact plan hash you reviewed")
    ap_.add_argument("plan", type=int)
    ap_.add_argument("--hash", required=True)
    ap_.add_argument("--reject", action="store_true")
    e = sub.add_parser("execute", help="submit approved plan (idempotent)")
    e.add_argument("plan", type=int)
    e.add_argument("--key", default=None)
    e.add_argument("--no-wait", action="store_true")
    v = sub.add_parser("verify", help="re-evaluate a control target independently")
    v.add_argument("control")
    v.add_argument("target")
    r = sub.add_parser("rollback", help="roll back a succeeded reversible job")
    r.add_argument("job", type=int)
    sub.add_parser("worker", help="process queued jobs once")
    sub.add_parser("backup", help="create live backup snapshot")
    sc = sub.add_parser("scenarios", help="run lab scenarios (in-process, isolated environments)")
    sc.add_argument("--only", action="append")
    sub.add_parser("evidence", help="list evidence and verify hashes")
    rp = sub.add_parser("report", help="summary or compliance report")
    rp.add_argument("--format", choices=["md", "json", "csv"], default="md")
    args = ap.parse_args(argv)

    if args.cmd == "scenarios":
        from sentinelforge.scenarios import run_all
        res = run_all(only=args.only)
        for x in res:
            print(f"{x['id']} {x['result']:4} {x['title']}")
        print(f"{sum(x['result'] == 'PASS' for x in res)}/{len(res)} passed")
        return 0 if all(x["result"] == "PASS" for x in res) else 1

    c = Client(args)
    if args.cmd == "status":
        out(c.call("GET", "/api/v1/status"), args)
    elif args.cmd == "seed":
        out(c.call("POST", "/api/v1/sim/seed" + (f"?seed={args.seed}" if args.seed is not None else "")), args)
    elif args.cmd == "import":
        if args.kind in ("sim-discovery", "netbox"):
            body = {"source": args.kind}
            if args.fixture:
                body["fixture"] = args.fixture
            out(c.call("POST", "/api/v1/inventory/import", json=body), args)
        else:
            body = {"format": args.kind}
            if args.file:
                body["content"] = Path(args.file).read_text()
            else:
                body["fixture"] = args.fixture or {"nuclei": "nuclei-scan-1.jsonl", "openvas": "openvas-report.xml",
                                                   "suricata": "suricata-eve.jsonl"}[args.kind]
            if args.exploit_fixture:
                body["exploit_fixture"] = args.exploit_fixture
            out(c.call("POST", "/api/v1/findings/import", json=body), args)
    elif args.cmd == "assess":
        r = c.call("POST", "/api/v1/assess", json={k: v for k, v in (("controls", args.control), ("targets", args.target)) if v})
        out({"run_id": r["run_id"], "status": r["counts"]["status"], "coverage": r["counts"]["coverage"],
             "evidence": r["evidence"]}, args)
    elif args.cmd == "findings":
        r = c.call("GET", f"/api/v1/findings?status={args.status}&limit={args.limit}")
        for x in r["items"]:
            rk = x["risk"] or {}
            print(f"#{x['id']:<4} {rk.get('priority', '-'):3} {rk.get('score', '-'):>5}  {x['status']:<11} {x['asset'] or '-':<28} {x['title'][:60]}")
        print(f"({r['total']} total)")
    elif args.cmd == "preview":
        out(c.call("POST", "/api/v1/plans", json={"workflow": args.workflow, "target": args.target,
                                                  "params": json.loads(args.params), "finding_id": args.finding}), args)
    elif args.cmd == "approve":
        out(c.call("POST", f"/api/v1/plans/{args.plan}/approve",
                   json={"decision": "rejected" if args.reject else "approved", "plan_hash": args.hash}), args)
    elif args.cmd == "execute":
        key = args.key or uuid.uuid4().hex
        out(c.call("POST", f"/api/v1/plans/{args.plan}/execute" + ("" if args.no_wait else "?wait=true"),
                   headers={"Idempotency-Key": key}), args)
    elif args.cmd == "verify":
        c.call("POST", "/api/v1/assess", json={"controls": [args.control], "targets": [args.target]})
        out(c.call("GET", f"/api/v1/evaluations?control={args.control}&target={args.target}")["items"], args)
    elif args.cmd == "rollback":
        out(c.call("POST", f"/api/v1/jobs/{args.job}/rollback"), args)
    elif args.cmd == "worker":
        out(c.call("POST", "/api/v1/worker/run-once"), args)
    elif args.cmd == "backup":
        out(c.call("POST", "/api/v1/backup/run"), args)
    elif args.cmd == "evidence":
        out(c.call("GET", "/api/v1/evidence")["verification"], args)
    elif args.cmd == "report":
        if args.format == "md":
            out(c.call("GET", "/api/v1/reports/summary"), args)
        else:
            out(c.call("GET", f"/api/v1/reports/compliance?format={args.format}"), args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
