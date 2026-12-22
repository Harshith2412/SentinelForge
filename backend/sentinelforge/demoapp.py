"""Internal demo API ("lab app"). Runs in-process for tests or as a loopback TCP service.

Security events (auth failures, authz denials, rejected input) are appended to a JSONL spool
file; the control-plane collector ingests the spool (log-shipper pattern).
"""
from __future__ import annotations

import json
import os
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .auth.tokens import AuthError

DEPTS = ("Engineering", "IT-Security", "Finance", "HR", "Operations")
RECORDS = {d: [{"id": f"{d[:3].upper()}-{i}", "title": f"{d} synthetic record {i}"} for i in range(1, 4)] for d in DEPTS}


class RecordIn(BaseModel):
    model_config = {"extra": "forbid"}
    dept: Literal["Engineering", "IT-Security", "Finance", "HR", "Operations"]
    title: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9 .,_-]+$")
    amount: int = Field(ge=0, le=1_000_000)


def create_demo_app(verifier, spool: Path) -> FastAPI:
    app = FastAPI(title="SentinelForge lab demo app", docs_url=None, redoc_url=None, openapi_url=None)
    lock = threading.Lock()
    spool = Path(spool)
    spool.parent.mkdir(parents=True, exist_ok=True)

    def emit(etype, severity, identity=None, **payload):
        rec = {"event_id": f"demo-{uuid.uuid4().hex}", "source": "demo-app", "category": "application",
               "type": etype, "severity": severity, "asset": "demo-app-live", "identity": identity,
               "source_ts": datetime.now(timezone.utc).isoformat(), "payload": payload}
        with lock, spool.open("a") as fh:
            fh.write(json.dumps(rec) + "\n")

    def principal(request: Request):
        auth = request.headers.get("authorization", "")
        if not auth.lower().startswith("bearer "):
            emit("auth.failed", "low", reason="missing bearer token", path=request.url.path)
            raise HTTPException(401, "authentication required")
        try:
            return verifier.verify(auth[7:].strip())
        except AuthError as e:
            emit("auth.failed", "low", reason=str(e), path=request.url.path)
            raise HTTPException(e.status, "invalid credentials") from None

    @app.exception_handler(RequestValidationError)
    async def _bad_input(request: Request, exc: RequestValidationError):
        emit("app.input_rejected", "low", path=request.url.path, errors=len(exc.errors()))
        return JSONResponse({"detail": "invalid input"}, status_code=422)

    @app.middleware("http")
    async def _headers(request, call_next):
        resp = await call_next(request)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.get("/api/records/{dept}")
    def records(dept: str, p=Depends(principal)):
        if dept not in RECORDS:
            raise HTTPException(404, "not found")
        if not p.can_see_dept(dept):
            emit("app.authz_denied", "medium", identity=p.sub, resource=f"records/{dept}")
            raise HTTPException(403, "forbidden")
        return {"department": dept, "records": RECORDS[dept]}

    @app.post("/api/records", status_code=201)
    def create(rec: RecordIn, p=Depends(principal)):
        if not p.can_see_dept(rec.dept):
            emit("app.authz_denied", "medium", identity=p.sub, resource=f"records/{rec.dept}")
            raise HTTPException(403, "forbidden")
        return {"created": True, "dept": rec.dept}

    @app.get("/admin/config")
    def admin(p=Depends(principal)):
        if not p.has("admin"):
            emit("app.authz_denied", "medium", identity=p.sub, resource="admin/config")
            raise HTTPException(403, "forbidden")
        return {"mode": "lab", "log_level": "info"}

    return app


def main():  # loopback TCP mode: python -m sentinelforge.demoapp
    import uvicorn

    from .core import Platform
    plat = Platform()
    port = int(os.getenv("SF_DEMO_PORT", "8081"))
    uvicorn.run(create_demo_app(plat.verifier, plat.settings.var_dir / "spool" / "demo-app-events.jsonl"),
                host="127.0.0.1", port=port, log_level="warning")


if __name__ == "__main__":
    main()
