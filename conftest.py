import copy
import uuid
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from sentinelforge.config import Settings


def make_platform(tmp_path):
    from sentinelforge.core import Platform
    p = Platform(Settings(profile="simulation", var_dir=tmp_path / "var"))
    p.create_schema()
    with p.Session() as s:
        p.seed(s)
        s.commit()
    return p


@pytest.fixture
def platform(tmp_path):
    p = make_platform(tmp_path)
    yield p
    p.engine.dispose()


@pytest.fixture(scope="module")
def shared_platform(tmp_path_factory):
    p = make_platform(tmp_path_factory.mktemp("shared"))
    yield p
    p.engine.dispose()


@pytest.fixture
def db(platform):
    with platform.Session() as s:
        yield s


class Api:
    def __init__(self, platform):
        from sentinelforge.api.app import create_app
        self.platform = platform
        self.c = TestClient(create_app(platform))
        self.tokens = {}

    def h(self, user):
        if user not in self.tokens:
            self.tokens[user] = self.platform.idp.issue(user, ttl=3600)
        return {"Authorization": f"Bearer {self.tokens[user]}"}

    def req(self, method, path, user="sf.admin", headers=None, **kw):
        hdr = {**(self.h(user) if user else {}), **(headers or {})}
        return self.c.request(method, path, headers=hdr, **kw)

    def plan_approved(self, wf, target, params=None):
        p = self.req("POST", "/api/v1/plans", "olu.operator", json={"workflow": wf, "target": target, "params": params or {}}).json()
        if p["status"] == "pending_approval":
            r = self.req("POST", f"/api/v1/plans/{p['id']}/approve", "amara.approver",
                         json={"decision": "approved", "plan_hash": p["plan_hash"]})
            assert r.status_code == 200, r.text
        return p

    def execute(self, pid, key=None):
        return self.req("POST", f"/api/v1/plans/{pid}/execute?wait=true", "olu.operator",
                        headers={"Idempotency-Key": key or uuid.uuid4().hex})


@pytest.fixture
def api(platform):
    a = Api(platform)
    yield a
    a.c.close()


@pytest.fixture
def ctx_factory(shared_platform):
    """Build an evaluation context over a mutated copy of the seeded state (no DB writes)."""
    from sentinelforge.controls.engine import build_ctx
    sessions = []

    def make(mutate=None, inventory_mut=None):
        s = shared_platform.Session()
        sessions.append(s)
        ctx = build_ctx(shared_platform, s)
        ctx.state = copy.deepcopy(ctx.state)
        ctx.inventory = {k: SimpleNamespace(**{c: getattr(v, c) for c in (
            "hostname", "ip", "owner", "department", "external_id", "last_seen", "classification", "criticality", "zone")})
            for k, v in ctx.inventory.items()}
        if mutate:
            mutate(ctx.state)
            from sentinelforge.timeutil import parse
            ctx.now = parse(ctx.state["clock"])
        if inventory_mut:
            inventory_mut(ctx.inventory)
        return ctx
    yield make
    for s in sessions:
        s.rollback()
        s.close()
