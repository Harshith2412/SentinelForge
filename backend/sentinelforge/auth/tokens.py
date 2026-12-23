"""Token issuance (simulation-only IdP) and verification (shared by simulation and OIDC modes).

Both modes use RS256 signatures and the same verifier: issuer, audience, signature, exp/iat/sub
are always checked. Outside the simulation profile the simulated IdP is disabled (fail closed) and
keys come from the configured OIDC provider's JWKS endpoint (e.g. Keycloak realm certs).
"""
from __future__ import annotations

import os
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

ROLES = ("admin", "analyst", "operator", "approver", "auditor", "service")


class AuthError(Exception):
    def __init__(self, msg: str, status: int = 401):
        super().__init__(msg)
        self.status = status


@dataclass(frozen=True)
class Principal:
    sub: str
    roles: frozenset
    departments: frozenset
    scopes: frozenset = field(default_factory=frozenset)

    def has(self, *roles: str) -> bool:
        return bool(self.roles & set(roles))

    def can_see_dept(self, dept: str | None) -> bool:
        return "*" in self.departments or (dept is not None and dept in self.departments)


# Simulation-only platform users (fictional). No passwords exist: the simulated IdP issues tokens
# only when SF_PROFILE=simulation.
SIM_USERS = {
    "sf.admin": {"roles": ["admin"], "departments": ["*"]},
    "ana.eng": {"roles": ["analyst"], "departments": ["Engineering"]},
    "fin.analyst": {"roles": ["analyst"], "departments": ["Finance"]},
    "olu.operator": {"roles": ["operator"], "departments": ["*"]},
    "eng.operator": {"roles": ["operator"], "departments": ["Engineering"]},
    "amara.approver": {"roles": ["approver"], "departments": ["*"]},
    "ben.approver": {"roles": ["approver"], "departments": ["Engineering"]},
    "audrey.auditor": {"roles": ["auditor"], "departments": ["*"]},
    "svc.collector": {"roles": ["service"], "departments": ["*"], "scopes": ["events:write"]},
    "disabled.user": {"roles": ["operator"], "departments": ["*"], "disabled": True},
}


class SimIdP:
    def __init__(self, key_dir: Path, issuer: str, audience: str):
        self.issuer, self.audience = issuer, audience
        key_dir = Path(key_dir)
        key_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(key_dir, 0o700)
        kp = key_dir / "sim-idp-signing.pem"
        if not kp.exists():
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            kp.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption()))
            os.chmod(kp, 0o600)
        self._key = serialization.load_pem_private_key(kp.read_bytes(), password=None)
        self.kid = "sim-" + uuid.uuid5(uuid.NAMESPACE_URL, str(kp.resolve())).hex[:12]

    @property
    def public_key(self):
        return self._key.public_key()

    def issue(self, username: str, ttl: int = 900, *, audience: str | None = None, issuer: str | None = None,
              now: int | None = None, override: dict | None = None) -> str:
        u = SIM_USERS.get(username)
        if u is None:
            raise AuthError("unknown user", 401)
        if u.get("disabled"):
            raise AuthError("account disabled", 403)
        t = int(now if now is not None else time.time())
        claims = {"iss": issuer or self.issuer, "aud": audience or self.audience, "sub": username, "iat": t,
                  "nbf": t, "exp": t + ttl, "jti": uuid.uuid4().hex, "roles": u["roles"],
                  "departments": u["departments"], "scope": " ".join(u.get("scopes", []))}
        claims.update(override or {})
        return jwt.encode(claims, self._key, algorithm="RS256", headers={"kid": self.kid})


class TokenVerifier:
    def __init__(self, issuer: str, audience: str, key_resolver):
        self.issuer, self.audience, self.key_resolver = issuer, audience, key_resolver

    def verify(self, token: str) -> Principal:
        if not token or len(token) > 8192:
            raise AuthError("missing or oversized token")
        try:
            header = jwt.get_unverified_header(token)
            if header.get("alg") != "RS256":
                raise AuthError("unsupported algorithm")
            key = self.key_resolver(token)
            c = jwt.decode(token, key, algorithms=["RS256"], audience=self.audience, issuer=self.issuer,
                           leeway=30, options={"require": ["exp", "iat", "iss", "aud", "sub"]})
        except AuthError:
            raise
        except jwt.ExpiredSignatureError:
            raise AuthError("token expired") from None
        except jwt.InvalidAudienceError:
            raise AuthError("invalid audience") from None
        except jwt.InvalidIssuerError:
            raise AuthError("invalid issuer") from None
        except jwt.PyJWTError as e:
            raise AuthError(f"invalid token: {type(e).__name__}") from None
        roles = c.get("roles") or (c.get("realm_access") or {}).get("roles") or []
        roles = frozenset(r for r in roles if r in ROLES)
        if not roles:
            raise AuthError("no platform role", 403)
        depts = frozenset(c.get("departments") or [])
        if not depts:
            raise AuthError("no department scope", 403)
        return Principal(sub=c["sub"], roles=roles, departments=depts,
                         scopes=frozenset((c.get("scope") or "").split()))


def oidc_key_resolver(jwks_url: str, timeout: float):
    if not jwks_url.startswith("https://") and not jwks_url.startswith("http://127.0.0.1"):
        raise ValueError("JWKS URL must be https (loopback http allowed for local Keycloak only)")
    client = jwt.PyJWKClient(jwks_url, timeout=timeout, cache_keys=True)
    return lambda token: client.get_signing_key_from_jwt(token).key
