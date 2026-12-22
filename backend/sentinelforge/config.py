"""Typed runtime configuration. Values come from environment variables only (no secrets in code)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROFILES = ("simulation", "local-core", "local-extended", "cloud-ready")


@dataclass
class Settings:
    profile: str = field(default_factory=lambda: os.getenv("SF_PROFILE", "simulation"))
    var_dir: Path = field(default_factory=lambda: Path(os.getenv("SF_VAR_DIR", str(ROOT / "var"))))
    database_url: str = field(default_factory=lambda: os.getenv("SF_DATABASE_URL", ""))
    oidc_issuer: str = field(default_factory=lambda: os.getenv("SF_OIDC_ISSUER", ""))
    oidc_audience: str = field(default_factory=lambda: os.getenv("SF_OIDC_AUDIENCE", "sentinelforge"))
    oidc_jwks_url: str = field(default_factory=lambda: os.getenv("SF_OIDC_JWKS_URL", ""))
    seed: int = field(default_factory=lambda: int(os.getenv("SF_SEED", "1337")))
    approval_ttl_hours: int = 24
    plan_ttl_hours: int = 48
    max_job_attempts: int = 3
    connector_timeout_s: float = 5.0
    cors_origins: tuple[str, ...] = ("http://127.0.0.1:8080",)
    sim_issuer: str = "urn:sentinelforge:sim-idp"

    def __post_init__(self) -> None:
        if self.profile not in PROFILES:
            raise ValueError(f"unknown profile {self.profile!r}; expected one of {PROFILES}")
        self.var_dir = Path(self.var_dir)
        self.var_dir.mkdir(parents=True, exist_ok=True)
        if not self.database_url:
            self.database_url = f"sqlite:///{self.var_dir / 'sentinelforge.db'}"

    @property
    def simulation(self) -> bool:
        return self.profile == "simulation"

    @property
    def db_backend(self) -> str:
        return self.database_url.split(":", 1)[0]

    @property
    def evidence_store(self) -> Path:
        p = self.var_dir / "evidence-store"
        p.mkdir(parents=True, exist_ok=True)
        return p

    @property
    def lab_fs(self) -> Path:
        p = self.var_dir / "lab-fs"
        p.mkdir(parents=True, exist_ok=True)
        return p
