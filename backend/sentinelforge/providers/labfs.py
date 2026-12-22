"""LIVE_LOCAL lab filesystem provider: real file modes and a benign canary classifier.

Only paths inside var/lab-fs are ever touched (path traversal is rejected).
YARA is not installed in the build sandbox, so canary classification uses a bounded
local signature matcher; the rule source is kept in security/detections/canary.yar for
use with a real YARA binary.
"""
from __future__ import annotations

import os
import re
import stat
from pathlib import Path

CANARY_TOKEN = "SFCANARY-7f3e-SYNTHETIC-NOT-REAL"  # noqa: S105 - benign synthetic marker, not a credential
CANARY_RE = re.compile(rb"SFCANARY-[0-9a-f]{4}-SYNTHETIC")
MAX_SCAN_BYTES = 1_000_000

SEED_FILES = {"secrets.conf": ("lab_secret_ref=openbao:kv/lab/app (reference only)\n", 0o644),
              "app.conf": ("mode=lab\nlog_level=info\n", 0o640)}
SEED_SHARES = {"shares/finance-public/q3.txt": f"quarterly notes\n{CANARY_TOKEN}\n",
               "shares/hr-restricted/roster.txt": f"roster\n{CANARY_TOKEN}\n",
               "shares/finance-public/readme.txt": "public readme\n"}
AUTHORIZED_PREFIXES = ("shares/hr-restricted/",)


class PathError(ValueError):
    pass


class LabFS:
    def __init__(self, base: Path):
        self.base = Path(base).resolve()
        self.base.mkdir(parents=True, exist_ok=True)

    def safe(self, rel: str) -> Path:
        if not rel or rel.startswith("/") or "\x00" in rel:
            raise PathError("invalid path")
        p = (self.base / rel).resolve()
        if p != self.base and self.base not in p.parents:
            raise PathError("path escapes lab root")
        return p

    def seed(self) -> None:
        for rel, (content, mode) in SEED_FILES.items():
            p = self.safe(rel)
            p.write_text(content)
            os.chmod(p, mode)
        for rel, content in SEED_SHARES.items():
            p = self.safe(rel)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content)

    def mode(self, rel: str) -> str | None:
        p = self.safe(rel)
        if not p.exists():
            return None
        return format(stat.S_IMODE(p.stat().st_mode), "04o")

    def chmod(self, rel: str, mode: str) -> None:
        if not re.fullmatch(r"0[0-7]{3}", mode):
            raise PathError("invalid mode")
        os.chmod(self.safe(rel), int(mode, 8))

    def scan_canaries(self) -> list[dict]:
        hits = []
        shares = self.safe("shares")
        if not shares.exists():
            return hits
        for p in sorted(shares.rglob("*")):
            if p.is_file() and not p.is_symlink():
                with p.open("rb") as fh:
                    data = fh.read(MAX_SCAN_BYTES)
                if CANARY_RE.search(data):
                    rel = str(p.relative_to(self.base))
                    hits.append({"path": rel, "authorized": rel.startswith(AUTHORIZED_PREFIXES),
                                 "rule": "SF_Synthetic_Canary"})
        return hits
