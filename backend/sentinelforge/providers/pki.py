"""LIVE_LOCAL certificate provider built on the OpenSSL CLI (fixed argument lists, no shell).

step-ca is not installed in the build sandbox; this provider performs the same lifecycle
(local root, issuance, inventory, expiry check, renewal, chain verification) with OpenSSL.
Private keys stay under var/pki (git-ignored, 0600) and never enter evidence.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

OPENSSL = shutil.which("openssl")


class PKIError(RuntimeError):
    pass


def _run(args: list[str], cwd: Path) -> str:
    if not OPENSSL:
        raise PKIError("openssl binary not available")
    p = subprocess.run([OPENSSL, *args], cwd=cwd, capture_output=True, text=True, timeout=30, check=False)
    if p.returncode != 0:
        raise PKIError(f"openssl {args[0]} failed: {p.stderr.strip()[:300]}")
    return p.stdout


class LocalPKI:
    def __init__(self, base: Path):
        self.base = Path(base)
        self.base.mkdir(parents=True, exist_ok=True)
        os.chmod(self.base, 0o700)

    @property
    def available(self) -> bool:
        return OPENSSL is not None

    def ensure_ca(self) -> Path:
        crt = self.base / "ca.crt"
        if not crt.exists():
            _run(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                  "-keyout", "ca.key", "-out", "ca.crt", "-days", "365",
                  "-subj", "/CN=SentinelForge Lab Root CA/O=SentinelForge Lab"], self.base)
            os.chmod(self.base / "ca.key", 0o600)
        return crt

    def issue(self, name: str, cn: str, days: int) -> dict:
        if not name.replace("-", "").isalnum() or days < 1 or days > 397:
            raise PKIError("invalid certificate request")
        self.ensure_ca()
        leaf = self.base / f"{name}.crt"
        if leaf.exists():
            shutil.copy2(leaf, self.base / f"{name}.crt.prev")
            shutil.copy2(self.base / f"{name}.key", self.base / f"{name}.key.prev")
        ext = self.base / f"{name}.ext"
        ext.write_text(f"subjectAltName=DNS:{cn}\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n")
        _run(["req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", f"{name}.key",
              "-out", f"{name}.csr", "-subj", f"/CN={cn}"], self.base)
        os.chmod(self.base / f"{name}.key", 0o600)
        _run(["x509", "-req", "-in", f"{name}.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial",
              "-days", str(days), "-out", f"{name}.crt", "-extfile", f"{name}.ext"], self.base)
        return self.inspect(name)

    def rollback(self, name: str) -> bool:
        prev = self.base / f"{name}.crt.prev"
        if not prev.exists():
            return False
        shutil.copy2(prev, self.base / f"{name}.crt")
        shutil.copy2(self.base / f"{name}.key.prev", self.base / f"{name}.key")
        return True

    def inspect(self, name: str) -> dict:
        leaf = self.base / f"{name}.crt"
        if not leaf.exists():
            return {"present": False}
        end = _run(["x509", "-in", leaf.name, "-noout", "-enddate", "-serial", "-subject"], self.base)
        fields = dict(line.split("=", 1) for line in end.strip().splitlines())
        not_after = datetime.strptime(fields["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        try:
            _run(["verify", "-CAfile", "ca.crt", leaf.name], self.base)
            chain_ok = True
        except PKIError:
            chain_ok = False
        return {"present": True, "not_after": not_after.isoformat().replace("+00:00", "Z"),
                "serial": fields.get("serial"), "subject": fields.get("subject", "").strip(),
                "chain_valid": chain_ok}
