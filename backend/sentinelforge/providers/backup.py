"""LIVE_LOCAL backup provider: consistent SQLite snapshot -> tar.gz with SHA-256, isolated restore test.

Restic/BorgBackup are not installed in the build sandbox. This engine provides the same
contract (create, list, verify, restore-to-isolated-path) so a Restic adapter can replace it.
Snapshots are not encrypted by this engine (documented limitation); Restic would add encryption.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import tarfile
import time
from datetime import datetime, timezone
from pathlib import Path


_IDENT = re.compile(r"[a-z_][a-z0-9_]{0,62}")


def _sha(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _counts(db: Path) -> dict:
    con = sqlite3.connect(db)
    try:
        tables = [r[0] for r in con.execute("select name from sqlite_master where type='table' order by name")]
        out = {}
        for t in tables:
            # identifiers come from sqlite_master and must match a strict pattern; anything else is refused
            if not _IDENT.fullmatch(t):
                raise ValueError(f"unexpected table name in snapshot: {t!r}")
            out[t] = con.execute(f'select count(*) from "{t}"').fetchone()[0]  # noqa: S608  # nosec B608
        return out
    finally:
        con.close()


class BackupEngine:
    def __init__(self, repo: Path):
        self.repo = Path(repo)
        self.repo.mkdir(parents=True, exist_ok=True)
        self.index = self.repo / "index.json"

    def list(self) -> list[dict]:
        return json.loads(self.index.read_text()) if self.index.exists() else []

    def _save(self, items: list[dict]) -> None:
        self.index.write_text(json.dumps(items, indent=2))

    def create(self, db_path: Path) -> dict:
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        snap = self.repo / f"snap-{ts}.sqlite"
        src = sqlite3.connect(db_path)
        dst = sqlite3.connect(snap)
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        counts = _counts(snap)
        archive = self.repo / f"snap-{ts}.tar.gz"
        with tarfile.open(archive, "w:gz") as tf:
            tf.add(snap, arcname="sentinelforge.db")
        db_sha = _sha(snap)
        snap.unlink()
        rec = {"id": f"snap-{ts}", "created_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
               "archive": archive.name, "archive_sha256": _sha(archive), "db_sha256": db_sha, "counts": counts}
        items = self.list() + [rec]
        self._save(items)
        return rec

    def restore(self, snap_id: str, dest: Path) -> dict:
        rec = next((r for r in self.list() if r["id"] == snap_id), None)
        if rec is None:
            raise KeyError(snap_id)
        dest = Path(dest)
        if dest.exists() and any(dest.iterdir()):
            raise ValueError("restore destination must be empty and isolated")
        dest.mkdir(parents=True, exist_ok=True)
        t0 = time.perf_counter()
        archive = self.repo / rec["archive"]
        if _sha(archive) != rec["archive_sha256"]:
            return {"ok": False, "reason": "archive checksum mismatch", "snapshot": snap_id}
        with tarfile.open(archive, "r:gz") as tf:
            member = tf.getmember("sentinelforge.db")
            if not member.isfile():
                return {"ok": False, "reason": "unexpected archive member"}
            tf.extract(member, dest, filter="data")
        restored = dest / "sentinelforge.db"
        con = sqlite3.connect(restored)
        integrity = con.execute("pragma integrity_check").fetchone()[0]
        con.close()
        counts = _counts(restored)
        elapsed = time.perf_counter() - t0
        ok = integrity == "ok" and counts == rec["counts"] and _sha(restored) == rec["db_sha256"]
        return {"ok": ok, "snapshot": snap_id, "integrity": integrity, "counts_match": counts == rec["counts"],
                "db_sha256_match": _sha(restored) == rec["db_sha256"], "restore_seconds": round(elapsed, 4),
                "dest": str(dest)}
