#!/usr/bin/env bash
# Report prerequisites per profile. Exit 0 if the simulation profile can run, 1 otherwise.
set -u
ok=0
chk() { if command -v "$1" >/dev/null 2>&1; then printf "  [x] %-10s %s\n" "$1" "$($1 --version 2>&1 | head -1)"; else printf "  [ ] %-10s missing%s\n" "$1" "${2:+ ($2)}"; fi; }
echo "SentinelForge doctor — $(uname -sm), $(nproc) CPU, $(awk '/MemTotal/{printf "%.1f GB", $2/1048576}' /proc/meminfo 2>/dev/null)"
echo "simulation profile (required):"
chk python3; chk openssl
python3 - <<'PY' || ok=1
import importlib.util, sys
need = ["fastapi","sqlalchemy","pydantic","jwt","cryptography","httpx","defusedxml","yaml","uvicorn"]
miss = [m for m in need if importlib.util.find_spec(m) is None]
v = sys.version_info
print(f"  [{'x' if v >= (3, 11) else ' '}] python >= 3.11 ({v.major}.{v.minor})")
print("  [x] python packages" if not miss else f"  [ ] python packages missing: {miss} -> make bootstrap")
sys.exit(1 if miss or v < (3, 11) else 0)
PY
echo "local-core / local-extended (optional):"
chk docker "local-core containers"; chk podman; chk psql "PostgreSQL validation"; chk ansible-playbook "hardening playbooks"
chk nft "nftables check"; chk restic "encrypted backups"; chk tshark; chk yara; chk tofu "cloud-ready plan"
echo "result: simulation profile $( [ $ok -eq 0 ] && echo READY || echo NOT READY )"
exit $ok
