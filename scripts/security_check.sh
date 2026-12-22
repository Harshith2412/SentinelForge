#!/usr/bin/env bash
# SAST (bandit), repository secret-pattern scan, optional dependency audit. Non-zero exit on findings.
set -uo pipefail
cd "$(dirname "$0")/.."
rc=0
mkdir -p var/test-results
echo "== bandit (medium+ severity)"
python3 -m bandit -r backend/sentinelforge cli -ll -c bandit.yaml -f txt -o var/test-results/bandit.txt; b=$?
cat var/test-results/bandit.txt; [ $b -ne 0 ] && rc=1
echo "== secret pattern scan (tracked files)"
if grep -rInE -e '-----BEGIN [A-Z ]*PRIVATE KEY-----' -e 'AKIA[0-9A-Z]{16}' -e 'eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.' \
     --exclude-dir={var,.git,__pycache__,evidence} --exclude=security_check.sh --exclude=*.zip . ; then
  echo "possible secret material found"; rc=1
else echo "no secret patterns found"; fi
echo "== dependency audit"
if python3 -m pip_audit --version >/dev/null 2>&1; then python3 -m pip_audit -r backend/requirements.lock || rc=1
else echo "pip-audit not installed: dependency audit NOT RUN (CI installs it)"; fi
exit $rc
