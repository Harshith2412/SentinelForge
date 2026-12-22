"""Static validation of deployable-not-run artifacts (syntax/policy only; nothing is deployed)."""
import json
import re
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def test_nftables_render_is_default_deny_and_covers_approved_rules():
    out = subprocess.run([sys.executable, str(ROOT / "scripts/render_nftables.py")], capture_output=True, text=True, check=True).stdout
    assert "policy drop;" in out
    for rid in re.findall(r'"id": "(R-\d+)"', (ROOT / "backend/sentinelforge/providers/simulator.py").read_text()):
        if rid != "R-900":
            assert f'comment "{rid}"' in out
    assert "R-900" not in out  # the unapproved drift rule must not be rendered


def test_compose_binds_loopback_and_uses_secret_files():
    c = yaml.safe_load((ROOT / "compose.yaml").read_text())
    for name, svc in c["services"].items():
        for p in svc.get("ports", []):
            assert p.startswith("127.0.0.1:"), (name, p)
        for key in svc.get("environment", {}):
            if any(w in key.upper() for w in ("PASSWORD", "SECRET", "TOKEN")):
                assert key.upper().endswith("_FILE"), (name, key)  # secrets only via mounted files


def test_opentofu_has_no_open_ingress():
    tf = (ROOT / "infrastructure/opentofu/aws/main.tf").read_text()
    ingress = tf.split("ingress {")[1].split("}")[0]
    assert "0.0.0.0/0" not in ingress and "var.admin_cidr" in ingress


def test_keycloak_realm_has_no_credentials():
    realm = json.loads((ROOT / "infrastructure/compose/keycloak-realm.json").read_text())
    assert "users" not in realm and "secret" not in json.dumps(realm["clients"]).lower()


def test_ansible_playbook_parses_and_targets_lab_only():
    pb = yaml.safe_load((ROOT / "infrastructure/ansible/hardening.yml").read_text())
    assert pb[0]["hosts"] == "lab_linux" and all("name" in t for t in pb[0]["tasks"])


def test_integration_manifest_statuses_are_from_allowed_vocabulary():
    tools = yaml.safe_load((ROOT / "integrations/manifest.yaml").read_text())["tools"]
    allowed = {"live-verified", "fixture-tested", "deployable-not-run", "alternative", "deferred", "simulated"}
    assert {t["status"] for t in tools} <= allowed
    for t in tools:  # only executed tools may claim a version
        if t["status"] != "live-verified":
            assert t["version"] is None, t["name"]
