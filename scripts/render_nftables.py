#!/usr/bin/env python3
"""Render the approved lab zone policy as an nftables ruleset for a dedicated lab VM.

Never applied by SentinelForge to the host. Validate with `nft -c -f` inside the lab VM.
"""
import ipaddress
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from sentinelforge.providers.simulator import build_seed_state  # noqa: E402


def render(state) -> str:
    zones = state["network"]["zones"]
    lines = ["#!/usr/sbin/nft -f", "# Generated from SentinelForge approved zone policy "
             f"v{state['network']['approved_rules_version']}. Lab VM only.", "table inet sf_lab {"]
    for z, cidr in zones.items():
        ipaddress.ip_network(cidr)  # validate
        lines.append(f"  set z_{z} {{ type ipv4_addr; flags interval; elements = {{ {cidr} }} }}")
    lines += ["  chain forward {", "    type filter hook forward priority 0; policy drop;",
              "    ct state established,related accept"]
    for r in state["network"]["approved_rules"]:
        if r["action"] != "allow":
            continue
        src = f"ip saddr @z_{r['src']}" if r["src"] in zones else ""
        if r["dst"] == "*":
            dst = ""
        elif r["dst"] == "internet":
            dst = "ip daddr != 10.0.0.0/8"
        else:
            dst = f"ip daddr @z_{r['dst']}"
        port = "" if r["port"] == "*" else f"tcp dport {int(r['port'])}"
        lines.append(f"    {' '.join(x for x in (src, dst, port) if x)} accept comment \"{r['id']}\"")
    lines += ["    counter log prefix \"sf_lab_drop \" drop", "  }", "}"]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    sys.stdout.write(render(build_seed_state()))
