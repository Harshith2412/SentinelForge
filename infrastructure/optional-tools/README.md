# Optional tool deployment paths (local-extended)

None of these were executed in the build environment. Each path lists what must be true before the integration status in `integrations/manifest.yaml` can be raised.

Wazuh manager + agent: Linux VM, at least 4 GB RAM. Point the agent at the manager and export alerts as JSON. Map heartbeat and agent status into the `assets.*.agent` observation contract. Verify END-02 against a stopped agent.

Greenbone Community Edition: dedicated VM in the assessment zone (10.66.50.0/24). Restrict its targets to the inventory allowlist. Export XML reports and import them through `POST /api/v1/findings/import` with format `openvas`.

Suricata: lab VM with a mirrored interface on the lab bridge. Ship `eve.json` alert records through the `suricata` import format.

Restic: replace `BackupEngine` with a Restic adapter that keeps the same create/list/restore/verify contract. The password must come from the secrets store. Re-run S26.

OpenSCAP or Lynis: run against lab VMs only. Store XCCDF results as evidence and map rule IDs to END-* controls in a lookup file.
