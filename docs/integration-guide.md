# Integration guide

Statuses: live-verified (executed here), fixture-tested (CONTRACT_TESTED against fixtures or test doubles), simulated, deployable-not-run (config written but not executed), alternative (replaced by another tool, with justification), deferred.

## keycloak — fixture-tested (CONTRACT_TESTED)

- Capability: identity; profile: local-core
- Adapter: backend/sentinelforge/auth/tokens.py (TokenVerifier + oidc_key_resolver)
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: https://www.keycloak.org
- Notes and limitations: OIDC verification path (iss/aud/sig/exp, realm_access.roles) tested with locally signed RS256 tokens; compose service defined but container runtime absent in build sandbox.
- Commands: `docker compose --profile core up -d keycloak`

## freeipa — deferred (NOT_RUN)

- Capability: identity; profile: local-extended
- Adapter: none
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: https://www.freeipa.org
- Notes and limitations: Directory import contract is identity sync (core.sync_identities); FreeIPA needs a full VM. Path: export users/groups via ipa CLI JSON and map to identity records.

## samba-ad — deferred (NOT_RUN)

- Capability: identity; profile: local-extended
- Adapter: none
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: https://www.samba.org
- Notes and limitations: Requires Linux VM with Samba AD DC; ARM containers do not provide functional AD. Not attempted.

## jumpserver — deferred (NOT_RUN)

- Capability: privileged-access; profile: local-extended
- Adapter: none
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: https://github.com/jumpserver/jumpserver
- Notes and limitations: Bastion modeled as mgmt-jump-01 simulated asset; privileged-grant approval enforced by IAM-05 and WF-04.

## opnsense — alternative (SIMULATED)

- Capability: network; profile: local-extended
- Adapter: lab simulator network.running_rules
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: https://opnsense.org
- Notes and limitations: Appliance VM not available; zone policy modeled declaratively and evaluated by NET-* controls.

## nftables — deployable-not-run (NOT_RUN)

- Capability: network; profile: local-extended
- Adapter: scripts/render_nftables.py
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: https://netfilter.org/projects/nftables/
- Notes and limitations: Ruleset rendered from approved zone policy and syntax-checked by our renderer tests; `nft -c` unavailable in sandbox; never applied to host firewall.
- Commands: `python3 scripts/render_nftables.py > var/lab.nft`; `nft -c -f var/lab.nft  # in a lab VM only`

## wireguard — simulated (SIMULATED)

- Capability: vpn; profile: local-extended
- Adapter: simulator vpn.peers + WF-05
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: https://www.wireguard.com
- Notes and limitations: Peer scope/expiry/revocation simulated; no kernel module or wg tool in sandbox.

## headscale — deferred (NOT_RUN)

- Capability: vpn; profile: local-extended
- Adapter: none
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: https://github.com/juanfont/headscale
- Notes and limitations: —

## wazuh — simulated (SIMULATED)

- Capability: endpoint; profile: local-extended
- Adapter: simulator assets.*.agent + WF-09
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: https://wazuh.com
- Notes and limitations: Agent heartbeat/health simulated; Wazuh manager not deployable in 3.9 GB single-CPU sandbox.

## osquery — deferred (NOT_RUN)

- Capability: endpoint; profile: local-extended
- Adapter: none
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: https://osquery.io
- Notes and limitations: —

## suricata — fixture-tested (CONTRACT_TESTED)

- Capability: network-monitoring; profile: local-extended
- Adapter: backend/sentinelforge/events.py (parse_suricata_eve)
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: https://suricata.io
- Notes and limitations: EVE JSON alert records parsed from lab/fixtures/suricata-eve.jsonl (hand-written fixture following EVE field names; not produced by a Suricata binary).

## zeek — deferred (NOT_RUN)

- Capability: network-monitoring; profile: local-extended
- Adapter: none
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: https://zeek.org
- Notes and limitations: —

## wireshark-tshark — deferred (NOT_RUN)

- Capability: network-monitoring; profile: local-extended
- Adapter: none
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: https://www.wireshark.org
- Notes and limitations: tshark not installed; no packet captures were generated.

## netbox — fixture-tested (CONTRACT_TESTED)

- Capability: asset-management; profile: local-extended
- Adapter: backend/sentinelforge/core.py (netbox_to_records)
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: https://netbox.dev
- Notes and limitations: Authoritative source for owner/criticality when present. Fixture shaped like /api/dcim/devices/ results.

## glpi — alternative (NOT_RUN)

- Capability: asset-management; profile: local-extended
- Adapter: none
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: https://glpi-project.org
- Notes and limitations: NetBox selected as single authoritative source to avoid duplicate records.

## greenbone-openvas — fixture-tested (CONTRACT_TESTED)

- Capability: vulnerability-assessment; profile: local-extended
- Adapter: backend/sentinelforge/findings.py (ingest_openvas)
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: https://www.greenbone.net
- Notes and limitations: Parses report XML result elements with defusedxml (DTD forbidden). Fixture is hand-written in the report format; no scanner executed.

## nuclei — fixture-tested (CONTRACT_TESTED)

- Capability: vulnerability-assessment; profile: local-extended
- Adapter: backend/sentinelforge/findings.py (ingest_nuclei)
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: https://github.com/projectdiscovery/nuclei
- Notes and limitations: JSONL export parsing; templates never executed against any host.

## openscap — deferred (NOT_RUN)

- Capability: hardening; profile: local-extended
- Adapter: none
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: https://www.open-scap.org
- Notes and limitations: Hardening controls END-05/07/08 evaluated by SentinelForge evaluators; OpenSCAP content not used.

## lynis — deferred (NOT_RUN)

- Capability: hardening; profile: local-extended
- Adapter: none
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: https://cisofy.com/lynis/
- Notes and limitations: —

## ansible — deployable-not-run (NOT_RUN)

- Capability: configuration; profile: local-extended
- Adapter: infrastructure/ansible/
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: https://www.ansible.com
- Notes and limitations: Playbooks written with check/diff support; ansible not installed in sandbox; YAML syntax validated only.
- Commands: `ansible-playbook -i infrastructure/ansible/inventory.ini infrastructure/ansible/hardening.yml --check --diff`

## openbao — alternative (SIMULATED)

- Capability: secrets; profile: local-extended
- Adapter: WF-13 rotate (var/vault-sim, 0600 files)
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: https://openbao.org
- Notes and limitations: Secret rotation lifecycle uses a local file-backed KV simulator; values never enter evidence (SEC-04 scans for them).

## step-ca — alternative (NOT_RUN)

- Capability: certificates; profile: local-extended
- Adapter: none
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: https://smallstep.com/docs/step-ca/
- Notes and limitations: Replaced by OpenSSL-based local CA in this environment.

## openssl — live-verified (LIVE_LOCAL)

- Capability: certificates; profile: simulation
- Adapter: backend/sentinelforge/providers/pki.py
- Version observed: 3.0.13; license: not verified in this build session (no upstream access); check before use
- Upstream: https://www.openssl.org
- Notes and limitations: Local root CA, issuance, inspection, chain verify and renewal executed for demo-app certificate.

## opendlp — alternative (NOT_RUN)

- Capability: data-protection; profile: local-extended
- Adapter: none
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: https://code.google.com/archive/p/opendlp/
- Notes and limitations: Unmaintained upstream; replaced by bounded local canary classifier with an equivalent YARA rule kept in security/detections/canary.yar.

## yara — alternative (LIVE_LOCAL)

- Capability: data-protection; profile: simulation
- Adapter: backend/sentinelforge/providers/labfs.py (scan_canaries)
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: https://virustotal.github.io/yara/
- Notes and limitations: yara binary unavailable; equivalent signature executed by Python classifier over the real lab filesystem.

## metasploit-framework — deferred (NOT_RUN)

- Capability: authorized-assessment; profile: local-extended
- Adapter: none
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: https://www.metasploit.com
- Notes and limitations: Intentionally not integrated: no exploitation in default profiles. Gate design documented in docs/security/assessment-gating.md.

## sqlmap — deferred (NOT_RUN)

- Capability: authorized-assessment; profile: local-extended
- Adapter: none
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: https://sqlmap.org
- Notes and limitations: Intentionally not integrated; APP-04 uses benign malformed-input probes instead.

## ciso-assistant-community — fixture-tested (CONTRACT_TESTED)

- Capability: compliance; profile: local-extended
- Adapter: backend/sentinelforge/reporting.py (export_compliance)
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: https://github.com/intuitem/ciso-assistant-community
- Notes and limitations: Exports control-to-framework evidence CSV/JSON for import; import into CISO Assistant not executed.

## defectdojo — alternative (NOT_RUN)

- Capability: vulnerability-tracking; profile: local-extended
- Adapter: none
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: https://www.defectdojo.org
- Notes and limitations: Finding ingestion, dedup, triage, ticket lifecycle and verified closure implemented natively (findings.py, WF-16). DefectDojo Generic Findings export not implemented.

## restic — alternative (NOT_RUN)

- Capability: backup; profile: local-extended
- Adapter: none
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: https://restic.net
- Notes and limitations: restic binary unavailable; BackupEngine (SQLite backup API + tar.gz + SHA-256) provides create/list/restore/verify contract. Snapshots are NOT encrypted (documented gap).

## borgbackup — deferred (NOT_RUN)

- Capability: backup; profile: local-extended
- Adapter: none
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: https://www.borgbackup.org
- Notes and limitations: —

## sqlite-backup-engine — live-verified (LIVE_LOCAL)

- Capability: backup; profile: simulation
- Adapter: backend/sentinelforge/providers/backup.py
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: n/a
- Notes and limitations: Real backup and isolated restore with integrity_check, row counts and checksum comparison.

## prometheus — fixture-tested (CONTRACT_TESTED)

- Capability: metrics; profile: local-extended
- Adapter: GET /metrics (text exposition)
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: https://prometheus.io
- Notes and limitations: Control plane exposes real process counters; Prometheus server not run; scrape config in infrastructure/compose/prometheus.yml.

## grafana — deployable-not-run (NOT_RUN)

- Capability: metrics; profile: local-extended
- Adapter: infrastructure/compose/grafana-dashboard.json
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: https://grafana.com
- Notes and limitations: —

## postgresql — deployable-not-run (NOT_RUN)

- Capability: database; profile: local-extended
- Adapter: none
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: https://www.postgresql.org
- Notes and limitations: Compose service and psycopg URL documented; all executed tests used SQLite (SQLAlchemy). PostgreSQL behaviour NOT validated.

## python — live-verified (LIVE_LOCAL)

- Capability: engineering; profile: simulation
- Adapter: backend/, cli/, scripts/
- Version observed: 3.12.3; license: PSF-2.0 (python.org)
- Upstream: n/a
- Notes and limitations: —

## bash — live-verified (LIVE_LOCAL)

- Capability: engineering; profile: simulation
- Adapter: scripts/*.sh
- Version observed: 5.2.21(1)-release; license: not verified in this build session (no upstream access); check before use
- Upstream: n/a
- Notes and limitations: —

## go — deferred (NOT_RUN)

- Capability: engineering; profile: local-extended
- Adapter: none
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: n/a
- Notes and limitations: No Go toolchain; no component justified a second compiled language. Not included.

## powershell — deferred (NOT_RUN)

- Capability: engineering; profile: local-extended
- Adapter: none
- Version observed: not run; license: not verified in this build session (no upstream access); check before use
- Upstream: n/a
- Notes and limitations: No pwsh and no Windows lab; not included rather than shipping unexecuted scripts.

## Adapter contract (all integrations)

- Transport: file or report import over the authenticated API, HTTPS (OIDC JWKS), or loopback HTTP (demo app).
- Validation: schema-checked input, a size cap, inventory scope checks, and DTD-forbidden XML.
- Timeouts: 5 s for connectors. Retries are bounded at 3 and must be idempotent.
- Evidence: the raw report digest and a normalized result are stored with SHA-256. Secret-like fields are redacted.
- Cleanup: imports are read-only toward the source system. No integration writes back to external tools.
