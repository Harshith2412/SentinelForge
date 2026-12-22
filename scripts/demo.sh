#!/usr/bin/env bash
# Scripted demo through the CLI (all calls go through the API with server-side RBAC).
set -euo pipefail
cd "$(dirname "$0")/.."
SF="python3 cli/sf.py --inproc --compact"
echo "== 1. baseline assessment (sf.admin)";              $SF assess
echo "== 2. import scanner fixture (ana.eng)";            $SF --user ana.eng import nuclei --exploit-fixture exploit-attributes-SYNTHETIC.json >/dev/null
echo "== 3. top findings";                                $SF findings --limit 6
echo "== 4. operator previews WF-11 (dry run)"
PLAN=$($SF --user olu.operator preview WF-11 asset:eng-build-01 --params '{"port":6379}')
ID=$(echo "$PLAN" | python3 -c 'import json,sys;print(json.load(sys.stdin)["id"])')
HASH=$(echo "$PLAN" | python3 -c 'import json,sys;print(json.load(sys.stdin)["plan_hash"])')
echo "$PLAN" | python3 -c 'import json,sys;d=json.load(sys.stdin);[print("  ",s["desc"],s["before"],"->",s["after"]) for s in d["dry_run"]]'
echo "== 5. operator tries to execute without approval (expect 403)"
$SF --user olu.operator execute "$ID" && { echo "UNEXPECTED"; exit 1; } || echo "   refused as expected"
echo "== 6. approver approves exact hash ${HASH:0:16}…";   $SF --user amara.approver approve "$ID" --hash "$HASH" >/dev/null
echo "== 7. execute + independent verification"
$SF --user olu.operator execute "$ID" | python3 -c 'import json,sys;d=json.load(sys.stdin);print("   job",d["id"],d["status"],[ (c["control"],c["status"]) for c in d["result"]["verification"]["checks"]])'
echo "== 8. forced failure -> rollback"
P2=$($SF --user olu.operator preview WF-15 asset:hr-app-01 --params '{"_inject":"postcondition_failure"}')
I2=$(echo "$P2" | python3 -c 'import json,sys;print(json.load(sys.stdin)["id"])'); H2=$(echo "$P2" | python3 -c 'import json,sys;print(json.load(sys.stdin)["plan_hash"])')
$SF --user amara.approver approve "$I2" --hash "$H2" >/dev/null
$SF --user olu.operator execute "$I2" | python3 -c 'import json,sys;d=json.load(sys.stdin);print("   job",d["id"],d["status"],d["rollback"][0]["status"])'
echo "== 9. summary report";                              $SF --user audrey.auditor report
