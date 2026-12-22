"use strict";
// SentinelForge console. All data comes from the API; nothing here is hardcoded or randomised.
let TOKEN = null, ME = null, PROFILE = "?";
const $ = (s, r = document) => r.querySelector(s);
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const st = (v) => `<span class="st ${esc(v)}">${esc(String(v ?? "—").toUpperCase())}</span>`;
const view = () => $("#view");

async function api(path, opts = {}) {
  const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
  if (TOKEN) headers.Authorization = `Bearer ${TOKEN}`;
  const r = await fetch(path, { ...opts, headers });
  const ct = r.headers.get("content-type") || "";
  const body = ct.includes("json") ? await r.json() : await r.text();
  if (!r.ok) throw new Error(`${r.status}: ${typeof body === "string" ? body : body.error || JSON.stringify(body)}`);
  return body;
}
function table(cols, rows, empty = "No records.") {
  if (!rows.length) return `<div class="empty" role="status">${esc(empty)}</div>`;
  return `<div class="tablewrap"><table><thead><tr>${cols.map((c) => `<th scope="col">${esc(c[0])}</th>`).join("")}</tr></thead>
  <tbody>${rows.map((r) => `<tr>${cols.map((c) => `<td class="${c[2] || ""}">${c[1](r)}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
}
function msg(text, err = false) { const d = document.createElement("div"); d.className = "msg" + (err ? " err" : ""); d.setAttribute("role", err ? "alert" : "status"); d.textContent = text; view().prepend(d); }
function loading() { view().innerHTML = `<div class="empty" role="status">Loading…</div>`; }
function download(name, text, type) { const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([text], { type })); a.download = name; a.click(); URL.revokeObjectURL(a.href); }

async function init() {
  const h = await fetch("/health").then((r) => r.json());
  PROFILE = h.profile; $("#profile").textContent = `profile: ${PROFILE}${PROFILE === "simulation" ? " — simulated environment" : ""}`;
  if (PROFILE === "simulation") {
    const users = await fetch("/sim-idp/users").then((r) => r.json());
    $("#user").innerHTML = users.map((u) => `<option value="${esc(u.username)}">${esc(u.username)} — ${esc(u.roles.join(","))} / ${esc(u.departments.join(","))}${u.disabled ? " (disabled)" : ""}</option>`).join("");
  } else { $("#signin").disabled = true; $("#loginmsg").textContent = "Configure OIDC sign-in for this profile."; }
  $("#signin").addEventListener("click", login);
  window.addEventListener("hashchange", route);
}
async function login() {
  try {
    const t = await api("/sim-idp/token", { method: "POST", body: JSON.stringify({ username: $("#user").value }) });
    TOKEN = t.access_token; ME = await api("/api/v1/me");
    $("#who").textContent = `${ME.sub} · ${ME.roles.join(",")} · ${ME.departments.join(",")}`;
    $("#login").hidden = true; $("#nav").hidden = false; view().hidden = false;
    if (!location.hash) location.hash = "#/overview"; else route();
  } catch (e) { $("#loginmsg").textContent = e.message; }
}
const ROUTES = {};
async function route() {
  if (!TOKEN) return;
  const [, name, arg] = location.hash.split("/");
  document.querySelectorAll("nav a").forEach((a) => a.setAttribute("aria-current", a.getAttribute("href") === `#/${name}` ? "page" : "false"));
  loading();
  try { await (ROUTES[name] || ROUTES.overview)(arg ? decodeURIComponent(arg) : null); $("#main").focus(); }
  catch (e) { view().innerHTML = ""; msg(e.message, true); }
}

ROUTES.overview = async () => {
  const s = await api("/api/v1/status");
  const c = s.last_assessment ? s.last_assessment.counts : null;
  const cov = c ? c.coverage : null;
  view().innerHTML = `<h1>Overview</h1>
  <p class="note">Profile <b>${esc(s.profile)}</b> · database ${esc(s.database)} · simulated clock ${esc(s.sim_clock)} · audit chain ${s.audit_chain.ok ? "verifies" : "BROKEN"} (${s.audit_chain.entries} entries)</p>
  <div class="grid">
   <div class="stat"><b>${s.assets}</b><span>assets in scope</span></div>
   ${Object.entries(s.assets_by_classification).map(([k, v]) => `<div class="stat"><b>${v}</b><span>${esc(k)} assets</span></div>`).join("")}
   <div class="stat"><b>${cov ? (cov.ratio === null ? "N/A" : (cov.ratio * 100).toFixed(1) + "%") : "N/A"}</b><span>control coverage ${cov ? `(${cov.numerator}/${cov.denominator})` : "(no run)"}</span></div>
   <div class="stat"><b>${s.open_findings}</b><span>open findings</span></div>
   <div class="stat"><b>${s.open_incidents}</b><span>open incidents</span></div>
   <div class="stat"><b>${s.plans_pending_approval}</b><span>plans awaiting approval</span></div>
   <div class="stat"><b>${s.open_alerts}</b><span>open alerts</span></div>
  </div>
  <h2>Last assessment</h2>${c ? `<p class="mono">run ${s.last_assessment.run_id} · ${esc(s.last_assessment.finished_at)} · ${Object.entries(c.status).map(([k, v]) => `${k}=${v}`).join(" ")} · sources ${esc(JSON.stringify(c.by_source))}</p>
  <p class="note">${esc(cov.formula)}</p>` : `<div class="empty">No assessment has run yet.</div>`}
  <h2>Findings by priority</h2>${table([["Priority", (r) => st(r[0])], ["Open", (r) => r[1], "mono"]], Object.entries(s.open_findings_by_priority))}
  <h2>Jobs</h2>${table([["Status", (r) => st(r[0])], ["Count", (r) => r[1], "mono"]], Object.entries(s.jobs), "No remediation jobs yet.")}
  <div class="toolbar"><button id="runassess" type="button">Run assessment</button></div>`;
  $("#runassess").addEventListener("click", async () => { try { const r = await api("/api/v1/assess", { method: "POST", body: "{}" }); await route(); msg(`Assessment run ${r.run_id}: ${r.evaluations} evaluations`); } catch (e) { msg(e.message, true); } });
};

ROUTES.assets = async (host) => {
  if (host) return assetDetail(host);
  const d = await api("/api/v1/assets?limit=500");
  view().innerHTML = `<h1>Asset inventory</h1><p class="note">${d.total} records. Classification distinguishes simulated logical assets from live local processes.</p>
  <div class="toolbar"><label>Filter<input id="flt" type="search" aria-label="Filter assets"></label><button class="secondary" id="csv" type="button">Export CSV</button></div><div id="tbl"></div>`;
  const render = (q) => { $("#tbl").innerHTML = table([["ID", (a) => esc(a.id), "mono"], ["Host", (a) => `<a href="#/assets/${encodeURIComponent(a.hostname)}">${esc(a.hostname)}</a>`],
    ["Dept", (a) => esc(a.department)], ["Owner", (a) => a.owner ? esc(a.owner) : st("unowned")], ["Crit", (a) => esc(a.criticality)], ["Zone", (a) => esc(a.zone)],
    ["Type", (a) => esc(a.asset_type)], ["OS", (a) => esc(`${a.os || ""} ${a.os_version || ""}`)], ["Class", (a) => st(a.classification)], ["Sources", (a) => esc(a.sources.join(","))]],
    d.items.filter((a) => !q || JSON.stringify(a).toLowerCase().includes(q.toLowerCase())), "No assets match."); };
  render(""); $("#flt").addEventListener("input", (e) => render(e.target.value));
  $("#csv").addEventListener("click", () => download("assets.csv", ["id,hostname,department,owner,criticality,zone,type,classification", ...d.items.map((a) => [a.id, a.hostname, a.department, a.owner || "", a.criticality, a.zone, a.asset_type, a.classification].join(","))].join("\n"), "text/csv"));
};
async function assetDetail(host) {
  const a = await api(`/api/v1/assets/${encodeURIComponent(host)}`);
  view().innerHTML = `<h1>${esc(a.hostname)} ${st(a.classification)}</h1><p class="note">${esc(a.department)} · owner ${esc(a.owner || "none")} · ${esc(a.criticality)} · zone ${esc(a.zone)}</p>
  <h2>Latest control results</h2>${table([["Control", (r) => esc(r[0]), "mono"], ["Status", (r) => st(r[1].status)], ["Source", (r) => st(r[1].source)], ["Reason", (r) => esc(r[1].reason)]], Object.entries(a.controls))}
  <h2>Findings</h2>${table([["ID", (f) => `<a href="#/findings/${f.id}">${f.id}</a>`], ["Title", (f) => esc(f.title)], ["Status", (f) => st(f.status)], ["Priority", (f) => f.risk ? st(f.risk.priority) : "—"]], a.findings)}
  <h2>Observations</h2><pre>${esc(JSON.stringify(a.observations, null, 2))}</pre>`;
}

ROUTES.identities = async () => {
  const d = await api("/api/v1/identities");
  view().innerHTML = `<h1>Identity &amp; access review</h1>${table([["User", (i) => esc(i.username), "mono"], ["Dept", (i) => esc(i.department)], ["Kind", (i) => esc(i.kind)],
    ["Enabled", (i) => i.enabled ? "yes" : "no"], ["Approved", (i) => i.approved ? "yes" : st("fail")], ["MFA", (i) => i.mfa ? "yes" : "no"], ["Sessions", (i) => esc(i.sessions), "mono"],
    ["Groups", (i) => esc(i.groups.join(", "))], ["Last login", (i) => esc(i.last_login), "mono"]], d.items)}
  <h2>Access grants</h2>${table([["Grant", (g) => esc(g.id), "mono"], ["User", (g) => esc(g.username)], ["Resource", (g) => esc(g.resource)], ["Privileged", (g) => g.privileged ? "yes" : "no"],
    ["Approval", (g) => esc(g.approval_ref || "none")], ["Expires", (g) => esc(g.expires_at || "never"), "mono"]], d.grants)}`;
};

ROUTES.controls = async (cid) => {
  if (cid) {
    const e = await api(`/api/v1/evaluations?control=${encodeURIComponent(cid)}&limit=1000`);
    view().innerHTML = `<h1>${esc(cid)} — run ${e.run_id}</h1>${table([["Target", (x) => esc(x.target), "mono"], ["Status", (x) => st(x.status)], ["Source", (x) => st(x.source)],
      ["Reason", (x) => esc(x.reason)], ["Observed", (x) => `<span class="mono">${esc(JSON.stringify(x.observed))}</span>`], ["Evidence hash", (x) => esc(x.evidence_hash.slice(0, 16)), "mono"]], e.items)}`;
    return;
  }
  const d = await api("/api/v1/controls");
  view().innerHTML = `<h1>Security controls</h1><p class="note">Policy version ${esc(d.policy_version)} · latest run ${esc(d.run_id ?? "none")} · unknown is never counted as pass.</p>
  ${table([["ID", (c) => `<a href="#/controls/${c.id}">${esc(c.id)}</a>`, "mono"], ["Title", (c) => esc(c.title)], ["Sev", (c) => esc(c.severity)],
    ["Pass", (c) => c.latest.pass || 0, "mono"], ["Fail", (c) => c.latest.fail ? st("fail") + " " + c.latest.fail : 0, "mono"], ["Unknown", (c) => c.latest.unknown || 0, "mono"],
    ["N/A", (c) => c.latest.not_applicable || 0, "mono"], ["Exc", (c) => c.latest.exception || 0, "mono"], ["CSF", (c) => esc((c.csf || []).join(" ")), "mono"], ["800-53", (c) => esc((c.sp800_53 || []).join(" ")), "mono"]], d.items)}`;
};

ROUTES.findings = async (fid) => {
  if (fid) return findingDetail(fid);
  const d = await api("/api/v1/findings?status=active&limit=1000");
  view().innerHTML = `<h1>Prioritised findings</h1><p class="note">Sorted by risk-v1 score, then criticality, age, id. Unknown EPSS/KEV/CVSS inputs are shown as unknown.</p>
  <div class="toolbar"><button class="secondary" id="json" type="button">Export JSON</button></div>
  ${table([["ID", (f) => `<a href="#/findings/${f.id}">${f.id}</a>`, "mono"], ["Priority", (f) => f.risk ? st(f.risk.priority) : "—"], ["Score", (f) => f.risk ? f.risk.score : "—", "mono"],
    ["Title", (f) => esc(f.title)], ["Asset", (f) => esc(f.asset), "mono"], ["Source", (f) => esc(f.source)], ["Status", (f) => st(f.status)], ["Owner", (f) => esc(f.owner || "—")], ["Due", (f) => esc(f.due_at), "mono"],
    ["Unknown inputs", (f) => esc(f.risk ? f.risk.components.unknown.join(",") : ""), "mono"]], d.items, "No active findings.")}`;
  $("#json").addEventListener("click", () => download("findings.json", JSON.stringify(d, null, 2), "application/json"));
};
async function findingDetail(fid) {
  const [f, wfs] = await Promise.all([api(`/api/v1/findings/${fid}`), api("/api/v1/workflows")]);
  view().innerHTML = `<h1>Finding ${f.id} ${st(f.status)}</h1><p>${esc(f.title)}</p>
  <h2>Risk breakdown</h2><pre>${esc(JSON.stringify(f.risk, null, 2))}</pre>
  <h2>Plan remediation</h2><div class="toolbar"><label>Workflow<select id="wf">${wfs.map((w) => `<option value="${w.id}">${w.id} ${esc(w.title)}</option>`).join("")}</select></label>
  <label>Target<input id="tgt" value="${esc(f.asset || "")}"></label><label>Params (JSON)<input id="prm" value="{}"></label><button id="mk" type="button">Create plan (dry run)</button></div>
  <h2>History</h2><pre>${esc(JSON.stringify(f.history, null, 2))}</pre>`;
  $("#mk").addEventListener("click", async () => { try { const p = await api("/api/v1/plans", { method: "POST", body: JSON.stringify({ workflow: $("#wf").value, target: $("#tgt").value, params: JSON.parse($("#prm").value || "{}"), finding_id: f.id }) }); location.hash = `#/changes/${p.id}`; } catch (e) { msg(e.message, true); } });
}

ROUTES.network = async () => {
  const z = await api("/api/v1/assets?limit=500");
  const zones = {}; z.items.forEach((a) => (zones[a.zone] = zones[a.zone] || []).push(a));
  const ev = await api("/api/v1/evaluations?limit=1000");
  const net = ev.items.filter((e) => e.target === "env:network");
  view().innerHTML = `<h1>Network zones</h1><p class="note">Zones and assets from inventory; policy results from the latest evaluation of the simulated lab ruleset (default deny).</p>
  <div class="zones">${Object.entries(zones).map(([k, v]) => `<div class="zone"><h3>${esc(k)}</h3>${v.map((a) => `<div class="mono">${esc(a.hostname)}</div>`).join("")}</div>`).join("")}</div>
  <h2>Network policy controls</h2>${table([["Control", (e) => esc(e.control), "mono"], ["Status", (e) => st(e.status)], ["Reason", (e) => esc(e.reason)], ["Observed", (e) => `<span class="mono">${esc(JSON.stringify(e.observed))}</span>`]], net)}`;
};

ROUTES.changes = async (pid) => {
  if (pid) return planDetail(pid);
  const [p, j] = await Promise.all([api("/api/v1/plans"), api("/api/v1/jobs")]);
  view().innerHTML = `<h1>Change approvals &amp; remediation</h1>
  <h2>Plans</h2>${table([["ID", (x) => `<a href="#/changes/${x.id}">${x.id}</a>`, "mono"], ["Workflow", (x) => esc(`${x.workflow} ${x.title}`)], ["Target", (x) => esc(x.target), "mono"],
    ["Risk", (x) => esc(x.risk)], ["Status", (x) => st(x.status)], ["Requested by", (x) => esc(x.requested_by)], ["v", (x) => x.version, "mono"]], p.items, "No plans.")}
  <h2>Jobs</h2>${table([["Job", (x) => esc(x.id), "mono"], ["Plan", (x) => `<a href="#/changes/${x.plan_id}">${x.plan_id}</a>`], ["Workflow", (x) => esc(x.workflow)], ["Target", (x) => esc(x.target), "mono"],
    ["Status", (x) => st(x.status)], ["Attempts", (x) => x.attempts, "mono"], ["Evidence", (x) => esc(x.result.evidence || ""), "mono"]], j.items, "No jobs.")}`;
};
async function planDetail(pid) {
  const p = await api(`/api/v1/plans/${pid}`);
  const jobs = (await api("/api/v1/jobs")).items.filter((j) => j.plan_id === p.id);
  view().innerHTML = `<h1>Plan ${p.id} ${st(p.status)}</h1><p>${esc(p.workflow)} — ${esc(p.title)} on <span class="mono">${esc(p.target)}</span></p>
  <p class="note">Scope: ${esc(p.safety_scope)} · Impact: ${esc(p.impact)} · Rollback: ${esc(p.rollback_strategy)} · reversible ${p.reversible} · version ${p.version}</p>
  <p class="mono">plan hash ${esc(p.plan_hash)}</p>
  <h2>Dry run</h2>${table([["#", (s) => s.seq, "mono"], ["Step", (s) => esc(s.desc)], ["Before", (s) => `<span class="mono">${esc(JSON.stringify(s.before))}</span>`], ["After", (s) => `<span class="mono">${esc(JSON.stringify(s.after))}</span>`]], p.dry_run)}
  <h2>Independent verification</h2>${table([["Control", (v) => esc(v.control), "mono"], ["Target", (v) => esc(v.target), "mono"]], p.verification, "Verified by step postconditions.")}
  <h2>Approvals</h2>${table([["Approver", (a) => esc(a.approver)], ["Decision", (a) => st(a.decision)], ["Hash", (a) => esc(a.plan_hash.slice(0, 16)), "mono"], ["v", (a) => a.plan_version, "mono"], ["Expires", (a) => esc(a.expires_at), "mono"]], p.approvals, "None.")}
  <div class="toolbar"><button id="ap" type="button">Approve this exact plan</button><button class="secondary" id="rj" type="button">Reject</button><button id="ex" type="button">Execute</button></div>
  <h2>Jobs</h2>${jobs.map((j) => `<p>Job ${j.id} ${st(j.status)} ${j.status === "succeeded" && p.reversible ? `<button class="secondary rb" data-j="${j.id}" type="button">Roll back</button>` : ""}</p>
  ${table([["Seq", (s) => s.seq, "mono"], ["Step", (s) => esc(s.name)], ["Status", (s) => st(s.status)], ["Detail", (s) => `<span class="mono">${esc(JSON.stringify(s.detail))}</span>`]], j.steps)}`).join("") || `<div class="empty">Not executed.</div>`}`;
  const act = async (fn) => { try { await fn(); await route(); } catch (e) { msg(e.message, true); } };
  $("#ap").addEventListener("click", () => act(() => api(`/api/v1/plans/${p.id}/approve`, { method: "POST", body: JSON.stringify({ decision: "approved", plan_hash: p.plan_hash, comment: "approved in console" }) })));
  $("#rj").addEventListener("click", () => act(() => api(`/api/v1/plans/${p.id}/approve`, { method: "POST", body: JSON.stringify({ decision: "rejected", plan_hash: p.plan_hash }) })));
  $("#ex").addEventListener("click", () => act(() => api(`/api/v1/plans/${p.id}/execute?wait=true`, { method: "POST", headers: { "Idempotency-Key": crypto.randomUUID() } })));
  document.querySelectorAll(".rb").forEach((b) => b.addEventListener("click", () => act(() => api(`/api/v1/jobs/${b.dataset.j}/rollback`, { method: "POST" }))));
}

ROUTES.alerts = async () => {
  const [a, e] = await Promise.all([api("/api/v1/alerts"), api("/api/v1/events?limit=200")]);
  view().innerHTML = `<h1>Monitoring alerts</h1>
  ${table([["ID", (x) => x.id, "mono"], ["Rule", (x) => esc(x.rule)], ["Severity", (x) => esc(x.severity)], ["Count", (x) => x.count, "mono"], ["Status", (x) => st(x.status)], ["Key", (x) => esc(x.key), "mono"],
    ["Incident", (x) => x.incident_id ? `<a href="#/incidents">#${x.incident_id}</a>` : `<button class="secondary oi" data-a="${x.id}" type="button">Open incident</button>`]], a.items, "No alerts.")}
  <h2>Recent events</h2>${table([["Source ts", (x) => esc(x.source_ts), "mono"], ["Source", (x) => esc(x.source)], ["Type", (x) => esc(x.type)], ["Asset", (x) => esc(x.asset || ""), "mono"],
    ["Out of order", (x) => x.out_of_order ? "yes" : "no"]], e.items, "No events.")}`;
  document.querySelectorAll(".oi").forEach((b) => b.addEventListener("click", async () => { try { await api(`/api/v1/alerts/${b.dataset.a}/incident`, { method: "POST" }); location.hash = "#/incidents"; } catch (er) { msg(er.message, true); } }));
};

ROUTES.incidents = async () => {
  const d = await api("/api/v1/incidents");
  view().innerHTML = `<h1>Incidents</h1>${d.items.length ? d.items.map((i) => `<div class="panel"><h2>#${i.id} ${esc(i.title)} ${st(i.status)}</h2>
   <p class="note">${esc(i.type)} · severity ${esc(i.severity)} · runbook <span class="mono">${esc(i.runbook)}</span> · owner ${esc(i.owner || "unassigned")} · v${i.version}</p>
   ${table([["At", (t) => esc(t.at), "mono"], ["Actor", (t) => esc(t.actor)], ["Event", (t) => esc(t.event)], ["Note", (t) => esc(t.note || JSON.stringify(t.detail || {}))]], i.timeline)}
   ${i.verification ? `<pre>${esc(JSON.stringify(i.verification))}</pre>` : ""}</div>`).join("") : `<div class="empty">No incidents.</div>`}`;
};

ROUTES.exceptions = async () => {
  const d = await api("/api/v1/exceptions");
  view().innerHTML = `<h1>Risk exceptions</h1>${table([["ID", (e) => e.id, "mono"], ["Control", (e) => esc(e.control_id), "mono"], ["Target", (e) => esc(e.target_id), "mono"], ["Owner", (e) => esc(e.owner)],
    ["Justification", (e) => esc(e.justification)], ["Expires", (e) => esc(e.expires_at), "mono"], ["Approved by", (e) => esc(e.approved_by || "pending")], ["Status", (e) => st(e.status)]], d.items, "No exceptions.")}`;
};

ROUTES.integrations = async () => {
  const d = await api("/api/v1/integrations");
  view().innerHTML = `<h1>Integration verification status</h1><p class="note">Statuses reflect what actually ran in the build environment.</p>
  ${table([["Tool", (i) => esc(i.name), "mono"], ["Capability", (i) => esc(i.capability)], ["Status", (i) => st(i.status)], ["Class", (i) => st(i.classification)], ["Version", (i) => esc(i.version || "unverified"), "mono"], ["Notes", (i) => esc(i.notes || "")]], d.items)}`;
};

ROUTES.evidence = async () => {
  const ev = await api("/api/v1/evidence");
  let au = null; try { au = await api("/api/v1/audit?limit=100"); } catch (e) { au = { error: e.message }; }
  view().innerHTML = `<h1>Evidence &amp; audit</h1><p class="note">Evidence verification: ${ev.verification.total} files, ${ev.verification.mismatched.length} mismatched, ${ev.verification.missing.length} missing.</p>
  ${table([["Kind", (e) => esc(e.kind)], ["Path", (e) => esc(e.path), "mono"], ["SHA-256", (e) => esc(e.sha256.slice(0, 20)) + "…", "mono"], ["Class", (e) => st(e.classification)], ["Created", (e) => esc(e.created_at), "mono"]], ev.items)}
  <h2>Audit log</h2>${au.error ? `<div class="msg err" role="alert">${esc(au.error)}</div>` : `<p class="note">Chain ${au.chain.ok ? "verifies" : "BROKEN at " + au.chain.broken_at} (${au.chain.entries} entries)</p>
  ${table([["ID", (e) => e.id, "mono"], ["Time", (e) => esc(e.ts), "mono"], ["Actor", (e) => esc(e.actor)], ["Action", (e) => esc(e.action)], ["Object", (e) => esc(e.object), "mono"]], au.items)}`}`;
};

ROUTES.reports = async () => {
  view().innerHTML = `<h1>Reports</h1><div class="toolbar"><button id="cj" type="button">Compliance JSON</button><button id="cc" type="button">Compliance CSV</button><button id="sm" type="button">Summary (Markdown)</button></div><pre id="out" aria-live="polite"></pre>`;
  const get = async (path, name, type) => { try { const t = await api(path); const txt = typeof t === "string" ? t : JSON.stringify(t, null, 2); $("#out").textContent = txt.slice(0, 20000); download(name, txt, type); } catch (e) { msg(e.message, true); } };
  $("#cj").addEventListener("click", () => get("/api/v1/reports/compliance", "compliance.json", "application/json"));
  $("#cc").addEventListener("click", () => get("/api/v1/reports/compliance?format=csv", "compliance.csv", "text/csv"));
  $("#sm").addEventListener("click", () => get("/api/v1/reports/summary", "summary.md", "text/markdown"));
};

init();
