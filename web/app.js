/* Fencepost static Web Console — no build step required. Loads runtime config
 * from /config.json and talks to fencepost-control REST APIs. */
(function () {
  "use strict";

  const state = {
    config: { apiUrl: "", authMode: "invite", domain: "" },
    token: sessionStorage.getItem("fencepost_admin_token") || "",
    tenants: [],
    tenant: null,
    tab: "overview",
    data: {},
    message: null,
    pendingCode: "",
    firebaseAuth: null,
  };

  const $ = (id) => document.getElementById(id);

  function esc(value) {
    return String(value ?? "").replace(/[&<>"']/g, (ch) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
    }[ch]));
  }

  function apiBase() {
    let base = (state.config.apiUrl || "").trim();
    if (!base && window.location.protocol.startsWith("http")) {
      base = window.location.origin;
    }
    return base.replace(/\/+$/, "");
  }

  async function api(method, path, body) {
    const headers = { Accept: "application/json" };
    if (state.token) headers.Authorization = "Bearer " + state.token;
    if (body !== undefined) headers["Content-Type"] = "application/json";
    const resp = await fetch(apiBase() + path, {
      method,
      headers,
      body: body === undefined ? undefined : (typeof body === "string" ? body : JSON.stringify(body)),
    });
    const text = await resp.text();
    let data = null;
    if (text) {
      try { data = JSON.parse(text); } catch (_) { data = text; }
    }
    if (!resp.ok) {
      const msg = data && data.message ? data.message : (typeof data === "string" ? data : resp.statusText);
      const err = new Error(msg || ("HTTP " + resp.status));
      err.code = data && data.error ? data.error : "http_error";
      err.status = resp.status;
      throw err;
    }
    return data;
  }

  function flash(text, kind) {
    state.message = text ? { text, kind: kind || "" } : null;
    renderMessage();
  }

  function renderMessage() {
    const el = $("message");
    if (!state.message) {
      el.className = "message hidden";
      el.textContent = "";
      return;
    }
    el.className = "message " + (state.message.kind || "");
    el.textContent = state.message.text;
  }

  async function loadConfig() {
    try {
      const resp = await fetch("./config.json", { cache: "no-store" });
      if (resp.ok) {
        const cfg = await resp.json();
        state.config = Object.assign(state.config, cfg || {});
      }
    } catch (_) { /* fall back to same-origin API */ }
    $("config-summary").textContent =
      "API: " + (apiBase() || "(same origin)") +
      " · auth: " + (state.config.authMode || "invite") +
      (state.config.domain ? " · " + state.config.domain : "");
    configureLoginUI();
  }

  function firebaseConfigured() {
    const f = state.config.firebase || {};
    return Boolean(f.apiKey && f.authDomain && f.projectId);
  }

  function configureLoginUI() {
    const btn = $("firebase-login");
    if (!btn) return;
    const enabled = firebaseConfigured();
    btn.classList.toggle("hidden", !enabled);
    if (enabled) {
      const provider = (state.config.firebase.provider || "google").toLowerCase();
      btn.textContent = "Sign in with Firebase (" + provider + ")";
      $("login-help").textContent =
        "Sign in through the runtime-configured Firebase web project, or paste a platform admin/OIDC token.";
    }
  }

  function loadScriptOnce(src) {
    return new Promise((resolve, reject) => {
      const existing = document.querySelector(`script[data-src="${src}"]`);
      if (existing) {
        if (existing.dataset.loaded === "1") resolve();
        else existing.addEventListener("load", () => resolve(), { once: true });
        return;
      }
      const script = document.createElement("script");
      script.src = src;
      script.async = true;
      script.dataset.src = src;
      script.addEventListener("load", () => { script.dataset.loaded = "1"; resolve(); }, { once: true });
      script.addEventListener("error", () => reject(new Error("failed to load " + src)), { once: true });
      document.head.appendChild(script);
    });
  }

  async function ensureFirebaseAuth() {
    if (state.firebaseAuth) return state.firebaseAuth;
    if (!firebaseConfigured()) throw new Error("Firebase is not configured in /config.json");
    if (!window.firebase) {
      await loadScriptOnce("https://www.gstatic.com/firebasejs/10.12.5/firebase-app-compat.js");
      await loadScriptOnce("https://www.gstatic.com/firebasejs/10.12.5/firebase-auth-compat.js");
    }
    const cfg = state.config.firebase;
    const app = window.firebase.apps && window.firebase.apps.length
      ? window.firebase.app()
      : window.firebase.initializeApp({
          apiKey: cfg.apiKey,
          authDomain: cfg.authDomain,
          projectId: cfg.projectId,
          appId: cfg.appId,
          messagingSenderId: cfg.messagingSenderId,
        });
    state.firebaseAuth = window.firebase.auth(app);
    return state.firebaseAuth;
  }

  async function signInWithFirebasePopup() {
    try {
      const auth = await ensureFirebaseAuth();
      const providerName = String((state.config.firebase || {}).provider || "google").toLowerCase();
      let provider;
      if (providerName === "github") provider = new window.firebase.auth.GithubAuthProvider();
      else if (providerName === "email") {
        flash("Email/password sign-in is not enabled in the popup flow; configure Google or GitHub or paste a token", "error");
        return;
      } else provider = new window.firebase.auth.GoogleAuthProvider();
      const cred = await auth.signInWithPopup(provider);
      if (!cred || !cred.user) throw new Error("Firebase sign-in returned no user");
      const token = await cred.user.getIdToken();
      flash("Signed in as " + (cred.user.email || cred.user.uid), "ok");
      await connect(token);
    } catch (err) {
      const code = err && err.code ? " (" + err.code + ")" : "";
      flash("Firebase sign-in failed: " + (err && err.message ? err.message : err) + code, "error");
    }
    render();
  }

  function isConnected() {
    return Boolean(state.token && apiBase());
  }

  function showLoginIfNeeded() {
    $("login-view").classList.toggle("hidden", isConnected());
    $("app-view").classList.toggle("hidden", !isConnected() || (Boolean(state.pendingCode) && !state.tenants.length));
    $("approval-view").classList.toggle("hidden", !state.pendingCode);
    if (state.pendingCode) {
      $("approval-code").textContent = state.pendingCode;
    }
    $("admin-token").value = state.token;
  }

  async function approvePendingDevice() {
    const code = state.pendingCode;
    const tenantId = $("approval-tenant").value.trim();
    const networkId = $("approval-network").value.trim();
    if (!code) return;
    if (!isConnected()) { flash("Enter and connect with the admin token first", "error"); return; }
    if (!tenantId) { flash("Tenant slug is required", "error"); return; }
    try {
      const approved = await api("POST", "/v1/auth/device/approve", {
        userCode: code, tenantId, networkId: networkId || undefined,
      });
      $("approval-result").textContent = "Device approved for " + approved.tenantId + " / " + approved.networkId + ". You can close this page.";
      state.pendingCode = "";
      flash("Device login approved", "ok");
      await refreshTenants();
      if (state.tenant) await loadTenantData();
      render();
    } catch (err) {
      $("approval-result").textContent = "Error: " + err.message;
      flash(err.message, "error");
    }
  }

  async function refreshTenants() {
    state.tenants = await api("GET", "/v1/admin/tenants").then((d) => (d && d.tenants) || []);
    if (!state.tenant || !state.tenants.some((t) => t.id === state.tenant)) {
      state.tenant = state.tenants.length ? state.tenants[0].id : null;
    }
  }

  function renderTenantBar() {
    const bar = $("tenant-bar");
    const chips = state.tenants.map((t) =>
      `<button type="button" class="tenant-chip ${t.id === state.tenant ? "active" : ""}" data-tenant="${esc(t.id)}">${esc(t.id)} <span class="muted">${esc(t.activeEndpointCount)}/${t.maxEndpoints < 0 ? "∞" : esc(t.maxEndpoints)}</span></button>`
    ).join("");
    bar.innerHTML = chips + `<button type="button" class="secondary" id="new-tenant-btn">+ Tenant</button>`;
    bar.querySelectorAll("[data-tenant]").forEach((el) => {
      el.addEventListener("click", () => selectTenant(el.getAttribute("data-tenant")));
    });
    $("new-tenant-btn").addEventListener("click", () => { state.tab = "new-tenant"; render(); });
  }

  async function selectTenant(id) {
    state.tenant = id;
    state.tab = state.tab === "new-tenant" ? "overview" : state.tab;
    await loadTenantData();
    render();
  }

  async function loadTenantData() {
    state.data = {};
    if (!state.tenant) return;
    const t = encodeURIComponent(state.tenant);
    const [quota, members, invites, keys, nodes, policy, dns] = await Promise.all([
      api("GET", `/v1/tenants/${t}/quota`),
      api("GET", `/v1/tenants/${t}/members`),
      api("GET", `/v1/tenants/${t}/invites`),
      api("GET", `/v1/tenants/${t}/auth-keys`),
      api("GET", `/v1/tenants/${t}/nodes`),
      api("GET", `/v1/tenants/${t}/networks/default/policy`),
      api("GET", `/v1/tenants/${t}/networks/default/dns-records`),
    ]);
    state.data = {
      quota,
      members: (members && members.members) || [],
      invites: (invites && invites.invites) || [],
      keys: (keys && keys.authKeys) || [],
      nodes: (nodes && nodes.nodes) || [],
      policy: (policy && policy.policy) || {},
      policyVersion: policy && policy.policyVersion,
      dns: (dns && dns.records) || [],
    };
  }

  function renderTabs() {
    const tabs = [
      ["overview", "Overview"],
      ["nodes", "Nodes"],
      ["members", "Members"],
      ["invites", "Invites"],
      ["keys", "Auth keys"],
      ["policy", "ACL policy"],
      ["dns", "DNS records"],
    ];
    return `<div class="tabs">${tabs.map(([id, label]) =>
      `<button type="button" class="${state.tab === id ? "active" : ""}" data-tab="${id}">${label}</button>`
    ).join("")}</div>`;
  }

  function bindTabs() {
    document.querySelectorAll("[data-tab]").forEach((el) =>
      el.addEventListener("click", async () => {
        state.tab = el.getAttribute("data-tab");
        await loadTenantData();
        render();
      })
    );
  }

  function renderNewTenant() {
    return `<section class="card"><h2>Create tenant</h2>
      <form id="create-tenant-form">
        <div class="form-row">
          <label>Slug<input name="slug" required pattern="[a-z0-9][a-z0-9-]*" placeholder="acme"></label>
          <label>Name<input name="name" placeholder="Acme Corp"></label>
          <label>Max endpoints<input name="maxEndpoints" type="number" value="25"></label>
          <label>Domain<input name="domain" placeholder="fp.internal"></label>
          <button type="submit">Create</button>
          <button type="button" class="secondary" id="cancel-tenant">Cancel</button>
        </div>
      </form></section>`;
  }

  function renderOverview() {
    const d = state.data;
    const t = state.tenants.find((x) => x.id === state.tenant) || {};
    const quota = d.quota || {};
    return `<section class="card"><h2>${esc(t.name || t.id || "")} <span class="muted">(${esc(t.id)})</span></h2>
      <p>Status: <span class="badge ${t.status === "active" ? "ok" : "warn"}">${esc(t.status)}</span>
         &nbsp; Quota: <strong>${esc(quota.used)} / ${quota.limit < 0 ? "∞" : esc(quota.limit)}</strong>
         &nbsp; Networks: ${esc(t.maxNetworks)}</p>
      <div class="form-row">
        <label>Set max endpoints<input id="quota-input" type="number" value="${esc(t.maxEndpoints)}"></label>
        <button type="button" id="set-quota">Update quota</button>
        ${t.status === "active"
          ? `<button type="button" class="secondary" id="suspend-tenant">Suspend</button>`
          : `<button type="button" class="secondary" id="activate-tenant">Activate</button>`}
        <button type="button" class="danger" id="delete-tenant">Delete tenant</button>
      </div>
      <p class="muted">Nodes: ${d.nodes.length} · Invites: ${d.invites.length} · Auth keys: ${d.keys.length} · Members: ${d.members.length}</p>
    </section>`;
  }

  function renderNodes() {
    const rows = state.data.nodes.map((n) =>
      `<tr><td>${esc(n.hostname)}<br><span class="muted">${esc(n.id)}</span></td>
       <td>${esc(n.ipv4)}</td><td>${esc(n.os)}</td>
       <td>${n.online ? '<span class="badge ok">online</span>' : '<span class="badge">offline</span>'}</td>
       <td>${esc((n.tags || []).join(", "))}</td><td>${esc(n.lastSeen)}</td>
       <td><button type="button" class="danger small" data-delete-node="${esc(n.id)}">Revoke</button></td></tr>`
    ).join("") || '<tr><td colspan="7" class="muted">No nodes enrolled.</td></tr>';
    return `<section class="card"><h2>Nodes</h2>
      <table><thead><tr><th>Node</th><th>IPv4</th><th>OS</th><th>Presence</th><th>Tags</th><th>Last seen</th><th></th></tr></thead>
      <tbody>${rows}</tbody></table></section>`;
  }

  function renderMembers() {
    const rows = state.data.members.map((m) =>
      `<tr><td>${esc(m.uid)}</td><td>${esc(m.email)}</td><td><span class="badge">${esc(m.role)}</span></td>
       <td><button type="button" class="danger small" data-delete-member="${esc(m.uid)}">Remove</button></td></tr>`
    ).join("") || '<tr><td colspan="4" class="muted">No members.</td></tr>';
    return `<section class="card"><h2>Members &amp; roles</h2>
      <form id="member-form" class="form-row">
        <label>UID<input name="uid" placeholder="alice"></label>
        <label>Email<input name="email" type="email" placeholder="alice@example.com"></label>
        <label>Role<select name="role"><option value="member">member</option><option value="tenant_admin">tenant_admin</option></select></label>
        <button type="submit">Add / update</button>
      </form>
      <table><thead><tr><th>UID</th><th>Email</th><th>Role</th><th></th></tr></thead><tbody>${rows}</tbody></table></section>`;
  }

  function renderInvites() {
    const rows = state.data.invites.map((i) =>
      `<tr><td><code>${esc(i.id)}</code></td><td>${esc(i.role)}</td><td>${esc(i.uses)}/${esc(i.maxUses)}</td>
       <td>${esc(i.expiresAt)}</td><td>${i.revoked ? '<span class="badge bad">revoked</span>' : '<span class="badge ok">active</span>'}</td>
       <td><button type="button" class="danger small" data-revoke-invite="${esc(i.id)}">Revoke</button></td></tr>`
    ).join("") || '<tr><td colspan="6" class="muted">No invites.</td></tr>';
    return `<section class="card"><h2>Invites</h2>
      <form id="invite-form" class="form-row">
        <label>Max uses<input name="maxUses" type="number" value="1" min="1"></label>
        <label>Role<select name="role"><option value="member">member</option><option value="tenant_admin">tenant_admin</option></select></label>
        <label>TTL seconds<input name="ttlSec" type="number" placeholder="86400"></label>
        <button type="submit">Create invite</button>
      </form>
      <div id="invite-result"></div>
      <table><thead><tr><th>ID</th><th>Role</th><th>Uses</th><th>Expires</th><th>State</th><th></th></tr></thead><tbody>${rows}</tbody></table></section>`;
  }

  function renderKeys() {
    const rows = state.data.keys.map((k) =>
      `<tr><td><code>${esc(k.id)}</code></td><td>${k.reusable ? "reusable" : "single-use"}</td><td>${k.ephemeral ? "ephemeral" : "persistent"}</td>
       <td>${esc((k.tags || []).join(", "))}</td><td>${esc(k.clusterName)}</td>
       <td>${k.revoked ? '<span class="badge bad">revoked</span>' : '<span class="badge ok">active</span>'}</td>
       <td><button type="button" class="danger small" data-revoke-key="${esc(k.id)}">Revoke</button></td></tr>`
    ).join("") || '<tr><td colspan="7" class="muted">No auth keys.</td></tr>';
    return `<section class="card"><h2>Auth keys</h2>
      <form id="key-form" class="form-row">
        <label>Tags<input name="tags" placeholder="tag:server,tag:cluster"></label>
        <label>Cluster name<input name="clusterName" placeholder="strata-dev"></label>
        <label><span>Reusable</span><input name="reusable" type="checkbox" checked></label>
        <label><span>Ephemeral</span><input name="ephemeral" type="checkbox"></label>
        <button type="submit">Create key</button>
      </form>
      <div id="key-result"></div>
      <table><thead><tr><th>ID</th><th>Type</th><th>Lease</th><th>Tags</th><th>Cluster</th><th>State</th><th></th></tr></thead><tbody>${rows}</tbody></table></section>`;
  }

  function renderPolicy() {
    return `<section class="card"><h2>ACL policy <span class="muted">v${esc(state.data.policyVersion)}</span></h2>
      <p class="muted">Declarative ACL/DNS policy JSON. Invalid selectors, actions, ports, or unknown groups are rejected by the control plane.</p>
      <textarea id="policy-text">${esc(JSON.stringify(state.data.policy, null, 2))}</textarea>
      <div class="form-row"><button type="button" id="save-policy">Save policy</button></div>
      <pre id="policy-error"></pre></section>`;
  }

  function renderDNS() {
    const rows = state.data.dns.map((r) =>
      `<tr><td>${esc(r.name)}</td><td>${esc(r.targetNodeId)}</td><td>${esc(r.targetIPv4)}</td>
       <td><button type="button" class="danger small" data-delete-dns="${esc(r.id)}">Delete</button></td></tr>`
    ).join("") || '<tr><td colspan="4" class="muted">No custom DNS records.</td></tr>';
    return `<section class="card"><h2>Custom MagicDNS records</h2>
      <form id="dns-form" class="form-row">
        <label>Name<input name="name" placeholder="guardian.fp.internal" required></label>
        <label>Target node ID<input name="targetNodeId" placeholder="optional"></label>
        <label>or target IPv4<input name="targetIPv4" placeholder="100.120.0.2"></label>
        <button type="submit">Add record</button>
      </form>
      <table><thead><tr><th>Name</th><th>Target node</th><th>Target IPv4</th><th></th></tr></thead><tbody>${rows}</tbody></table></section>`;
  }

  function renderContent() {
    if (state.tab === "new-tenant" || !state.tenant) {
      $("content").innerHTML = renderNewTenant();
      bindNewTenant();
      return;
    }
    let body = "";
    switch (state.tab) {
      case "nodes": body = renderNodes(); break;
      case "members": body = renderMembers(); break;
      case "invites": body = renderInvites(); break;
      case "keys": body = renderKeys(); break;
      case "policy": body = renderPolicy(); break;
      case "dns": body = renderDNS(); break;
      default: body = renderOverview();
    }
    $("content").innerHTML = renderTabs() + body;
    bindTabs();
    bindTabActions();
  }

  function bindNewTenant() {
    const form = $("create-tenant-form");
    if (!form) return;
    $("cancel-tenant").addEventListener("click", async () => {
      state.tab = "overview";
      await loadTenantData();
      render();
    });
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const fd = new FormData(form);
      const maxEndpoints = parseInt(fd.get("maxEndpoints"), 10);
      const body = { slug: fd.get("slug"), name: fd.get("name") || undefined };
      if (!Number.isNaN(maxEndpoints)) body.maxEndpoints = maxEndpoints;
      if (fd.get("domain")) body.domain = fd.get("domain");
      try {
        const created = await api("POST", "/v1/admin/tenants", body);
        flash("Created tenant " + created.tenant.id, "ok");
        await refreshTenants();
        state.tenant = created.tenant.id;
        state.tab = "overview";
        await loadTenantData();
        render();
      } catch (err) { flash(err.message, "error"); }
    });
  }

  function bindTabActions() {
    const t = encodeURIComponent(state.tenant || "");
    async function reload(message) {
      if (message) flash(message, "ok");
      await refreshTenants();
      await loadTenantData();
      render();
    }
    const on = (id, event, fn) => { const el = $(id); if (el) el.addEventListener(event, fn); };

    on("set-quota", "click", async () => {
      try {
        await api("PATCH", `/v1/admin/tenants/${t}`, { maxEndpoints: parseInt($("quota-input").value, 10) });
        await reload("Quota updated");
      } catch (err) { flash(err.message, "error"); }
    });
    on("suspend-tenant", "click", async () => {
      try { await api("PATCH", `/v1/admin/tenants/${t}`, { status: "suspended" }); await reload("Tenant suspended"); }
      catch (err) { flash(err.message, "error"); }
    });
    on("activate-tenant", "click", async () => {
      try { await api("PATCH", `/v1/admin/tenants/${t}`, { status: "active" }); await reload("Tenant activated"); }
      catch (err) { flash(err.message, "error"); }
    });
    on("delete-tenant", "click", async () => {
      if (!window.confirm(`Delete tenant ${state.tenant} and all of its nodes/keys?`)) return;
      try { await api("DELETE", `/v1/admin/tenants/${t}`); state.tenant = null; await refreshTenants(); await loadTenantData(); render(); flash("Tenant deleted", "ok"); }
      catch (err) { flash(err.message, "error"); }
    });

    document.querySelectorAll("[data-delete-node]").forEach((el) => el.addEventListener("click", async () => {
      if (!window.confirm("Revoke node " + el.getAttribute("data-delete-node") + "?")) return;
      try { await api("DELETE", `/v1/tenants/${t}/nodes/${encodeURIComponent(el.getAttribute("data-delete-node"))}`); await reload("Node revoked"); }
      catch (err) { flash(err.message, "error"); }
    }));
    document.querySelectorAll("[data-delete-member]").forEach((el) => el.addEventListener("click", async () => {
      try { await api("DELETE", `/v1/tenants/${t}/members/${encodeURIComponent(el.getAttribute("data-delete-member"))}`); await reload("Member removed"); }
      catch (err) { flash(err.message, "error"); }
    }));
    on("member-form", "submit", async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      try {
        await api("POST", `/v1/tenants/${t}/members`, { uid: fd.get("uid") || undefined, email: fd.get("email") || undefined, role: fd.get("role") });
        await reload("Member saved");
      } catch (err) { flash(err.message, "error"); }
    });
    on("invite-form", "submit", async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      const body = { role: fd.get("role") };
      if (fd.get("maxUses")) body.maxUses = parseInt(fd.get("maxUses"), 10);
      if (fd.get("ttlSec")) body.ttlSec = parseInt(fd.get("ttlSec"), 10);
      try {
        const created = await api("POST", `/v1/tenants/${t}/invites`, body);
        await reload();
        $("invite-result").innerHTML = `<p>Invite link:</p><pre>${esc(created.inviteUrl)}</pre>`;
      } catch (err) { flash(err.message, "error"); }
    });
    document.querySelectorAll("[data-revoke-invite]").forEach((el) => el.addEventListener("click", async () => {
      try { await api("DELETE", `/v1/tenants/${t}/invites/${encodeURIComponent(el.getAttribute("data-revoke-invite"))}`); await reload("Invite revoked"); }
      catch (err) { flash(err.message, "error"); }
    }));
    on("key-form", "submit", async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      const tags = String(fd.get("tags") || "").split(",").map((s) => s.trim()).filter(Boolean);
      try {
        const created = await api("POST", `/v1/tenants/${t}/auth-keys`, {
          reusable: fd.get("reusable") === "on",
          ephemeral: fd.get("ephemeral") === "on",
          tags,
          clusterName: fd.get("clusterName") || undefined,
        });
        await reload();
        $("key-result").innerHTML = `<p>Auth key (shown once):</p><pre>${esc(created.key)}</pre>`;
      } catch (err) { flash(err.message, "error"); }
    });
    document.querySelectorAll("[data-revoke-key]").forEach((el) => el.addEventListener("click", async () => {
      try { await api("DELETE", `/v1/tenants/${t}/auth-keys/${encodeURIComponent(el.getAttribute("data-revoke-key"))}`); await reload("Auth key revoked"); }
      catch (err) { flash(err.message, "error"); }
    }));
    on("save-policy", "click", async () => {
      const raw = $("policy-text").value;
      try {
        const updated = await api("PUT", `/v1/tenants/${t}/networks/default/policy`, raw);
        state.data.policy = updated.policy;
        state.data.policyVersion = updated.policyVersion;
        await reload("Policy saved (version " + updated.policyVersion + ")");
      } catch (err) { flash(err.message, "error"); }
    });
    on("dns-form", "submit", async (ev) => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      const body = { name: fd.get("name") };
      if (fd.get("targetNodeId")) body.targetNodeId = fd.get("targetNodeId");
      if (fd.get("targetIPv4")) body.targetIPv4 = fd.get("targetIPv4");
      try { await api("POST", `/v1/tenants/${t}/networks/default/dns-records`, body); await reload("DNS record added"); }
      catch (err) { flash(err.message, "error"); }
    });
    document.querySelectorAll("[data-delete-dns]").forEach((el) => el.addEventListener("click", async () => {
      try { await api("DELETE", `/v1/tenants/${t}/networks/default/dns-records/${encodeURIComponent(el.getAttribute("data-delete-dns"))}`); await reload("DNS record deleted"); }
      catch (err) { flash(err.message, "error"); }
    }));
  }

  function render() {
    renderMessage();
    showLoginIfNeeded();
    if (!isConnected()) return;
    $("app-view").classList.remove("hidden");
    renderTenantBar();
    renderContent();
  }

  async function connect(explicitToken) {
    const token = explicitToken !== undefined ? String(explicitToken || "").trim() : $("admin-token").value.trim();
    state.token = token;
    sessionStorage.setItem("fencepost_admin_token", state.token);
    if (!state.token) { flash("Enter an admin token or sign in with Firebase", "error"); return; }
    try {
      await refreshTenants();
      if (state.tenant) await loadTenantData();
      flash("Connected", "ok");
      render();
    } catch (err) {
      flash(err.message, "error");
      render();
    }
  }

  function wire() {
    $("save-token").addEventListener("click", () => connect());
    $("admin-token").addEventListener("keydown", (ev) => { if (ev.key === "Enter") connect(); });
    const fbBtn = $("firebase-login");
    if (fbBtn) fbBtn.addEventListener("click", signInWithFirebasePopup);
    $("approve-device").addEventListener("click", approvePendingDevice);
    $("disconnect").addEventListener("click", async () => {
      if (state.firebaseAuth) {
        try { await state.firebaseAuth.signOut(); } catch (_) { /* ignore */ }
      }
      state.token = "";
      sessionStorage.removeItem("fencepost_admin_token");
      state.tenants = [];
      state.tenant = null;
      state.data = {};
      flash("");
      render();
    });
  }

  async function boot() {
    wire();
    await loadConfig();
    const params = new URLSearchParams(window.location.search);
    if (params.get("code")) {
      state.pendingCode = params.get("code").trim().toUpperCase();
      $("approval-code").textContent = state.pendingCode;
    }
    render();
    if (state.token) {
      try {
        await refreshTenants();
        if (state.tenant) await loadTenantData();
        render();
      } catch (err) {
        flash(err.message, "error");
        render();
      }
    }
  }

  boot();
})();
