/* Fencepost Web Console — static SPA, no build step required. Loads runtime
 * config from /config.json, supports SSO via /auth/* or a break-glass admin
 * token, and talks to fencepost-control REST APIs. */
(function () {
  "use strict";

  const TOKEN_KEY = "fencepost_admin_token";

  // Shared Strata theme preference (same key and themes as Doctor/Guardian/MonoFS).
  const THEME_KEY = "strata.theme";
  const LEGACY_THEME_KEY = "fencepost.theme";
  const LANDING_THEME_KEY = "strata-theme";
  const THEMES = ["system", "midnight", "daylight", "graphite", "ocean", "forest"];

  const state = {
    config: { apiUrl: "", authMode: "invite", domain: "", oidc: null, firebase: null },
    token: "",
    ssoUser: null,
    tenants: [],
    tenant: null,
    view: "dashboard",
    data: {},
    message: null,
    messageTimer: null,
    pendingCode: "",
    firebaseAuth: null,
    samples: [],
    booted: false,
  };

  try { state.token = sessionStorage.getItem(TOKEN_KEY) || ""; } catch (_) { state.token = ""; }

  const $ = (id) => document.getElementById(id);

  function isTheme(value) {
    return THEMES.indexOf(value) !== -1;
  }

  function resolveTheme(theme) {
    if (theme !== "system") return isTheme(theme) ? theme : "midnight";
    try {
      return window.matchMedia("(prefers-color-scheme: light)").matches ? "daylight" : "midnight";
    } catch (_) {
      return "midnight";
    }
  }

  function readStoredTheme() {
    try {
      const stored = localStorage.getItem(THEME_KEY);
      if (isTheme(stored)) return stored;
      for (const key of [LEGACY_THEME_KEY, LANDING_THEME_KEY]) {
        const legacy = localStorage.getItem(key);
        if (isTheme(legacy) && legacy !== "system") {
          try { localStorage.setItem(THEME_KEY, legacy); } catch (_) { /* ignore */ }
          return legacy;
        }
      }
    } catch (_) { /* localStorage unavailable */ }
    return "system";
  }

  function syncThemePickers(theme) {
    document.querySelectorAll(".theme-select").forEach((select) => {
      if (select.value !== theme) select.value = theme;
    });
  }

  function applyTheme(theme, persist) {
    const next = isTheme(theme) ? theme : "system";
    const resolved = resolveTheme(next);
    document.documentElement.setAttribute("data-theme", resolved);
    document.documentElement.dataset.themePreference = next;
    if (persist !== false) {
      try { localStorage.setItem(THEME_KEY, next); } catch (_) { /* ignore */ }
    }
    syncThemePickers(next);
    window.dispatchEvent(new CustomEvent("strata:themechange", {
      detail: { preference: next, resolved },
    }));
  }

  function initTheme() {
    const initial = readStoredTheme();
    applyTheme(initial, false);
    document.querySelectorAll(".theme-select").forEach((select) => {
      select.addEventListener("change", () => applyTheme(select.value));
    });
    window.addEventListener("storage", (event) => {
      if (!event.key || event.key === THEME_KEY || event.key === LEGACY_THEME_KEY || event.key === LANDING_THEME_KEY) {
        applyTheme(readStoredTheme(), false);
      }
    });
    window.addEventListener("strata:themechange", (event) => {
      const detail = event && event.detail;
      if (detail && detail.preference) syncThemePickers(detail.preference);
    });
    try {
      const media = window.matchMedia("(prefers-color-scheme: light)");
      media.addEventListener?.("change", () => {
        if (readStoredTheme() === "system") applyTheme("system", false);
      });
    } catch (_) { /* matchMedia unavailable */ }
  }

  const ICON_PATHS = {
    grid: '<rect x="3" y="3" width="7" height="7"></rect><rect x="14" y="3" width="7" height="7"></rect><rect x="14" y="14" width="7" height="7"></rect><rect x="3" y="14" width="7" height="7"></rect>',
    users: '<path d="M16 18a4 4 0 0 0-8 0"></path><circle cx="12" cy="10" r="4"></circle><path d="M22 18a4 4 0 0 0-3-3.87"></path><path d="M16 3.13a4 4 0 0 1 0 7.75"></path>',
    server: '<rect x="2" y="2" width="20" height="8" rx="2" ry="2"></rect><rect x="2" y="14" width="20" height="8" rx="2" ry="2"></rect><line x1="6" y1="6" x2="6.01" y2="6"></line><line x1="6" y1="18" x2="6.01" y2="18"></line>',
    globe: '<circle cx="12" cy="12" r="10"></circle><line x1="2" y1="12" x2="22" y2="12"></line><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"></path>',
    link: '<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"></path><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"></path>',
    key: '<path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"></path>',
    shield: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path><path d="m9 12 2 2 4-4"></path>',
    dns: '<circle cx="12" cy="12" r="10"></circle><path d="M2 12h20"></path><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"></path>',
    lock: '<rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect><path d="M7 11V7a5 5 0 0 1 10 0v4"></path>',
    activity: '<polyline points="22 12 18 12 15 21 9 3 6 12 2 12"></polyline>',
    quota: '<path d="M3 3v18h18"></path><path d="m7 15 4-4 3 3 5-6"></path>',
    gate: '<path d="M4 21V8l8-5 8 5v13"></path><path d="M9 21v-7h6v7"></path>',
    bell: '<path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"></path><path d="M13.73 21a2 2 0 0 1-3.46 0"></path>',
  };

  function icon(name, cls) {
    return '<svg class="' + (cls || "") + '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
      (ICON_PATHS[name] || ICON_PATHS.grid) + "</svg>";
  }

  const NAV_GROUPS = [
    {
      label: "Workspace",
      items: [
        ["dashboard", "Dashboard", "grid"],
        ["nodes", "Nodes", "users"],
        ["gateways", "Gateways", "server"],
        ["peers", "Client Peers", "globe"],
      ],
    },
    {
      label: "Access",
      items: [
        ["invites", "Invites", "link"],
        ["keys", "Auth Keys", "key"],
        ["members", "Members", "shield"],
      ],
    },
    {
      label: "Network",
      items: [
        ["dns", "MeshDNS", "dns"],
        ["policy", "ACL Policy", "lock"],
      ],
    },
  ];

  const VIEW_META = {
    dashboard: ["Dashboard", "Fleet overview and live mesh presence"],
    nodes: ["Nodes", "All enrolled peers in the selected tenant"],
    gateways: ["Gateways", "Cluster connectors and gateway peers"],
    peers: ["Client Peers", "User devices and other non-gateway peers"],
    invites: ["Invites", "Create and revoke enrollment invite links"],
    keys: ["Auth Keys", "Pre-authorized keys for headless and ephemeral nodes"],
    members: ["Members", "Tenant roles for SSO users"],
    dns: ["MeshDNS", "Built-in mesh names and custom overrides"],
    policy: ["ACL Policy", "Declarative peer ACL and traffic policy"],
    "new-tenant": ["New tenant", "Provision a new isolated mesh network"],
  };

  function esc(value) {
    return String(value == null ? "" : value).replace(/[&<>"']/g, (ch) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
    }[ch]));
  }

  function apiBase() {
    let base = (state.config.apiUrl || "").trim();
    if (!base && window.location.protocol.startsWith("http")) base = window.location.origin;
    return base.replace(/\/+$/, "");
  }

  async function api(method, path, body) {
    const headers = { Accept: "application/json" };
    if (state.token) headers.Authorization = "Bearer " + state.token;
    if (body !== undefined) headers["Content-Type"] = "application/json";
    const resp = await fetch(apiBase() + path, {
      method,
      headers,
      credentials: "same-origin",
      body: body === undefined ? undefined : (typeof body === "string" ? body : JSON.stringify(body)),
    });
    const text = await resp.text();
    let data = null;
    if (text) {
      try { data = JSON.parse(text); } catch (_) { data = text; }
    }
    if (!resp.ok) {
      const msg = data && data.message ? data.message : (typeof data === "string" && data.trim() ? data.trim() : resp.statusText);
      const err = new Error(msg || ("HTTP " + resp.status));
      err.code = data && data.error ? data.error : "http_error";
      err.status = resp.status;
      throw err;
    }
    return data;
  }

  function flash(text, kind) {
    if (state.messageTimer) {
      clearTimeout(state.messageTimer);
      state.messageTimer = null;
    }
    state.message = text ? { text, kind: kind || "" } : null;
    renderMessage();
    if (text) {
      state.messageTimer = setTimeout(() => {
        state.message = null;
        state.messageTimer = null;
        renderMessage();
      }, kind === "error" ? 9000 : 5000);
    }
  }

  function renderMessage() {
    const el = $("message");
    if (!el) return;
    if (!state.message) {
      el.className = "toast hidden";
      el.textContent = "";
      return;
    }
    el.className = "toast " + (state.message.kind || "");
    el.textContent = state.message.text;
  }

  function fmtDate(value) {
    if (!value || String(value).startsWith("0001-01-01")) return "—";
    const d = new Date(value);
    if (!Number.isFinite(d.getTime())) return esc(value);
    const diff = Date.now() - d.getTime();
    if (diff < 0) return d.toLocaleString();
    const mins = Math.floor(diff / 60000);
    if (mins < 1) return "just now";
    if (mins < 60) return mins + "m ago";
    const hrs = Math.floor(mins / 60);
    if (hrs < 24) return hrs + "h ago";
    const days = Math.floor(hrs / 24);
    if (days < 14) return days + "d ago";
    return d.toLocaleDateString();
  }

  function isExpired(value) {
    if (!value) return false;
    const d = new Date(value);
    return Number.isFinite(d.getTime()) && d.getTime() < Date.now();
  }

  function isGatewayNode(n) {
    if (!n) return false;
    if (n.clusterName) return true;
    if (String(n.os || "").toLowerCase() === "k8s") return true;
    return (n.tags || []).some((t) => String(t).toLowerCase().includes("strata-cluster"));
  }

  function tenantById(id) {
    return state.tenants.find((x) => x.id === id) || null;
  }

  function currentTenant() {
    return tenantById(state.tenant) || { id: state.tenant, name: state.tenant };
  }

  function quotaValues() {
    const t = currentTenant();
    const q = state.data.quota || {};
    const used = Number.isFinite(Number(q.used)) ? Number(q.used) : Number(t.activeEndpointCount || 0);
    const limit = Number.isFinite(Number(q.limit)) ? Number(q.limit) : Number(t.maxEndpoints);
    return { used, limit: Number.isFinite(limit) ? limit : -1 };
  }

  function limitLabel(limit) {
    return Number(limit) < 0 ? "∞" : esc(limit);
  }

  function firebaseConfigured() {
    const f = state.config.firebase || {};
    return Boolean(f.apiKey && f.authDomain && f.projectId);
  }

  function oidcConfigured() {
    const o = state.config.oidc || {};
    return state.config.authMode === "oidc" || Boolean(o.loginUrl);
  }

  async function loadConfig() {
    try {
      const resp = await fetch("./config.json", { cache: "no-store", credentials: "same-origin" });
      if (resp.ok) {
        const cfg = await resp.json();
        state.config = Object.assign(state.config, cfg || {});
      }
    } catch (_) { /* fall back to same-origin API */ }
    const parts = [];
    parts.push("API: " + (apiBase() ? apiBase().replace(/^https?:\/\//, "") : "same origin"));
    parts.push("auth: " + (oidcConfigured() ? ((state.config.oidc || {}).providerName || "SSO") : (state.config.authMode || "invite")));
    if (state.config.domain) parts.push("domain: " + state.config.domain);
    const summary = parts.join(" · ");
    if ($("config-summary")) $("config-summary").textContent = summary;
    if ($("sidebar-meta")) $("sidebar-meta").textContent = summary;
    configureLoginUI();
  }

  function configureLoginUI() {
    const ssoBox = $("login-sso");
    const ssoBtn = $("sso-login");
    const ssoLabel = $("sso-login-label");
    const enabled = oidcConfigured();
    if (ssoBox) ssoBox.classList.toggle("hidden", !enabled);
    if (enabled && ssoLabel) {
      const provider = (state.config.oidc || {}).providerName || "SSO";
      ssoLabel.textContent = "Sign in with " + provider;
    }
    const divider = document.querySelector(".token-login .divider span");
    if (divider) divider.textContent = enabled ? "or use a platform admin token" : "platform admin token";
    const fbBtn = $("firebase-login");
    if (fbBtn) {
      const fbEnabled = firebaseConfigured();
      fbBtn.classList.toggle("hidden", !fbEnabled);
      if (fbEnabled) {
        const provider = (state.config.firebase.provider || "google").toLowerCase();
        fbBtn.textContent = "Sign in with Firebase (" + provider + ")";
      }
    }
    if (ssoBtn) ssoBtn.disabled = false;
  }

  function startSSO() {
    const cfg = state.config.oidc || {};
    const base = cfg.loginUrl || "/auth/login";
    const next = window.location.pathname + window.location.search;
    const sep = base.includes("?") ? "&" : "?";
    window.location.href = base + sep + "next=" + encodeURIComponent(next);
  }

  async function fetchSession() {
    if (!oidcConfigured()) return null;
    const url = (state.config.oidc || {}).sessionUrl || "/auth/session";
    try {
      const resp = await fetch(url, { headers: { Accept: "application/json" }, credentials: "same-origin", cache: "no-store" });
      if (!resp.ok) return null;
      return await resp.json();
    } catch (_) {
      return null;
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
        flash("Email/password sign-in is not enabled in the popup flow; configure Google or GitHub or use the admin token", "error");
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
    return Boolean(apiBase() && (state.ssoUser || state.token));
  }

  function renderUserChip() {
    const chip = $("user-chip");
    if (!chip) return;
    if (!isConnected()) {
      chip.classList.add("hidden");
      return;
    }
    chip.classList.remove("hidden");
    const display = state.ssoUser
      ? (state.ssoUser.email || state.ssoUser.preferred_username || state.ssoUser.name || state.ssoUser.subject || "Signed in")
      : "Admin token";
    const role = state.ssoUser ? ((state.config.oidc || {}).providerName || "SSO") : "break-glass token";
    if ($("user-name")) $("user-name").textContent = display;
    if ($("user-role")) $("user-role").textContent = role;
    if ($("user-avatar")) $("user-avatar").textContent = String(display || "A").trim().charAt(0).toUpperCase() || "A";
  }

  function renderLoginState() {
    const note = $("login-code-note");
    if (note) {
      note.classList.toggle("hidden", !state.pendingCode);
      note.textContent = state.pendingCode
        ? "Device login code " + state.pendingCode + " — sign in to approve this device."
        : "";
    }
    const tokenInput = $("admin-token");
    if (tokenInput) tokenInput.value = state.token;
    configureLoginUI();
  }

  async function refreshTenants() {
    state.tenants = await api("GET", "/v1/admin/tenants").then((d) => (d && d.tenants) || []);
    if (!state.tenant || !state.tenants.some((t) => t.id === state.tenant)) {
      state.tenant = state.tenants.length ? state.tenants[0].id : null;
    }
  }

  async function loadTenantData() {
    state.data = {};
    if (!state.tenant) return;
    const t = encodeURIComponent(state.tenant);
    const [quota, members, invites, keys, nodes, policy, dns, meshDns] = await Promise.all([
      api("GET", `/v1/tenants/${t}/quota`),
      api("GET", `/v1/tenants/${t}/members`),
      api("GET", `/v1/tenants/${t}/invites`),
      api("GET", `/v1/tenants/${t}/auth-keys`),
      api("GET", `/v1/tenants/${t}/nodes`),
      api("GET", `/v1/tenants/${t}/networks/default/policy`),
      api("GET", `/v1/tenants/${t}/networks/default/dns-records`),
      api("GET", `/v1/tenants/${t}/networks/default/meshdns`).catch(() => null),
    ]);
    state.data = {
      quota: quota || {},
      members: (members && members.members) || [],
      invites: (invites && invites.invites) || [],
      keys: (keys && keys.authKeys) || [],
      nodes: (nodes && nodes.nodes) || [],
      policy: (policy && policy.policy) || {},
      policyVersion: policy && policy.policyVersion,
      dns: (dns && dns.records) || [],
      meshdns: meshDns || null,
    };
  }

  async function loadWorkspace() {
    await refreshTenants();
    if (state.tenant) await loadTenantData();
  }

  async function connect(explicitToken) {
    const token = explicitToken !== undefined ? String(explicitToken || "").trim() : ($("admin-token") ? $("admin-token").value.trim() : "");
    if (!token) {
      flash("Enter an admin token or sign in with SSO", "error");
      return;
    }
    state.token = token;
    try { sessionStorage.setItem(TOKEN_KEY, state.token); } catch (_) { /* ignore */ }
    try {
      await loadWorkspace();
      flash("Connected", "ok");
      render();
    } catch (err) {
      state.token = "";
      state.tenants = [];
      state.tenant = null;
      state.data = {};
      try { sessionStorage.removeItem(TOKEN_KEY); } catch (_) { /* ignore */ }
      flash(err.status === 401 ? "Admin token rejected" : err.message, "error");
      render();
    }
  }

  function renderNav() {
    const nav = $("nav");
    if (!nav) return;
    const d = state.data || {};
    const counts = {
      nodes: (d.nodes || []).length || "",
      invites: (d.invites || []).filter((i) => !i.revoked).length || "",
      keys: (d.keys || []).filter((k) => !k.revoked).length || "",
    };
    nav.innerHTML = NAV_GROUPS.map((group) =>
      `<div class="nav-group"><div class="nav-group-label">${esc(group.label)}</div>` +
      group.items.map(([id, label, ic]) =>
        `<button type="button" class="nav-item ${state.view === id ? "active" : ""}" data-view="${id}">` +
        icon(ic) + `<span>${esc(label)}</span>` +
        (counts[id] ? `<span class="nav-count">${esc(counts[id])}</span>` : "") +
        `</button>`
      ).join("") + "</div>"
    ).join("");
    nav.querySelectorAll("[data-view]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        state.view = btn.getAttribute("data-view");
        if (isConnected() && state.tenant && !state.data.nodes && state.view !== "new-tenant") {
          try { await loadTenantData(); } catch (err) { flash(err.message, "error"); }
        }
        render();
      });
    });
  }

  function renderTenantControls() {
    const switcher = $("tenant-switcher");
    const select = $("tenant-select");
    const newBtn = $("new-tenant-btn");
    if (!switcher || !select) return;
    const hasTenants = state.tenants.length > 0;
    switcher.classList.toggle("hidden", !hasTenants);
    if (newBtn) newBtn.classList.toggle("hidden", state.view === "new-tenant");
    select.innerHTML = state.tenants.map((t) =>
      `<option value="${esc(t.id)}" ${t.id === state.tenant ? "selected" : ""}>${esc(t.id)}${t.name && t.name !== t.id ? " — " + esc(t.name) : ""}</option>`
    ).join("");
  }

  function statusBadge(online) {
    return online
      ? '<span class="badge ok"><span class="badge-dot"></span>Active</span>'
      : '<span class="badge"><span class="badge-dot"></span>Offline</span>';
  }

  function roleBadge(node) {
    return isGatewayNode(node)
      ? '<span class="badge info">Gateway</span>'
      : '<span class="badge">Peer</span>';
  }

  function emptyRow(cols, message) {
    return `<tr class="empty-row"><td colspan="${cols}">${esc(message)}</td></tr>`;
  }

  function renderActivityChart(nodes) {
    const online = nodes.filter((n) => n.online).length;
    state.samples.push(online);
    if (state.samples.length > 24) state.samples.shift();
    const total = Math.max(nodes.length, 1);
    let values = state.samples.slice();
    if (values.length === 1) values = [values[0], values[0]];
    const width = 800, height = 220, padX = 4, padTop = 18, padBottom = 24;
    const max = Math.max(total, ...values.map((v) => Number(v) || 0), 1);
    const usableW = width - padX * 2;
    const usableH = height - padTop - padBottom;
    const pts = values.map((v, i) => {
      const x = padX + (values.length === 1 ? usableW / 2 : (i / (values.length - 1)) * usableW);
      const y = padTop + usableH - (Math.max(0, Number(v) || 0) / max) * usableH;
      return [x, y];
    });
    const line = pts.map((p, i) => (i === 0 ? "M" : "L") + p[0].toFixed(1) + " " + p[1].toFixed(1)).join(" ");
    const area = line + ` L ${pts[pts.length - 1][0].toFixed(1)} ${height - padBottom} L ${pts[0][0].toFixed(1)} ${height - padBottom} Z`;
    const grid = [0, .25, .5, .75, 1].map((f) => {
      const y = padTop + usableH * f;
      return `<line x1="0" y1="${y.toFixed(1)}" x2="${width}" y2="${y.toFixed(1)}" stroke="var(--strata-chart-grid)" stroke-width="1" stroke-dasharray="4 4"></line>`;
    }).join("");
    return `<div class="chart-container">
      <svg viewBox="0 0 ${width} ${height}" preserveAspectRatio="none" role="img" aria-label="Online peers history">
        <defs>
          <linearGradient id="activityGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="var(--strata-chart-1)" stop-opacity="0.28"></stop>
            <stop offset="100%" stop-color="var(--strata-chart-2)" stop-opacity="0"></stop>
          </linearGradient>
        </defs>
        ${grid}
        <path d="${area}" fill="url(#activityGrad)"></path>
        <path d="${line}" fill="none" stroke="var(--strata-chart-1)" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"></path>
        ${pts.map((p) => `<circle cx="${p[0].toFixed(1)}" cy="${p[1].toFixed(1)}" r="2.6" fill="var(--strata-bg)" stroke="var(--strata-chart-1)" stroke-width="1.8"></circle>`).join("")}
      </svg>
    </div>
    <div class="chart-caption"><span>Online peers · ${online} of ${nodes.length}</span><span>${values.length} sample${values.length === 1 ? "" : "s"} this session</span></div>`;
  }

  function renderGatewayHealth(nodes) {
    const gateways = nodes.filter(isGatewayNode);
    if (!gateways.length) {
      return `<div class="empty-state"><strong>No gateway nodes</strong><p>Nodes enrolled with a cluster name or cluster tag appear here.</p></div>`;
    }
    return `<div class="gateway-list">` + gateways.slice(0, 8).map((g) => {
      const pct = g.online ? 100 : 0;
      const cls = g.online ? "" : " bad";
      return `<div class="gateway-item">
        <div class="gateway-info">
          <span class="gateway-name">${esc(g.hostname || g.id)}</span>
          <span class="gateway-pct">${pct}%</span>
        </div>
        <div class="progress-track"><div class="progress-fill${cls}" style="width:${pct}%"></div></div>
      </div>`;
    }).join("") + `</div>`;
  }

  function renderKpi(label, iconName, value, sub, progressHtml) {
    return `<div class="kpi-card">
      <div class="kpi-header">
        <span class="kpi-title">${icon(iconName)}${esc(label)}</span>
        <span class="status-dot"></span>
      </div>
      <div class="kpi-value">${value}</div>
      ${sub ? `<div class="kpi-sub">${sub}</div>` : ""}
      ${progressHtml || ""}
    </div>`;
  }

  function renderDashboard() {
    const t = currentTenant();
    if (!state.tenant) {
      return `<section class="card"><div class="empty-state">
        <strong>No tenants yet</strong>
        <p>Create your first tenant to start enrolling devices and issuing invites.</p>
        <button type="button" class="btn primary" id="create-first-tenant">Create tenant</button>
      </div></section>`;
    }
    const d = state.data;
    const nodes = d.nodes || [];
    const online = nodes.filter((n) => n.online).length;
    const gateways = nodes.filter(isGatewayNode);
    const gwOnline = gateways.filter((g) => g.online).length;
    const q = quotaValues();
    const quotaPct = q.limit < 0 ? 0 : Math.min(100, Math.round((q.used / Math.max(q.limit, 1)) * 100));
    const keys = d.keys || [];
    const activeKeys = keys.filter((k) => !k.revoked).length;
    const invites = d.invites || [];
    const activeInvites = invites.filter((i) => !i.revoked && !isExpired(i.expiresAt)).length;
    const quotaSub = q.limit < 0 ? "unlimited endpoints" : `${quotaPct}% of ${esc(q.limit)} endpoint quota`;

    const peerRows = nodes.slice(0, 10).map((n) =>
      `<tr>
        <td><div class="cell-main"><span class="peer-name">${esc(n.hostname || n.id)}</span></div><small class="muted mono">${esc(n.id)}</small></td>
        <td><span class="mono">${esc(n.ipv4 || "—")}</span><br><small class="muted">${esc(n.os || "—")}</small></td>
        <td>${roleBadge(n)}${n.clusterName ? `<br><small class="muted">${esc(n.clusterName)}</small>` : ""}</td>
        <td>${statusBadge(n.online)}</td>
        <td>${esc(fmtDate(n.lastSeen))}</td>
      </tr>`
    ).join("");
    const peerTable = peerRows || emptyRow(5, "No nodes enrolled yet. Create an invite to onboard your first device.");
    const statusBadgeClass = t.status === "active" ? "ok" : "warn";

    return `<div class="view-stack">
      <section class="kpi-grid">
        ${renderKpi("Active Nodes", "activity", `${online} <span class="muted" style="font-size:14px;font-weight:600">/ ${nodes.length}</span>`, nodes.length ? "live peer presence" : "no peers enrolled", `<div class="kpi-progress"><span style="width:${nodes.length ? Math.round((online / nodes.length) * 100) : 0}%"></span></div>`)}
        ${renderKpi("Endpoint Quota", "quota", `${esc(q.used)} <span class="muted" style="font-size:14px;font-weight:600">/ ${limitLabel(q.limit)}</span>`, quotaSub, `<div class="kpi-progress"><span style="width:${q.limit < 0 ? 4 : quotaPct}%"></span></div>`)}
        ${renderKpi("Gateways", "server", `${gwOnline} <span class="muted" style="font-size:14px;font-weight:600">/ ${gateways.length}</span>`, gateways.length ? "cluster connectors online" : "no gateway nodes")}
        ${renderKpi("Access Credentials", "key", `${activeKeys} <span class="muted" style="font-size:14px;font-weight:600">keys</span>`, `${activeInvites} active invite${activeInvites === 1 ? "" : "s"} · ${(d.members || []).length} member${(d.members || []).length === 1 ? "" : "s"}`)}
      </section>

      <section class="middle-row">
        <div class="card">
          <div class="card-head"><h2 class="panel-title">Peer Activity</h2><span class="badge info">${esc(state.config.domain || "mesh")}</span></div>
          ${renderActivityChart(nodes)}
        </div>
        <div class="card">
          <div class="card-head"><h2 class="panel-title">Gateway Health</h2><span class="muted small">${gwOnline}/${gateways.length} online</span></div>
          ${renderGatewayHealth(nodes)}
        </div>
      </section>

      <section class="card table-card">
        <div class="table-header-container">
          <h2 class="panel-title">Live VPN Peer Table</h2>
          <button type="button" class="btn ghost small" data-goto="nodes">View all ${nodes.length ? "(" + nodes.length + ")" : ""}</button>
        </div>
        <div class="table-wrapper">
          <table>
            <thead><tr><th>Peer</th><th>Address</th><th>Role</th><th>Status</th><th>Last seen</th></tr></thead>
            <tbody>${peerTable}</tbody>
          </table>
        </div>
      </section>

      <section class="card">
        <div class="card-head"><h2>Tenant controls</h2><span class="badge ${statusBadgeClass}">${esc(t.status || "unknown")}</span></div>
        <div class="tenant-status-row">
          <span>Tenant <strong>${esc(t.name || t.id || "")}</strong> <span class="mono muted">(${esc(t.id || "")})</span></span>
          <span>Quota <strong>${esc(q.used)} / ${limitLabel(q.limit)}</strong></span>
          <span>Networks <strong>${esc(t.maxNetworks == null ? "—" : t.maxNetworks)}</strong></span>
        </div>
        <div class="tenant-controls">
          <label class="field" for="quota-input">Max endpoints
            <input id="quota-input" type="number" value="${esc(t.maxEndpoints)}">
          </label>
          <button type="button" class="btn primary" id="set-quota">Update quota</button>
          ${t.status === "active"
            ? '<button type="button" class="btn secondary" id="suspend-tenant">Suspend tenant</button>'
            : '<button type="button" class="btn secondary" id="activate-tenant">Activate tenant</button>'}
          <button type="button" class="btn danger" id="delete-tenant">Delete tenant</button>
        </div>
      </section>
    </div>`;
  }

  function renderNodeRows(nodes, includeRole) {
    if (!nodes.length) return emptyRow(includeRole ? 7 : 8, "No nodes match this view.");
    return nodes.map((n) => {
      const tags = (n.tags || []).map((tag) => `<span class="tag">${esc(tag)}</span>`).join("");
      return `<tr>
        <td><div class="cell-stack"><span class="peer-name">${esc(n.hostname || n.id)}</span><small class="mono">${esc(n.id)}</small></div></td>
        <td><div class="cell-stack"><span class="mono">${esc(n.ipv4 || "—")}</span><small>${esc(n.os || "—")}</small></div></td>
        ${includeRole ? `<td>${roleBadge(n)}${n.clusterName ? `<br><small class="muted">${esc(n.clusterName)}</small>` : ""}</td>` : `<td>${n.clusterName ? esc(n.clusterName) : "—"}</td>`}
        <td>${statusBadge(n.online)}</td>
        <td><div class="tag-list">${tags || '<span class="muted">—</span>'}</div></td>
        <td>${esc(fmtDate(n.lastSeen))}</td>
        ${includeRole ? "" : `<td><span class="mono">${esc(n.ipv6 || "—")}</span></td>`}
        <td><div class="cell-actions"><button type="button" class="btn danger small" data-delete-node="${esc(n.id)}">Revoke</button></div></td>
      </tr>`;
    }).join("");
  }

  function renderNodesView(kind) {
    const nodes = (state.data.nodes || []).filter((n) => {
      if (kind === "gateways") return isGatewayNode(n);
      if (kind === "peers") return !isGatewayNode(n);
      return true;
    });
    const title = kind === "gateways" ? "Gateways" : kind === "peers" ? "Client Peers" : "Enrolled Nodes";
    const description = kind === "gateways"
      ? "Cluster-named and tagged gateway peers."
      : kind === "peers"
        ? "User devices and non-gateway peers."
        : "Every device or connector enrolled in this tenant.";
    const includeRole = kind === "nodes";
    const head = includeRole
      ? "<tr><th>Node</th><th>Address</th><th>Role</th><th>Status</th><th>Tags</th><th>Last seen</th><th></th></tr>"
      : "<tr><th>Node</th><th>Address</th><th>Cluster</th><th>Status</th><th>Tags</th><th>Last seen</th><th>IPv6</th><th></th></tr>";
    return `<div class="view-stack">
      <section class="card table-card">
        <div class="table-header-container">
          <div><h2>${esc(title)}</h2><p class="card-desc">${esc(description)}</p></div>
          <span class="badge info">${nodes.length} node${nodes.length === 1 ? "" : "s"}</span>
        </div>
        <div class="table-wrapper">
          <table><thead>${head}</thead><tbody>${renderNodeRows(nodes, includeRole)}</tbody></table>
        </div>
      </section>
    </div>`;
  }

  function renderMembers() {
    const members = state.data.members || [];
    const rows = members.map((m) =>
      `<tr>
        <td><span class="peer-name">${esc(m.email || m.uid)}</span><br><small class="mono muted">${esc(m.uid)}</small></td>
        <td><span class="badge ${m.role === "tenant_admin" ? "info" : ""}">${esc(m.role)}</span></td>
        <td><div class="cell-actions"><button type="button" class="btn danger small" data-delete-member="${esc(m.uid)}">Remove</button></div></td>
      </tr>`
    ).join("") || emptyRow(3, "No tenant members yet.");
    return `<div class="view-stack">
      <section class="card">
        <div class="card-head"><h2>Add or update member</h2></div>
        <p class="card-desc">Grant an SSO user access to this tenant. The subject matches email, preferred username, or IdP subject.</p>
        <form id="member-form" class="form-row">
          <label class="field">UID<input name="uid" placeholder="alice@example.com"></label>
          <label class="field">Email<input name="email" type="email" placeholder="alice@example.com"></label>
          <label class="field narrow">Role<select name="role"><option value="member">member</option><option value="tenant_admin">tenant_admin</option></select></label>
          <button type="submit" class="btn primary">Add / update</button>
        </form>
      </section>
      <section class="card table-card">
        <div class="table-header-container"><h2 class="panel-title">Members &amp; roles</h2><span class="badge">${members.length}</span></div>
        <div class="table-wrapper"><table><thead><tr><th>User</th><th>Role</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>
      </section>
    </div>`;
  }

  function renderInvites() {
    const invites = state.data.invites || [];
    const rows = invites.map((i) => {
      const expired = isExpired(i.expiresAt);
      const stateHtml = i.revoked
        ? '<span class="badge bad">revoked</span>'
        : expired ? '<span class="badge warn">expired</span>' : '<span class="badge ok">active</span>';
      return `<tr>
        <td><span class="mono">${esc(i.id)}</span></td>
        <td><span class="badge">${esc(i.role)}</span></td>
        <td>${esc(i.uses)} / ${i.maxUses < 0 ? "∞" : esc(i.maxUses)}</td>
        <td>${esc(fmtDate(i.expiresAt))}</td>
        <td>${stateHtml}</td>
        <td><div class="cell-actions"><button type="button" class="btn danger small" data-revoke-invite="${esc(i.id)}">Revoke</button></div></td>
      </tr>`;
    }).join("") || emptyRow(6, "No invites yet. Create one to onboard a device.");
    return `<div class="view-stack">
      <section class="card">
        <div class="card-head"><h2>Create invite</h2><span class="badge info">fencepost://join</span></div>
        <p class="card-desc">Invite links can be pasted into the Windows installer or used with <code>fencepost join</code>.</p>
        <form id="invite-form" class="form-row">
          <label class="field narrow">Max uses<input name="maxUses" type="number" value="1" min="1"></label>
          <label class="field narrow">Role<select name="role"><option value="member">member</option><option value="tenant_admin">tenant_admin</option></select></label>
          <label class="field">TTL seconds<input name="ttlSec" type="number" placeholder="86400"></label>
          <button type="submit" class="btn primary">Create invite</button>
        </form>
        <div id="invite-result"></div>
      </section>
      <section class="card table-card">
        <div class="table-header-container"><h2 class="panel-title">Invites</h2><span class="badge">${invites.length}</span></div>
        <div class="table-wrapper"><table><thead><tr><th>ID</th><th>Role</th><th>Uses</th><th>Expires</th><th>State</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>
      </section>
    </div>`;
  }

  function renderKeys() {
    const keys = state.data.keys || [];
    const rows = keys.map((k) =>
      `<tr>
        <td><span class="mono">${esc(k.id)}</span></td>
        <td>${k.reusable ? '<span class="badge info">reusable</span>' : '<span class="badge">single-use</span>'}</td>
        <td>${k.ephemeral ? "ephemeral" : "persistent"}</td>
        <td><div class="tag-list">${(k.tags || []).map((tag) => `<span class="tag">${esc(tag)}</span>`).join("") || '<span class="muted">—</span>'}</div></td>
        <td>${esc(k.clusterName || "—")}</td>
        <td>${k.revoked ? '<span class="badge bad">revoked</span>' : '<span class="badge ok">active</span>'}</td>
        <td><div class="cell-actions"><button type="button" class="btn danger small" data-revoke-key="${esc(k.id)}">Revoke</button></div></td>
      </tr>`
    ).join("") || emptyRow(7, "No auth keys yet.");
    return `<div class="view-stack">
      <section class="card">
        <div class="card-head"><h2>Create auth key</h2><span class="badge info">shown once</span></div>
        <p class="card-desc">Use auth keys for unattended connectors, servers, or ephemeral workloads.</p>
        <form id="key-form" class="form-row">
          <label class="field">Tags<input name="tags" placeholder="tag:server,tag:cluster"></label>
          <label class="field">Cluster name<input name="clusterName" placeholder="strata-dev"></label>
          <label class="field narrow"><span>Reusable</span><input name="reusable" type="checkbox" checked></label>
          <label class="field narrow"><span>Ephemeral</span><input name="ephemeral" type="checkbox"></label>
          <button type="submit" class="btn primary">Create key</button>
        </form>
        <div id="key-result"></div>
      </section>
      <section class="card table-card">
        <div class="table-header-container"><h2 class="panel-title">Auth keys</h2><span class="badge">${keys.length}</span></div>
        <div class="table-wrapper"><table><thead><tr><th>ID</th><th>Type</th><th>Lease</th><th>Tags</th><th>Cluster</th><th>State</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>
      </section>
    </div>`;
  }

  function renderPolicy() {
    return `<div class="view-stack">
      <section class="card">
        <div class="card-head"><h2>ACL policy</h2><span class="badge info">version ${esc(state.data.policyVersion == null ? "—" : state.data.policyVersion)}</span></div>
        <p class="card-desc">Declarative ACL and DNS policy JSON. Invalid selectors, actions, ports, or unknown groups are rejected by the control plane.</p>
        <div class="field" style="margin-top:12px">
          <textarea id="policy-text" spellcheck="false">${esc(JSON.stringify(state.data.policy || {}, null, 2))}</textarea>
        </div>
        <div class="form-row"><button type="button" id="save-policy" class="btn primary">Save policy</button></div>
      </section>
    </div>`;
  }

  function meshDnsSourceBadge(source) {
    switch (source) {
      case "cluster-alias": return '<span class="badge info">Strata alias</span>';
      case "cluster-internal": return '<span class="badge">Cluster internal</span>';
      case "node": return '<span class="badge ok">Enrolled node</span>';
      case "custom": return '<span class="badge warn">Custom override</span>';
      default: return '<span class="badge">Built-in</span>';
    }
  }

  function renderDNS() {
    const records = state.data.dns || [];
    const meshDns = state.data.meshdns || null;
    const allEntries = meshDns && Array.isArray(meshDns.entries) ? meshDns.entries : [];
    // Custom overrides have their own editable table below; built-ins are read-only.
    const builtins = allEntries.filter((e) => e.source !== "custom");
    const clusters = (meshDns && meshDns.clusters) || [];
    const activeCluster = meshDns && meshDns.activeCluster ? meshDns.activeCluster : "";
    const active = clusters.find((c) => c.name === activeCluster) || null;
    const served = (meshDns && meshDns.servedDomains) || [];
    const meshDnsIp = meshDns && meshDns.meshDnsIp ? meshDns.meshDnsIp : "";
    const domain = (meshDns && meshDns.domain) || state.config.domain || "fp.internal";
    const exampleAlias = builtins.find((e) => e.source === "cluster-alias" && !e.wildcard);
    const exampleNode = builtins.find((e) => e.source === "node" && e.name.indexOf(".") !== -1)
      || builtins.find((e) => e.source === "node");

    const builtinRows = builtins.map((e) => {
      const types = [];
      if (e.targetIpv4) types.push("A");
      if (e.targetIpv6) types.push("AAAA");
      let target = "—";
      if (e.targetIpv4 || e.targetIpv6) {
        target = (e.targetIpv4 ? `<span class="mono">${esc(e.targetIpv4)}</span>` : "") +
          (e.targetIpv4 && e.targetIpv6 ? "<br>" : "") +
          (e.targetIpv6 ? `<small class="mono muted">${esc(e.targetIpv6)}</small>` : "");
      }
      return `<tr>
        <td><span class="peer-name mono">${esc(e.name)}</span></td>
        <td>${esc(types.join(" + ") || "—")}</td>
        <td>${target}</td>
        <td>${meshDnsSourceBadge(e.source)}</td>
        <td><small class="muted">${esc(e.detail || "—")}</small></td>
      </tr>`;
    }).join("");
    const builtinBody = builtinRows || emptyRow(5, meshDns
      ? "No built-in MeshDNS names yet. Enroll a node or Strata connector."
      : "Built-in MeshDNS inventory is unavailable for this control plane.");

    const customRows = records.map((r) =>
      `<tr>
        <td><span class="peer-name mono">${esc(r.name)}</span></td>
        <td>${esc(r.targetNodeId || "—")}</td>
        <td><span class="mono">${esc(r.targetIPv4 || "—")}</span></td>
        <td><div class="cell-actions"><button type="button" class="btn danger small" data-delete-dns="${esc(r.id)}">Delete</button></div></td>
      </tr>`
    ).join("") || emptyRow(4, "No custom overrides yet. Built-in node and Strata names above still resolve automatically.");

    const zoneTags = served.map((d) => `<span class="tag">${esc(d)}</span>`).join("")
      || '<span class="muted">—</span>';
    const activeNote = active
      ? `<p class="muted small" style="margin:12px 0 0">Active default cluster <strong>${esc(active.name)}</strong> via connector <span class="mono">${esc(active.connectorHostname || active.connectorId || "—")}</span> (<span class="mono">${esc(active.ipv4 || "—")}</span>). Clients can select a different active cluster locally.</p>`
      : '<p class="muted small" style="margin:12px 0 0">No Strata cluster connector has enrolled yet. <code>*.strata.local</code> aliases resolve once a connector joins the mesh.</p>';
    const flow = active
      ? `<div class="dns-flow">
          <span class="flow-step">${esc(exampleAlias ? exampleAlias.name : "monofs.strata.local")}</span><span class="flow-arrow">→</span>
          <span>MeshDNS Strata alias (cluster ${esc(active.name)})</span><span class="flow-arrow">→</span>
          <span class="flow-step">${esc(active.ipv4 || "connector")}:80/443</span><span class="flow-arrow">→</span>
          <span>connector → ingress-nginx by Host header → Service</span>
        </div>`
      : "";
    const nodeFlow = exampleNode
      ? `<div class="dns-flow">
          <span class="flow-step">${esc(exampleNode.name)}</span><span class="flow-arrow">→</span>
          <span>MeshDNS node entry</span><span class="flow-arrow">→</span>
          <span class="flow-step">${esc(exampleNode.targetIpv4 || exampleNode.targetIpv6 || "node IP")}</span>
          <span class="flow-arrow">→</span><span>device mesh IP directly</span>
        </div>`
      : "";

    return `<div class="view-stack">
      <section class="card">
        <div class="card-head">
          <h2>How MeshDNS resolves names</h2>
          <span class="badge info">resolver ${esc(meshDnsIp || "in-cluster")}</span>
        </div>
        <p class="card-desc">Every joined Fencepost device runs an embedded MeshDNS resolver. It answers the mesh zones below locally and forwards other queries to the device's upstream DNS. Built-in names are generated automatically — adding them as custom records is unnecessary.</p>
        <div class="zone-row">
          <span class="muted small">Authoritative zones</span>
          <div class="tag-list">${zoneTags}</div>
        </div>
        <div class="dns-grid">
          <div class="dns-origin">
            <strong>${meshDnsSourceBadge("node")}</strong>
            <span>Generated from enrolled devices as <code>&lt;hostname&gt;.${esc(domain)}</code> plus the bare hostname. Resolves directly to the device's mesh IP.</span>
          </div>
          <div class="dns-origin">
            <strong>${meshDnsSourceBadge("cluster-alias")}</strong>
            <span>Generated from the ACL policy <code>strataClusters.aliases</code> (or built-in defaults): <code>*.strata.local</code> and <code>*.lb.strata.local</code>. Resolves to the active cluster's connector, which forwards :80/:443 to Kubernetes ingress using the Host header.</span>
          </div>
          <div class="dns-origin">
            <strong>${meshDnsSourceBadge("cluster-internal")}</strong>
            <span>Generated per discovered Strata cluster: <code>&lt;cluster&gt;.strata.internal</code> and its wildcard suffix.</span>
          </div>
          <div class="dns-origin">
            <strong>${meshDnsSourceBadge("custom")}</strong>
            <span>Records stored in the custom table below. They are evaluated before built-in names, so an override with the same name wins.</span>
          </div>
        </div>
        ${activeNote}
        ${flow}
        ${nodeFlow}
      </section>

      <section class="card table-card">
        <div class="table-header-container">
          <div>
            <h2 class="panel-title">Built-in MeshDNS names</h2>
            <p class="card-desc" style="margin-top:4px">Read-only · synthesized from enrolled nodes, discovered connectors, and network policy</p>
          </div>
          <span class="badge">${builtins.length}</span>
        </div>
        <div class="table-wrapper">
          <table>
            <thead><tr><th>Name</th><th>Type</th><th>Target</th><th>Source</th><th>Where it comes from</th></tr></thead>
            <tbody>${builtinBody}</tbody>
          </table>
        </div>
      </section>

      <section class="card">
        <div class="card-head"><h2>Add MeshDNS record</h2><span class="badge info">${esc(domain)}</span></div>
        <p class="card-desc">Add a custom name or override a built-in name by pointing it at a node ID or a specific mesh IPv4 address.</p>
        <form id="dns-form" class="form-row">
          <label class="field">Name<input name="name" placeholder="guardian.fp.internal" required></label>
          <label class="field">Target node ID<input name="targetNodeId" placeholder="optional"></label>
          <label class="field">or target IPv4<input name="targetIPv4" placeholder="100.120.0.2"></label>
          <button type="submit" class="btn primary">Add record</button>
        </form>
      </section>
      <section class="card table-card">
        <div class="table-header-container">
          <div>
            <h2 class="panel-title">Custom MeshDNS records</h2>
            <p class="card-desc" style="margin-top:4px">Stored overrides · checked before built-in names</p>
          </div>
          <span class="badge">${records.length}</span>
        </div>
        <div class="table-wrapper"><table><thead><tr><th>Name</th><th>Target node</th><th>Target IPv4</th><th></th></tr></thead><tbody>${customRows}</tbody></table></div>
      </section>
    </div>`;
  }

  function renderNewTenant() {
    return `<div class="view-stack">
      <section class="card">
        <div class="card-head"><h2>Create tenant</h2><span class="badge info">isolated mesh</span></div>
        <p class="card-desc">Each tenant gets its own mesh network, IPAM pool, invites, auth keys, ACL policy, and MeshDNS records.</p>
        <form id="create-tenant-form" class="form-row">
          <label class="field">Slug<input name="slug" required pattern="[a-z0-9][a-z0-9-]*" placeholder="acme"></label>
          <label class="field">Name<input name="name" placeholder="Acme Corp"></label>
          <label class="field narrow">Max endpoints<input name="maxEndpoints" type="number" value="25"></label>
          <label class="field">Domain<input name="domain" placeholder="fp.internal"></label>
          <button type="submit" class="btn primary">Create tenant</button>
          ${state.tenants.length ? '<button type="button" class="btn secondary" id="cancel-tenant">Cancel</button>' : ""}
        </form>
      </section>
    </div>`;
  }

  function renderApprovalCard() {
    return `<section class="card approval-banner" id="approval-card">
      <div class="card-head"><h2>Approve device login</h2><span class="badge info">code <span class="approval-code" id="approval-code">${esc(state.pendingCode)}</span></span></div>
      <p class="card-desc">Confirm the tenant for this pending device. The device will be bound to the selected tenant and network.</p>
      <div class="form-row">
        <label class="field">Tenant slug<input id="approval-tenant" placeholder="acme"></label>
        <label class="field">Network ID (optional)<input id="approval-network" placeholder="default"></label>
        <button id="approve-device" type="button" class="btn primary">Approve device</button>
      </div>
      <p id="approval-result" class="muted small" style="margin:10px 0 0"></p>
    </section>`;
  }

  function renderView() {
    switch (state.view) {
      case "nodes": return renderNodesView("nodes");
      case "gateways": return renderNodesView("gateways");
      case "peers": return renderNodesView("peers");
      case "members": return renderMembers();
      case "invites": return renderInvites();
      case "keys": return renderKeys();
      case "dns": return renderDNS();
      case "policy": return renderPolicy();
      case "new-tenant": return renderNewTenant();
      default: return renderDashboard();
    }
  }

  function render() {
    renderMessage();
    const connected = isConnected();
    const authShell = $("auth-shell");
    const appShell = $("app-shell");
    if (authShell) authShell.classList.toggle("hidden", connected);
    if (appShell) appShell.classList.toggle("hidden", !connected);
    if (!connected) {
      renderLoginState();
      return;
    }
    renderUserChip();
    renderTenantControls();
    renderNav();
    const meta = VIEW_META[state.view] || VIEW_META.dashboard;
    if ($("page-title")) $("page-title").textContent = meta[0];
    if ($("page-subtitle")) $("page-subtitle").textContent = meta[1];
    const content = $("content");
    if (!content) return;
    content.innerHTML = (state.pendingCode ? renderApprovalCard() : "") + renderView();
    bindViewActions();
  }

  function bindNewTenant() {
    const form = $("create-tenant-form");
    if (!form) return;
    const cancel = $("cancel-tenant");
    if (cancel) cancel.addEventListener("click", async () => {
      state.view = "dashboard";
      if (state.tenant) {
        try { await loadTenantData(); } catch (err) { flash(err.message, "error"); }
      }
      render();
    });
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const fd = new FormData(form);
      const maxEndpoints = parseInt(fd.get("maxEndpoints"), 10);
      const body = { slug: String(fd.get("slug") || "").trim(), name: fd.get("name") || undefined };
      if (!Number.isNaN(maxEndpoints)) body.maxEndpoints = maxEndpoints;
      if (fd.get("domain")) body.domain = fd.get("domain");
      try {
        const created = await api("POST", "/v1/admin/tenants", body);
        flash("Created tenant " + created.tenant.id, "ok");
        await refreshTenants();
        state.tenant = created.tenant.id;
        state.view = "dashboard";
        await loadTenantData();
        render();
      } catch (err) { flash(err.message, "error"); }
    });
  }

  function bindApproval() {
    const btn = $("approve-device");
    if (!btn) return;
    btn.addEventListener("click", async () => {
      const code = state.pendingCode;
      const tenantId = ($("approval-tenant") || {}).value ? $("approval-tenant").value.trim() : "";
      const networkId = ($("approval-network") || {}).value ? $("approval-network").value.trim() : "";
      if (!code) return;
      if (!tenantId) { flash("Tenant slug is required", "error"); return; }
      try {
        const approved = await api("POST", "/v1/auth/device/approve", {
          userCode: code, tenantId, networkId: networkId || undefined,
        });
        if ($("approval-result")) $("approval-result").textContent = "Device approved for " + approved.tenantId + " / " + approved.networkId + ".";
        state.pendingCode = "";
        try {
          const url = new URL(window.location.href);
          url.searchParams.delete("code");
          window.history.replaceState({}, "", url.pathname + url.search + url.hash);
        } catch (_) { /* ignore */ }
        flash("Device login approved", "ok");
        await refreshTenants();
        if (state.tenant) await loadTenantData();
        render();
      } catch (err) {
        if ($("approval-result")) $("approval-result").textContent = "Error: " + err.message;
        flash(err.message, "error");
      }
    });
  }

  function bindViewActions() {
    bindApproval();
    if (state.view === "new-tenant") {
      bindNewTenant();
      return;
    }
    if (!state.tenant) {
      const createBtn = $("create-first-tenant");
      if (createBtn) createBtn.addEventListener("click", () => { state.view = "new-tenant"; render(); });
      return;
    }
    const t = encodeURIComponent(state.tenant);
    async function reload(message) {
      if (message) flash(message, "ok");
      await refreshTenants();
      await loadTenantData();
      render();
    }
    const on = (id, event, fn) => { const el = $(id); if (el) el.addEventListener(event, fn); };

    document.querySelectorAll("[data-goto]").forEach((el) => el.addEventListener("click", () => {
      state.view = el.getAttribute("data-goto");
      render();
    }));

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
      try {
        await api("DELETE", `/v1/admin/tenants/${t}`);
        state.tenant = null;
        await refreshTenants();
        await loadTenantData();
        render();
        flash("Tenant deleted", "ok");
      } catch (err) { flash(err.message, "error"); }
    });

    document.querySelectorAll("[data-delete-node]").forEach((el) => el.addEventListener("click", async () => {
      if (!window.confirm("Revoke node " + el.getAttribute("data-delete-node") + "?")) return;
      try { await api("DELETE", `/v1/tenants/${t}/nodes/${encodeURIComponent(el.getAttribute("data-delete-node"))}`); await reload("Node revoked"); }
      catch (err) { flash(err.message, "error"); }
    }));
    document.querySelectorAll("[data-delete-member]").forEach((el) => el.addEventListener("click", async () => {
      if (!window.confirm("Remove member " + el.getAttribute("data-delete-member") + "?")) return;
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
        const result = $("invite-result");
        if (result) result.innerHTML = `<div class="result-box"><strong>Invite link</strong><pre>${esc(created.inviteUrl)}</pre></div>`;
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
        const result = $("key-result");
        if (result) result.innerHTML = `<div class="result-box"><strong>Auth key (shown once)</strong><pre>${esc(created.key)}</pre></div>`;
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

  function wire() {
    const ssoBtn = $("sso-login");
    if (ssoBtn) ssoBtn.addEventListener("click", startSSO);
    const save = $("save-token");
    if (save) save.addEventListener("click", () => connect());
    const tokenInput = $("admin-token");
    if (tokenInput) tokenInput.addEventListener("keydown", (ev) => { if (ev.key === "Enter") connect(); });
    const fbBtn = $("firebase-login");
    if (fbBtn) fbBtn.addEventListener("click", signInWithFirebasePopup);
    const logout = $("logout-btn");
    if (logout) logout.addEventListener("click", async () => {
      state.token = "";
      try { sessionStorage.removeItem(TOKEN_KEY); } catch (_) { /* ignore */ }
      if (state.ssoUser) {
        state.ssoUser = null;
        state.tenants = [];
        state.tenant = null;
        state.data = {};
        window.location.href = (state.config.oidc || {}).logoutUrl || "/auth/logout";
        return;
      }
      if (state.firebaseAuth) {
        try { await state.firebaseAuth.signOut(); } catch (_) { /* ignore */ }
      }
      state.tenants = [];
      state.tenant = null;
      state.data = {};
      state.view = "dashboard";
      state.samples = [];
      flash("");
      render();
    });
    const refreshBtn = $("refresh-btn");
    if (refreshBtn) refreshBtn.addEventListener("click", async () => {
      if (!isConnected()) return;
      try { await loadWorkspace(); render(); }
      catch (err) { flash(err.message, "error"); }
    });
    const tenantSelect = $("tenant-select");
    if (tenantSelect) tenantSelect.addEventListener("change", async () => {
      state.tenant = tenantSelect.value;
      try { await loadTenantData(); render(); }
      catch (err) { flash(err.message, "error"); render(); }
    });
    const newTenantBtn = $("new-tenant-btn");
    if (newTenantBtn) newTenantBtn.addEventListener("click", () => {
      state.view = "new-tenant";
      render();
    });
  }

  async function boot() {
    initTheme();
    wire();
    await loadConfig();
    const params = new URLSearchParams(window.location.search);
    if (params.get("code")) state.pendingCode = params.get("code").trim().toUpperCase();
    if (oidcConfigured()) {
      const session = await fetchSession();
      if (session && session.authenticated) {
        state.ssoUser = session;
        // An SSO session takes precedence over any stale break-glass token.
        state.token = "";
        try { sessionStorage.removeItem(TOKEN_KEY); } catch (_) { /* ignore */ }
      }
    }
    render();
    if (isConnected()) {
      try {
        await loadWorkspace();
        render();
      } catch (err) {
        if (err.status === 401) {
          state.token = "";
          state.ssoUser = null;
          state.tenants = [];
          state.tenant = null;
          state.data = {};
          try { sessionStorage.removeItem(TOKEN_KEY); } catch (_) { /* ignore */ }
        }
        flash(err.message, "error");
        render();
      }
    }
    state.booted = true;
  }

  boot();
})();
