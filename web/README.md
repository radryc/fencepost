# Fencepost Web Console

Static SPA with no build step (runtime configuration from `/config.json`).
It uses the shared Strata design system (`tokens.css`, `ui.css`, and the
Manrope/Space Grotesk/JetBrains Mono fonts under `fonts/`) and the shared
`strata.theme` picker, so its theme matches Doctor, Guardian, and MonoFS.
In production it is served by `fencepost-console`, which also reverse-proxies
`/v1/*` to `fencepost-control` on the same origin and runs the SSO login flow.

## Authentication

- **SSO (recommended)** — when OIDC environment settings are present,
  `fencepost-console` performs the browser Authorization Code + PKCE flow
  against Authentik (or any OIDC provider), stores the ID token in an
  HttpOnly `fencepost_session` cookie, and injects it as a Bearer token on
  proxied `/v1/*` requests. The SPA reads `/config.json` (`authMode: "oidc"`)
  and calls:
  - `GET /auth/login?next=<path>` — start login
  - `GET /auth/callback` — OIDC redirect URI
  - `GET /auth/session` — current user info
  - `GET /auth/logout` — clear session and redirect to the provider end-session URL
- **Break-glass admin token** — the platform admin token
  (`FENCEPOST_ADMIN_TOKEN` / `--admin-token`) is still accepted by
  `fencepost-control` in OIDC mode and can be entered in the console login form.
- **Firebase** — optional runtime-configured popup login (`authMode: "firebase"`),
  loaded dynamically only when `/config.json` provides Firebase settings.

## Serve locally

```bash
# Copy runtime config and serve the web/ directory:
cp web/config.example.json web/config.json
python3 -m http.server 5173 --directory web
```

Then open `http://localhost:5173` and enter the `fencepost-control` admin token
(`FENCEPOST_ADMIN_TOKEN` / `--admin-token`). Local serving has no API proxy, so
set `apiUrl` in `config.json` to the control-plane URL.

Runtime `/config.json` fields:

```json
{
  "apiUrl": "",
  "authMode": "oidc",
  "oidc": {
    "loginUrl": "/auth/login",
    "logoutUrl": "/auth/logout",
    "sessionUrl": "/auth/session",
    "providerName": "Authentik SSO"
  },
  "domain": "fp.internal",
  "stunServers": ["stun.cloudflare.com:3478"]
}
```

With `authMode: "firebase"` (or in addition), the console can load the Firebase
JS compat SDK for Google/GitHub popup login:

```json
{
  "authMode": "firebase",
  "firebase": {
    "apiKey": "your-firebase-web-api-key",
    "authDomain": "your-project.firebaseapp.com",
    "projectId": "your-project",
    "appId": "1:...:web:...",
    "messagingSenderId": "...",
    "provider": "google"
  }
}
```

## Console server OIDC environment

| Variable | Purpose |
| --- | --- |
| `FENCEPOST_OIDC_ISSUER` | Internal OIDC issuer used for discovery (enables SSO when set) |
| `FENCEPOST_OIDC_AUDIENCE` | Expected ID-token audience (defaults to client ID) |
| `FENCEPOST_OIDC_CLIENT_ID` | OAuth2 client ID |
| `FENCEPOST_OIDC_CLIENT_SECRET` | OAuth2 client secret (if confidential client) |
| `FENCEPOST_OIDC_REDIRECT_URL` | Browser callback URL, e.g. `http://fencepost.strata.local/auth/callback` |
| `FENCEPOST_OIDC_AUTH_URL` | Browser-facing authorization endpoint override |
| `FENCEPOST_OIDC_TOKEN_URL` | Back-channel token endpoint override |
| `FENCEPOST_OIDC_END_SESSION_URL` | Provider end-session endpoint for logout |
| `FENCEPOST_OIDC_SCOPES` | Space/comma-separated scopes (default `openid email profile`) |
| `FENCEPOST_OIDC_PROVIDER_NAME` | Label shown on the SSO button (default `SSO`) |

`fencepost-control` must be configured with the matching `--oidc-issuer`,
`--oidc-audience`, and `--platform-admins` (or `FENCEPOST_PLATFORM_ADMINS`) so
the SSO identity is recognized as a platform admin.

## Features

The MeshDNS view separates editable custom overrides from a read-only
built-in inventory. `GET /v1/tenants/{tenant}/networks/{network}/meshdns`
returns synthesized node names, Strata cluster aliases (`*.strata.local`),
cluster-internal suffixes, served domains, the active default cluster, and
the source detail for each entry, so operators can see where names such as
`monofs.strata.local` come from without adding them as custom records.

The SPA authenticates management API calls (tenants/quotas, nodes, members,
invites, auth keys, ACL policy, and MeshDNS records), after which the control
plane verifies the token and enforces platform-admin/tenant roles. Opening a
device-login link (`/login?code=XXXX-XXXX`) shows an approval panel that binds
the pending device to a tenant/network; the console server serves `index.html`
for that path without dropping the query string, and SSO login preserves it via
the `next` parameter.
