# Fencepost Web Console

Static SPA with no build step (runtime configuration from `/config.json`).

## Serve locally

```bash
# Copy runtime config and serve the web/ directory:
cp web/config.example.json web/config.json
python3 -m http.server 5173 --directory web
```

Then open `http://localhost:5173` and enter the `fencepost-control` admin token
(`FENCEPOST_ADMIN_TOKEN` / `--admin-token`).

Runtime `/config.json` fields:

```json
{
  "apiUrl": "https://api.vpn.example.com",
  "authMode": "firebase",
  "firebase": {
    "apiKey": "your-firebase-web-api-key",
    "authDomain": "your-project.firebaseapp.com",
    "projectId": "your-project",
    "appId": "1:...:web:...",
    "messagingSenderId": "...",
    "provider": "google"
  },
  "domain": "fp.internal",
  "stunServers": ["stun.cloudflare.com:3478"]
}
```

The console supports both the platform-admin / OIDC bearer token field and
runtime-configured **Sign in with Firebase** browser popup login (Google or
GitHub provider; the Firebase JS compat SDK is loaded dynamically only when
configured, so no project IDs or keys are compiled into the SPA). The resulting
ID token authenticates management API calls (tenants/quotas, nodes, members,
invites, auth keys, ACL policy, and MagicDNS records), after which the control
plane verifies the token and enforces platform-admin/tenant roles. Opening a
device-login link (`/login?code=XXXX-XXXX`) shows an approval panel that binds
the pending device to a tenant/network.
