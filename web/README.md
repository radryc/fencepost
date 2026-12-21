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
  "authMode": "invite",
  "domain": "fp.internal",
  "stunServers": ["stun.cloudflare.com:3478"]
}
```

The current console uses the platform-admin bearer token for management API
calls (tenants/quotas, nodes, members, invites, auth keys, ACL policy, and
MagicDNS records). Opening a device-login link (`/login?code=XXXX-XXXX`)
shows an approval panel that binds the pending device to a tenant/network.
Browser OIDC login is a planned Phase 2 follow-up; when it lands,
`/config.json` will select the auth mode without rebuilding the SPA.
