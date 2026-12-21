# Fencepost BYO Cloud Reference Guide (Cloudflare DNS + Firebase/GCP)

Fencepost binaries contain **no hardcoded GCP project IDs, DNS domains, or control-plane URLs**. Every operator supplies their own domain, identity provider, and backend configuration at startup.

This guide is an **optional reference deployment** for operators who want to host `fencepost-control` on their own **scale-to-zero** cloud infrastructure with a **100% peer-to-peer (P2P) VPN data plane**. No GCE VMs, no cloud VPN relays, and no long-lived streaming servers are required.

Replace these placeholders with your own values throughout:

- **`<your-domain>`** — Your DNS zone (e.g., `example.com`)
- **`<your-cloudflare-account-id>`** — Your Cloudflare account ID (or use any other DNS provider)
- **`<your-gcp-project>`** — Your Firebase / GCP project ID

For architecture rationale, P2P NAT traversal details, and the zero-cloud self-hosted option (`--store=sqlite|monofs` + OIDC), see [design.md](design.md).

---

## 1. DNS Setup (`<your-domain>`, Cloudflare Reference)

Any DNS provider works. If using Cloudflare, open the zone dashboard for `<your-domain>` under account `<your-cloudflare-account-id>` and create only these records:

| Name | Type | Target | Proxy Status | Notes |
| --- | --- | --- | --- | --- |
| `vpn.<your-domain>` | `A` / `CNAME` | Firebase Hosting target | **Proxied (Orange)** or DNS-only per Firebase verification | Web console (`https://vpn.<your-domain>`). If Firebase reports a certificate provisioning conflict, switch to DNS-only until verified. |
| `api.vpn.<your-domain>` | `CNAME` | Cloud Run domain mapping / HTTPS LB | **DNS-only (Gray)** or Firebase Hosting `/api/**` rewrite | Stateless HTTPS API to scale-to-zero `fencepost-control`. TLS terminates at Google's edge (not `tlsx`); prefer Hosting `/api/**` rewrite or HTTPS LB in regions where Cloud Run domain mappings are deprecated/unavailable. |
| `*.mesh.<your-domain>` | Wildcard / API-managed | Optional (Phase 3) | **DNS-only (Gray)** | Used only for DNS-01 ACME TLS certificates targeting private `100.120.x.y` VPN IPs. |

> **STUN Discovery:** No `stun` or `relay` DNS records or VMs are needed. Clients default to public STUN servers (`stun.cloudflare.com:3478`, `stun.l.google.com:19302`) for lightweight 20-byte UDP endpoint reflection only — overridable via `--stun`. Zero VPN data ever leaves the peer-to-peer path.

### Least-Privilege DNS API Token (optional, for Terraform / DNS-01 ACME)

If automating records or ACME DNS-01 on Cloudflare, create a zone-scoped API token (do not use Global API Key):

- **Permissions:**
  - `Zone` -> `DNS` -> `Edit`
  - `Zone` -> `Zone` -> `Read`
- **Zone Resources:** `Include` -> `Specific zone` -> `<your-domain>`
- Store the token in GCP Secret Manager inside `<your-gcp-project>` (never commit it to git).

---

## 2. Firebase Setup (`<your-gcp-project>`)

Open `https://console.firebase.google.com/project/<your-gcp-project>/overview` and enable:

1. **Authentication**
   - Enable sign-in providers: **GitHub**, **Google**, and **Email/Password** (optional for local/dev users).
   - Add authorized domains: `vpn.<your-domain>` and `localhost` (for local Web Console development).
2. **Cloud Firestore**
   - Create database in **Native mode** in your primary region (e.g., `eur3` or `europe-west1`).
   - Deploy **deny-all client security rules** (`allow read, write: if false;`) — all reads and writes go through `fencepost-control` using the Firebase Admin SDK.
   - Configure Firestore **TTL policies** so ephemeral signaling docs self-clean automatically:
     - `deviceAuth.expiresAt` (10-minute login code TTL)
     - `invites.expiresAt` (short-lived invite token TTL)
     - `presence.expiresAt` (~3× heartbeat interval, e.g., ~6 min at 120s idle cadence; readers still check `lastSeen`/`expiresAt` because TTL deletion can lag; `pendingPunches` are embedded on `presence/{nodeId}` and popped atomically on delivery)
3. **Firebase Hosting**
   - Create/configure site serving the `web/` SPA build output.
   - Attach custom domain `vpn.<your-domain>`.
   - Optionally configure `firebase.json` rewrite for `/api/**` -> Cloud Run service `fencepost-control` (alternative to calling `api.vpn.<your-domain>` directly).

---

## 3. GCP Infrastructure (`<your-gcp-project>`)

### APIs to Enable

Notice what is **not** needed: no Compute Engine (`compute.googleapis.com`), no VPC NAT, and no static IP reservations.

```bash
gcloud config set project <your-gcp-project>
gcloud services enable \
  run.googleapis.com \
  artifactregistry.googleapis.com \
  secretmanager.googleapis.com \
  firestore.googleapis.com \
  iam.googleapis.com
```

### Scale-to-Zero Cloud Run (`fencepost-control`)

`fencepost-control` is a stateless Go HTTP server that handles infrequent login, node registration, conditional `ETag`/`304` netmap pulls, small steady-state presence heartbeats (short stateless HTTPS calls — no persistent streams), and ephemeral hole-punch triggers. (It can alternatively be deployed as a Firebase Cloud Functions v2 Go/HTTP target.)

- **Container image:** `<region>-docker.pkg.dev/<your-gcp-project>/fencepost/fencepost-control:<tag>` (or mirrored from `ghcr.io/radryc/strata/fencepost-control`).
- **Service settings:**
  - Region: `<region>` (e.g., `europe-west1`, co-located with Firestore for low latency).
  - Scaling: **`min-instances=0`** (true scale-to-zero; no idle cost).
  - Request timeout: **`30` seconds** (stateless short requests only; no persistent streams).
  - CPU / Memory: `1 vCPU`, `256–512 MiB`.
  - Concurrency: `80` (default).
  - Runtime Environment (no values baked into the image):
    - `FENCEPOST_STORE=firestore`
    - `FENCEPOST_AUTH_MODE=firebase`
    - `FENCEPOST_GCP_PROJECT=<your-gcp-project>`
    - `FENCEPOST_DOMAIN=vpn.<your-domain>`
    - `FENCEPOST_API_URL=https://api.vpn.<your-domain>`
    - `FENCEPOST_DEFAULT_MAX_ENDPOINTS=25`
    - `FENCEPOST_HEARTBEAT_INTERVAL=120s`
    - `FENCEPOST_PLATFORM_ADMINS=<admin-email>`
    - `STRATA_TLS_PQC=preferred`
- **Service Account (`fencepost-control-sa`):**
  - `roles/datastore.user` (Firestore read/write)
  - `roles/firebaseauth.viewer` (verify user ID tokens)
  - `roles/secretmanager.secretAccessor` (scoped only to needed secrets)

---

## 4. Startup Configuration Hand-off (No Rebuilds Required)

After provisioning your DNS and cloud project, pass the values strictly at runtime:

1. **`fencepost-control`:** Configured via the `FENCEPOST_*` env vars (or CLI flags) listed above.
2. **Web Console (`web/`):** Deploy a runtime `/config.json` alongside the static bundle on Firebase Hosting (never commit credentials/project config to the repo):
   ```json
   {
     "apiUrl": "https://api.vpn.<your-domain>",
     "authMode": "firebase",
     "firebase": {
       "apiKey": "<your-firebase-web-api-key>",
       "authDomain": "vpn.<your-domain>",
       "projectId": "<your-gcp-project>"
     }
   }
   ```
3. **Clients (`fencepost` / `fencepostd`):** Pass `--control-url https://api.vpn.<your-domain>` once at first startup (persisted locally to `/var/lib/fencepost/config.yaml` on Linux — with optional read-only admin override at `/etc/fencepost/config.yaml` — or `%ProgramData%\Fencepost\config.yaml` on Windows):
   ```bash
   fencepost up --control-url https://api.vpn.<your-domain>
   ```
4. **Strata Connector (`fencepost-connector`):** Supply `FENCEPOST_CONTROL_URL=https://api.vpn.<your-domain>` via Helm values (`fencepost.controlUrl`) or `strata up --vpn --fencepost-url https://api.vpn.<your-domain>`.

---

## 5. Monthly Cost Estimate (Dev & Small Teams)

Because VPN payload flows strictly peer-to-peer by default, `fencepost-control` serves materialized `snapshots/latest` netmap docs with conditional `304` polling and warm-instance caching, and `pendingPunches` live inside `presence/{nodeId}` (eliminating per-heartbeat queries), small teams stay inside free tiers at the **120s default idle heartbeat** (720 writes/day/device). Rough estimates (120s heartbeat, 5-min netmap poll, warm-cached `MachineKey`/`keyEpoch`, 20ms/request): **≤~25 devices ≈ \$0/month (~18k writes/day, ~18–25k reads/day); 100 devices ≈ \$6–10/month; 500 devices ≈ \$40–60/month** — dominated by Firestore presence writes/reads and Cloud Run requests.

| Component | Tier / Size | Est. Monthly Cost |
| --- | --- | --- |
| DNS (`<your-domain>`, e.g., Cloudflare) | Free plan | \$0 |
| Firebase Auth | Free tier (up to 50k MAU) | \$0 |
| Cloud Firestore | Free tier (1 GiB, 50k reads / 20k writes daily) | \$0 |
| Firebase Hosting | Free tier (10 GiB storage / 360 MB daily transfer) | \$0 |
| Cloud Run (`fencepost-control`) | `min-instances=0` (2M requests / 180k vCPU-sec free monthly) | \$0 |
| Public STUN | `stun.cloudflare.com` / `stun.l.google.com` | \$0 |
| GCE Relay VMs / Cloud VPN Egress | **None (100% P2P default; optional operator-owned relay)** | \$0 |
| **Total (dev & small teams, ≤~25 devices @ 120s)** | | **\$0 / month** |
| **100 devices (120s idle heartbeat)** | Beyond free tier | **≈ \$6–10 / month** |
| **500 devices (120s idle heartbeat)** | Beyond free tier | **≈ \$40–60 / month** |

> Even as peer traffic grows to hundreds of gigabytes, cloud cost stays flat because zero bytes of VPN payload traverse your GCP/Firebase project. Presence cost scales with device count and heartbeat cadence: **lowering the idle heartbeat to 60s roughly doubles Firestore writes and caps the free tier at ~13 devices**. Note also that Cloud Run (`min-instances=0`) remains warm while ≥1 device heartbeats periodically, though request-based CPU billing still incurs \$0 idle CPU cost between requests.
