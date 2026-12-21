# Fencepost — P2P Mesh VPN & MagicDNS Design Document

> **Status:** Design / Pre-implementation
> **Repository:** `github.com/radryc/fencepost`
> **License:** Apache-2.0
> **Target Platforms:** Ubuntu (22.04 / 24.04+), Fedora (40+), Windows (10 / 11), Kubernetes (unprivileged pod)

---

## 1. Executive Summary & Problem Statement

**Fencepost** is a zero-config, Tailscale-like **peer-to-peer (P2P)** mesh VPN and split MagicDNS control/data plane built specifically for **Strata** and standalone Linux/Windows networks. Users install one lightweight native package, run `fencepost up`, authenticate in a browser, and immediately reach both their personal devices and Strata clusters **directly peer-to-peer** over the internet or local LAN with working DNS names — no manual port-forwarding, no `/etc/hosts` editing, no firewall wrestling, and **zero VPN data routed through the cloud**.

### Concrete Strata Networking Pain Points

Strata's existing setup documentation exposes several friction points that repeatedly trip up users:

1. **Manual `/etc/hosts` maintenance** (`strata/docs/getting-started.md`): Users must manually append ~20 hostnames to `/etc/hosts` just to open the local platform UIs and LB-Edge ports:
   - `guardian.strata.local`, `monofs.strata.local`, `doctor.strata.local`, `authentik.strata.local`, `kestrel.strata.local`, `agent.strata.local`, `lb.strata.local`, `fcb.strata.local`, `atlas.strata.local`, `atlas-gateway.strata.local`, `grafana.strata.local`, `prometheus.strata.local`
   - Plus per-port entries: `3000.lb.strata.local`, `8080.lb.strata.local`, `8082.lb.strata.local`, `8083.lb.strata.local`, `8090.lb.strata.local`, `9090.lb.strata.local`, `18080.lb.strata.local`, `28088.lb.strata.local`
2. **Ephemeral `kubectl port-forward` juggling** (`strata/docs/access-and-login.md`): Accessing APIs and SSO flows requires keeping multiple terminal port-forwards alive (`28090` Guardian, `28081` MonoFS HTTP, `28080` Doctor, `29020` Authentik, `19090` MonoFS gRPC).
3. **Complex NAT, firewall, TLS, and OIDC wiring**: Exposing a remote developer cluster or connecting Windows/Linux laptops behind home or corporate NATs requires ingress configuration, DNS records, certificates, and matching OIDC redirect URLs.
4. **Brittle multi-cluster NodePort plumbing** (`strata/docs/install.md`): Connecting a secondary cluster (`strata-region-b`) to a primary cluster requires enabling `monofs.routerExternal` (NodePort `30091`), `monofs.nodeExternal` (NodePorts `30100+`), `atlas.grpcExternal` (NodePort `30089`), and hardcoding container/node IP addresses (`172.18.0.x`) for remote Guardian pushers and `atlas-agent`.

### v1 Goals

- **100% P2P VPN data plane by default (zero control-plane payload)**: Every WireGuard packet travels directly between peers over UDP by default. Zero bytes of VPN payload traverse `fencepost-control` or your GCP/Firebase project. For mutually incompatible symmetric NATs or UDP-blocked firewalls, an optional operator-owned relay fallback (`--relay-peer` or Pattern B Cloudflare Tunnel to `fencepost-connector`) carries encrypted WireGuard ciphertext only when direct UDP cannot connect.
- **Minimal, scale-to-zero cloud operations**: When deployed on serverless cloud (e.g., Firebase/GCP Cloud Run + Firestore), the control plane is strictly stateless and on-demand (`min-instances=0`, no GCE VMs, no persistent streams). Clients cache netmaps locally on disk (bounded by `maxOfflineCacheHours`) so established meshes and LAN connections keep working even when the control plane is temporarily offline.
- **Works everywhere (LAN + Internet NAT traversal)**: Prefers direct LAN UDP when peers share a local subnet, uses UPnP / NAT-PMP / PCP automatic port mapping where available, and performs public-STUN + two-phase synchronized Disco UDP hole punching across internet NATs.
- **One-command setup on all target OSes**: Native `.deb` (Ubuntu), `.rpm` with SELinux + `firewalld` support (Fedora), and signed `.msi` / `winget` with Wintun + NRPT (Windows).
- **Eliminate `/etc/hosts` and `port-forward` for Strata**: Embedded MagicDNS (`100.120.0.53`, chosen inside `100.120.0.0/13` to coexist cleanly with Tailscale) resolves peer names and `*.strata.local` / `*.<cluster>.strata.internal` directly to an unprivileged `fencepost-connector` pod inside Kubernetes.
- **Multi-cluster Strata peering**: Allow remote Guardian pushers, `atlas-agent`, and MonoFS clients to dial cluster services over stable VPN IPs instead of exposed NodePorts.
- **Bring-your-own control plane (zero hardcoded cloud/DNS)**: No DNS domain, cloud project ID, or control URL is compiled into any binary. Every operator supplies their own control plane at startup — either on their own serverless cloud (reference: Firebase/GCP + any DNS provider) or fully self-hosted (`--store=sqlite|monofs` + OIDC).
- **Accounts / tenants & endpoint quotas**: Hard-isolated tenant accounts with operator-configurable `maxEndpoints` (`Y`) caps per tenant, enforced atomically at registration with zero steady-state cloud overhead. Single-user / local `strata up --vpn` setups use an automatic `default` tenant transparently.
- **Post-quantum aligned**: Uses `github.com/radryc/tlsx` (`STRATA_TLS_PQC=preferred|required`) on control-plane HTTPS and reserves protocol support for direct P2P hybrid ML-KEM-768 WireGuard pre-shared keys (PQ-PSK).

### Plug-and-Play UX Principles (Zero Networking Knowledge)

Fencepost is designed so everyday users never need to know what WireGuard, STUN, NAT, DNS routing, or `kubectl port-forward` are:

- **2-step user onboarding:** Install once, then either paste one invite link (`fencepost join <invite-link>`), click a `fencepost://` invite, or run bare `fencepost up` (which prompts once for your server domain and opens browser login). Users never edit YAML files, memorize API URLs, or touch `/etc/hosts`.
- **Auto-discovery (`/.well-known/fencepost`):** Entering a bare domain (e.g., `vpn.example.com`) automatically resolves `https://<domain>/.well-known/fencepost` to discover the API URL, login portal, and STUN servers — keeping zero URLs hardcoded in binaries while keeping setup effortless.
- **Silent OS integration:** Native installers configure `systemd`, SELinux, `firewalld`, `wintun.dll`, Windows Defender Firewall, and split-DNS automatically — and cleanly revert DNS/routes on `fencepost down` or uninstall.
- **Auto-everything defaults:** Direct LAN discovery, UPnP/NAT-PMP port mapping, STUN hole punching, `lb-edge` port sync, and auto-reconnect on boot work out of the box with zero flags.
- **Progressive disclosure & plain-English diagnostics:** Everyday users only need `fencepost join`, `up`/`down`, `status`, and `doctor`. Advanced flags (`--stun`, `--mtu`, `--relay-peer`, ACL JSON) stay hidden unless requested. `fencepost doctor` explains any block in plain language with one actionable fix.

### Non-Goals (v1)

- **Cloud-hosted VPN data relays**: Fencepost intentionally does **not** operate always-on cloud relay VMs. For rare mutually-incompatible symmetric NATs or UDP-blocked firewalls, users can optionally designate their own reachable peer as a hop (`--relay-peer`, e.g., a personal VPS or reachable Strata node).
- Full-tunnel consumer VPN / commercial exit-node anonymity network (optional subnet routing and opt-in self-managed exit nodes are later phases).
- Kernel-space WireGuard fast-path (v1 standardizes on `wireguard-go` for cross-platform consistency and zero-dependency installs; kernel `wg` fast-path on Linux is Phase 4).
- Android, macOS, and iOS clients (Android is planned for Phase 5 via `VpnService` + `gomobile`; architecture keeps `pkg/tun` and `MagicSock` portable for future expansion).
- Replacing Strata's application-layer Authentik OIDC or compiled access policy (`/.access/compiled/policy.json`). Fencepost provides the private network reachability and L3/L4 ACL boundary; Strata keeps its own L7 RBAC.
- Custom browser-only WebRTC data plane (native daemon handles packets cleanly for all apps, CLIs, IDEs, and browsers).

---

## 2. System Architecture & Topology

Fencepost strictly separates a **minimal, stateless control plane** (auth, public-key directory, IPAM, sparse endpoint discovery, DNS/ACL policy) from a **100% peer-to-peer data plane** (direct encrypted WireGuard UDP between nodes). Once peers learn each other's public keys and endpoints, the cloud is completely out of the path.

```mermaid
flowchart TB
    subgraph PublicCloud["Minimal Control Plane (BYO Cloud or Self-Hosted)"]
        CF["User DNS - your-domain"]
        HOST["Web Console Hosting - vpn.your-domain"]
        AUTH["Auth Provider - Firebase Auth or OIDC"]
        FS[("State Store - Firestore / SQLite / MonoFS")]
        CTRL["fencepost-control - Scale-to-Zero API"]
    end

    STUN["Public STUN - stun.cloudflare.com:3478 (20B UDP reflection only)"]

    subgraph Clients["Client Nodes (Direct P2P Mesh)"]
        WIN["Windows 10/11 - fencepostd + Wintun + NRPT"]
        UBU["Ubuntu 22.04/24.04 - fencepostd + TUN + resolved"]
        FED["Fedora 40+ - fencepostd + TUN + SELinux/firewalld"]
    end

    subgraph K8s["Strata Kubernetes Cluster"]
        CONN["fencepost-connector - Unprivileged gvisor/netstack"]
        ING["Ingress - nginx or traefik"]
        SVCS["Strata Services - Guardian, MonoFS, Doctor, Atlas, LB-Edge"]
    end

    CF --> HOST
    CF --> CTRL
    HOST --> AUTH
    HOST -->|"/api/** rewrite"| CTRL
    CTRL --> AUTH
    CTRL --> FS

    WIN -.->|"Infrequent HTTPS sync (startup / IP change / 304 poll)"| CTRL
    UBU -.->|"Infrequent HTTPS sync (startup / IP change / 304 poll)"| CTRL
    FED -.->|"Infrequent HTTPS sync (startup / IP change / 304 poll)"| CTRL
    CONN -.->|"Infrequent HTTPS sync (startup / IP change / 304 poll)"| CTRL

    WIN -.->|"STUN UDP"| STUN
    UBU -.->|"STUN UDP"| STUN
    FED -.->|"STUN UDP"| STUN

    WIN <-->|"Direct WireGuard UDP (LAN)"| UBU
    UBU <-->|"Direct WireGuard UDP (UPnP / Hole-Punched WAN)"| FED
    WIN <-->|"Direct WireGuard UDP (LAN or WAN)"| CONN
    FED <-->|"Direct WireGuard UDP (LAN or WAN)"| CONN

    CONN --> ING
    CONN --> SVCS
    ING --> SVCS
```

### Component Responsibilities

| Component | Binary / Artifact | Runtime Location | Responsibility |
| --- | --- | --- | --- |
| **Client Daemon** | `fencepostd` | Windows Service / Linux `systemd` | Owns TUN/Wintun device, `wireguard-go` engine, `MagicSock` (LAN + UPnP/NAT-PMP + STUN/Disco two-phase hole punching), optional user-owned `--relay-peer` / `/v1/relay/ws` fallback, MagicDNS (`100.120.0.53:53`), receiver-side ACL filter, local netmap cache, OS route/DNS config, local IPC server. |
| **CLI** | `fencepost` | User `PATH` (unprivileged) | Talks to `fencepostd` over local Unix socket / Named Pipe (`up`, `down`, `status`, `ping`, `netcheck`, `login`, `strata use`). Control-server switching/joining requires OS elevation (`sudo`/UAC). |
| **Control Plane** | `fencepost-control` | User's scale-to-zero Cloud Run / Functions v2 or self-hosted container | Stateless, short-lived HTTPS API: device auth, invites, node registration, IPAM (`100.120.0.0/13`, configurable via `--cidr`), conditional `ETag`/`304` materialized netmap pulls, presence/status heartbeats with atomic punch-signal delivery, ACL policy, auth keys. **Zero VPN payload traffic; zero GCE VMs.** |
| **Cluster Gateway** | `fencepost-connector` | Kubernetes pod in `strata` namespace | Unprivileged `gvisor/netstack` VPN peer (`tag:strata-cluster`, persistent identity via Secret/PVC). Proxies direct P2P WireGuard traffic into cluster Ingress, `lb-edge`, and internal Strata services; serves optional authenticated TCP/443 WebSocket relay fallback (`/v1/relay/ws`). |
| **Web Console** | Static SPA | Firebase Hosting or any static host (`https://vpn.<your-domain>`) | Browser login, device approval, invites, node inventory, auth keys, MagicDNS/Strata cluster view, ACL policy editor. Reads runtime `/config.json`. |

### Zero Hardcoded Configuration (Runtime-Only Plumbing)

Fencepost **never** compiles a GCP project ID, Firebase config, DNS provider, domain name, or control-plane URL into any binary or container image. Everything environment-specific is injected by the operator/user at startup:

| Component | Required Runtime Config | Source / Persistence |
| --- | --- | --- |
| **`fencepost` / `fencepostd`** | Control URL obtained via `fencepost join <invite-link>`, clicking a `fencepost://` link (with interactive confirmation), bare `fencepost up` domain prompt (`/.well-known/fencepost`), or `--control-url` (no compiled default) | Saved automatically in `/var/lib/fencepost/config.yaml` (optional read-only admin override at `/etc/fencepost/config.yaml`) on Linux or `%ProgramData%\Fencepost\config.yaml` on Windows (or overridden via `FENCEPOST_CONTROL_URL`) |
| **`fencepost-control`** | `--domain`, `--store=firestore\|sqlite\|monofs`, `--auth-mode=firebase\|oidc\|invite`, `--platform-admins`, `--default-max-endpoints`, optional `--cidr` (default `100.120.0.0/13`), `--heartbeat-interval` (default `120s`), `--max-offline-cache-hours` (default `24`), plus backend-specific `--gcp-project` / `--oidc-issuer` / optional `--mesh-domain` | CLI flags or `FENCEPOST_*` environment variables |
| **`fencepost-connector`** | `FENCEPOST_CONTROL_URL`, `FENCEPOST_AUTH_KEY` (via Secret), `FENCEPOST_CLUSTER_NAME` | Helm values / Kubernetes Secret (empty by default); persisted node keys stored in a dedicated Secret or PVC |
| **Web Console (`web/`)** | `/config.json` (`apiUrl`, `authMode`, provider config) | Served alongside static assets at deploy time (never committed to git) |

### Minimal Cloud Footprint Principles

Fencepost is designed so that cloud cost, latency, and blast radius stay near zero:

1. **Local Netmap Caching (Bounded Offline Resilience):** Every `fencepostd` persists its last verified netmap to disk (`/var/lib/fencepost/netmap.cache.json` on Linux, `%ProgramData%\Fencepost\netmap.cache.json` on Windows) with an operator-configured `maxOfflineCacheHours` (default `24h`, range `1h–168h`). Established peers and same-LAN devices continue communicating seamlessly during temporary control-plane outages while bounding the offline revocation window.
2. **Scale-to-Zero, No Open Streams:** No persistent WebSocket or streaming HTTP connections are held open to Cloud Run (`min-instances=0`). Every control request (including heartbeats) is a short (`<50ms`), stateless HTTPS call. Note that `min-instances=0` stays warm while ≥1 device heartbeats periodically, though Cloud Run request-based CPU billing incurs `$0` idle CPU cost between requests.
3. **Separated Hot and Cold Paths (Materialized Netmap, Small Presence):** Netmap state stays cold: clients push `POST /v1/tenants/{tenantId}/nodes/{id}/endpoints` **only when local/STUN IP:port actually changes** (debounced ≥5s), and `GET /map` reads a **single materialized snapshot doc** (`snapshots/latest`, cached in memory on warm instances) with conditional `ETag` / `If-None-Match` returning `304 Not Modified` (default every 5–15 minutes, or immediately when heartbeat detects a `netmapVersion`/`policyVersion`/`keyEpoch` bump). A separate, small **presence/signaling heartbeat** (`POST .../heartbeat`, default **90–120s** idle for cloud deployments, `120s` recommended, switching to **2s** fast-poll during active punch attempts) maintains online/offline status and pops pending punch signals. Heartbeat/`lastSeen` writes **never bump `netmapVersion`**, so steady presence traffic never invalidates peers' cached netmaps.
4. **100% P2P Steady State:** All WireGuard keepalives, Disco path probes, RTT checks (`fencepost ping`), and PQ-PSK rekeying occur directly between peers over UDP.

### Deployment Modes (Same Binaries, Configured at Startup)

The **exact same Go binaries** power both deployment models via startup flags and environment variables:

| Concern | BYO Serverless Cloud (e.g., Firebase/GCP + User DNS) | Local Self-Hosted (Zero Cloud Accounts) |
| --- | --- | --- |
| Control API | `https://api.vpn.<your-domain>` (`--store=firestore`, `min-instances=0`) | `fencepost-control --store=sqlite` (or `--store=monofs`) |
| Identity | `--auth-mode=firebase --gcp-project=<your-gcp-project>` | `--auth-mode=oidc --oidc-issuer=<url>` (e.g., Strata's Authentik) |
| State Store | Cloud Firestore (`<your-gcp-project>`) | Embedded SQLite/Pebble or MonoFS `/fencepost/v1` |
| STUN Servers | Public STUN (`stun.cloudflare.com:3478`, `stun.l.google.com:19302`) | Configurable via `--stun` (or self-hosted `coturn`/STUN) |
| VPN Data Path | **100% P2P** (optional user-owned `--relay-peer`) | **100% P2P** (optional user-owned `--relay-peer`) |
| Client Startup | `fencepost up --control-url https://api.vpn.<your-domain>` | `fencepost up --control-url https://vpn.example.internal` |

---

## 3. Reference Cloud Architecture (BYO DNS + BYO Firebase/GCP)

Any DNS provider and any container host can run `fencepost-control`. The sections below describe one lightweight, scale-to-zero **reference deployment** using a user's own DNS zone (Cloudflare shown as example) and their own Firebase/GCP project (`<your-gcp-project>`). Nothing in the Fencepost binaries depends on these specific providers.

### Example DNS Zone Layout (`<your-domain>`, Cloudflare Reference)

Because Fencepost runs **no cloud relay VMs**, DNS configuration stays minimal:

| Record | Type | Target | Proxy Mode | Rationale |
| --- | --- | --- | --- | --- |
| `vpn.<your-domain>` | `A` / `CNAME` | Firebase Hosting | **Proxied (Orange)** or DNS-only per Firebase custom-domain verification | Web console and login portal (HTTPS terminated safely by CDN/Firebase). |
| `api.vpn.<your-domain>` | `CNAME` | Cloud Run domain mapping / HTTPS LB | **DNS-only (Gray)** or Firebase Hosting `/api/**` rewrite | Stateless HTTPS API to scale-to-zero Cloud Run. (Google's edge terminates TLS; prefer Hosting `/api/**` rewrite or HTTPS LB in regions where domain mappings are deprecated/unavailable.) |
| `*.mesh.<your-domain>` | `A` (optional) | Dynamic / per-cluster VPN IP | **DNS-only (Gray)** | Optional Phase 3 DNS-01 ACME target for valid browser HTTPS certificates over private VPN IPs. |

> **STUN Discovery:** Clients use free, globally distributed public STUN servers (`stun.cloudflare.com:3478`, `stun.l.google.com:19302`) by default — 20-byte UDP reflection packets only, zero payload data, zero DNS records or VMs to run in your cloud project. Users can override with `--stun` for air-gapped or private enterprise deployments.

### Reference Firebase & GCP Services (`<your-gcp-project>`)

| Service | Role in Fencepost | Design Rationale |
| --- | --- | --- |
| **Firebase Auth** | User login (GitHub, Google, Email/Password) + token issuance for CLI device approval & Web Console | Zero custom password storage; native SSO UX; verifies identity tokens cleanly inside Go via Firebase Admin SDK. |
| **Cloud Firestore** (Native mode) | Stores networks, materialized netmap snapshots, members, nodes (public keys + last-known endpoints), presence/`lastSeen` (with embedded `pendingPunches`), auth keys, invites, DNS overrides, ACL policies, and ephemeral device-auth codes | Strong consistency for IPAM allocation transactions, automatic TTL cleanup, completely inside the free tier for small teams (at 120s idle heartbeat). |
| **Firebase Hosting** | Serves the `vpn.<your-domain>` admin SPA + runtime `/config.json` and optionally rewrites `/api/**` to `fencepost-control` | Fast global static CDN + custom domain TLS + tight Auth integration. |
| **Cloud Run / Functions v2** (`fencepost-control`) | Runs the stateless Go control-plane binary (`min-instances=0`, `30s` timeout, short HTTPS requests) | Scales completely to zero when idle; runs our exact Go `tlsx`/Admin SDK binary for 1:1 parity with self-hosted Docker deployments. |
| **Artifact Registry & Secret Manager** | Stores the single `fencepost-control` container image and runtime secrets (e.g., optional Cloudflare DNS-01 token) | Standard GCP least-privilege secret handling. |

**No GCE VMs, no VPC NAT gateways, no static IP reservations, and no cloud VPN egress.**

**Firestore Security Rules Philosophy:** Client devices (`fencepostd`, `fencepost`) and the Web Console **never write directly to Firestore** (and default rules deny all direct client read/write access). Every mutation and netmap pull passes through `fencepost-control` using the Firebase Admin SDK so IPAM uniqueness, auth-key revocation, tag ownership, and ACL compilation are enforced in one auditable place.

### Cloudflare & Firebase Endpoints — Roles and Limits

Fencepost keeps the **VPN data plane peer-to-peer**, but the control plane, presence/status, and NAT-traversal signaling are intentionally allowed to use cloud infrastructure (a small steady-state heartbeat/presence and signaling path, kept separate from the cold netmap ETag/version cache). Operators may host those roles on Firebase/GCP, Cloudflare, or their own servers. Neither provider is a drop-in WireGuard peer or a free UDP relay, so the roles are distinct:

| Role | Firebase / GCP | Cloudflare | Notes |
| --- | --- | --- | --- |
| Control plane API | Yes — Cloud Run + Firestore (+ Hosting), scale-to-zero | Yes — typically `cloudflared` Tunnel in front of an in-cluster/SQLite control plane | The API is short-lived HTTPS; both work. |
| Authoritative DNS | No (use a DNS host) | Yes — DNS (free tier) | Cloudflare DNS is the reference in this document. |
| Public hostname / ingress for a private cluster | Yes — Cloud Run (HTTP/TCP only) | Yes — Cloudflare Tunnel, outbound-only from the cluster, no public IP or port-forward | Tunnel is the zero-VM way to reach a private cluster. |
| TCP / WebSocket relay (WireGuard-over-WS fallback) | Possible on Cloud Run/Workers, but long-lived connections are billed per instance-second | Yes — via Tunnel + connector, or Workers + Durable Objects | Fallback only; direct P2P UDP remains preferred. |
| Raw UDP WireGuard relay | No — Cloud Run is HTTP/TCP-only | No on free Tunnel/Workers; UDP proxying requires paid Spectrum / Magic WAN | For guaranteed low-latency UDP fallback, use a tiny operator-owned relay host or paid edge UDP. |
| Terminate WireGuard itself | No | No | Provider edges are front doors, not mesh peers. |

Fencepost itself still operates **no** relays; the relay roles above are operator-owned (the in-cluster `fencepost-connector` or a host the operator chooses).

#### Zero-VM Deployment Patterns

**Pattern A — Remote cluster with public ingress (default, $0 extra).** In-cluster control plane behind the Strata ingress (or Cloud Run + Firestore), Cloudflare DNS, direct P2P data plane, and the connector's TCP/443 relay via the existing ingress as fallback.

**Pattern B — Private cluster, no public IP, no VMs.** Run `cloudflared` in-cluster and expose the control plane (and connector relay) at `https://vpn.<your-domain>` via Cloudflare Tunnel. The cluster dials out; the laptop reaches it from anywhere. Direct P2P UDP is still attempted first; Tunnel carries enrollment, heartbeats, and the WebSocket/TCP relay fallback. Cloudflare Tunnel is an outbound ingress for the cluster — individual clients still use short stateless HTTPS calls (heartbeats/polls), not persistent streams.

**Pattern C — Guaranteed UDP relay.** Neither Firebase nor Cloudflare free tiers can relay raw UDP WireGuard. Use one tiny always-on operator-owned relay host (~$3–6/month) or Cloudflare Spectrum / Magic WAN (paid). This is optional hardening; the TCP/WS fallback via Pattern B is adequate for UIs and APIs.

#### Connectivity Prerequisites

- **Laptop → cluster from the internet** works when the cluster has either (a) a public ingress/LoadBalancer or (b) an outbound-only Cloudflare Tunnel (or equivalent) to a public hostname. A cluster with no public foothold and no outbound anchor is LAN-only.
- **Bootstrap & persistent control-plane reachability:** For a local `kind`/private cluster, `strata up --vpn` **must not** tear down `fencepost-control` reachability after the first join — clients still need out-of-band access to `fencepost-control` for heartbeats, roaming IP updates, punch signals, revocations, and enrolling additional devices. Expose `fencepost-control` on a persistent non-VPN endpoint: `kind` `extraPortMappings` / NodePort on `localhost` or LAN IP for local dev, or public Ingress / permanent Cloudflare Tunnel for remote private clusters.
- Accessing Strata "via the internet" does not publish Strata services: only authenticated mesh peers reach Guardian/MonoFS/Doctor/lb-edge. The public endpoint serves only the control plane (and optional authenticated relay fallback).

#### Cost Notes

- Cloudflare DNS: free. Cloudflare Tunnel: free tier (requires a domain on Cloudflare; no SLA).
- Firebase/GCP control plane: at the **120s recommended idle heartbeat** with `pendingPunches` embedded in `presence/{nodeId}`, materialized netmap snapshots, and warm-instance `MachineKey`/`keyEpoch` caching, small teams stay inside the free tier (roughly ≤~25 devices ≈ `$0`/month; ~`$6–10`/month at 100 devices; ~`$40–60`/month at 500 devices). A tighter **60s heartbeat** doubles Firestore writes and caps the free tier at **~13 devices**. See [cloud-setup.md](cloud-setup.md) for the exact math.
- Do not use Cloud Run as a long-lived relay: it has no UDP support, and request-duration billing makes persistent relay sessions expensive.
- Optional tiny UDP relay host: ~$3–6/month.

#### Caveats

- **TLS/PQC terminates at the provider edge.** With Cloud Run, Firebase Hosting, or a Cloudflare-proxied Tunnel, hybrid ML-KEM negotiation is chosen by Google/Cloudflare, not by `tlsx`; the `tlsx` end-to-end PQC claim applies to self-hosted, non-proxied deployments.
- **Cloudflare Tunnel free tier has no SLA** and adds latency; use it as bootstrap + fallback, not as the bulk-transfer path.
- **Firebase Hosting cannot proxy WebSockets.** Use Cloud Run only for stateless HTTPS API calls; put stateful relay traffic through the in-cluster connector/Tunnel.
- **Presence/status writes are intentionally steady-state.** Keep them off the netmap ETag/version path so heartbeats do not invalidate every peer's cached map (see §8).

For step-by-step provisioning instructions and cost estimates, see [cloud-setup.md](cloud-setup.md).

---

## 4. Data Plane, Addressing & P2P NAT Traversal

### Virtual Addressing Plan

| Range / Address | Standard | Purpose |
| --- | --- | --- |
| `100.120.0.0/13` | Sub-range of RFC 6598 (`100.64.0.0/10`) | Default IPv4 mesh address pool (`100.120.0.1` – `100.127.255.254`, configurable per network via `--cidr`). Avoids RFC 1918 LANs (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), Docker/kind bridges, **and Tailscale's typical `100.64.x.y–100.119.x.y` range** so both meshes can run side by side. |
| `100.120.0.53` | Reserved inside `100.120.0.0/13` | Local embedded MagicDNS resolver (`100.120.0.53:53`) intercepted inside `fencepostd`. Never routed onto the wire and never collides with Tailscale's `100.100.100.100`. |
| `fd46:706f:7374::/48` | RFC 4193 (ULA) | Fencepost-specific IPv6 mesh address space (enabled in Phase 2/3 alongside dual-stack endpoints). Distinct from Tailscale's `fd7a:115c:a1e0::/48`. |
| `UDP 41820` | Default listen port | Distinct from Tailscale (`41641`) and standard WireGuard (`51820`), with automatic fallback to an ephemeral UDP port if already in use. |

- **IPv4 allocator safety:** `nextIPv4Cursor` explicitly skips network/broadcast addresses and the reserved MagicDNS IP (`100.120.0.53`), wrapping and probing for unused addresses when slots are freed.
- **ISP CGNAT & routing-loop exclusion:** On startup and network changes, `fencepostd` inspects physical/uplink interfaces for any prefix overlapping `100.120.0.0/13` (e.g., ISP, cellular, or Starlink CGNAT), excludes those local uplink prefixes from the TUN route table, and binds/marks `MagicSock` UDP and control-plane HTTPS sockets (`SO_MARK` on Linux, `IP_UNICAST_IF` on Windows) so encrypted transport traffic never loops back into `fp0`/Wintun.

### Tunnel Engine (`wireguard-go` + `MagicSock`)

`fencepostd` embeds `golang.zx2c4.com/wireguard/device` (`wireguard-go`) and replaces its default UDP socket binding with a custom `MagicSock` implementing `conn.Bind`:

- **MTU:** Default `1280` bytes (safe minimum for IPv6, PPPoE, cellular, and nested container overlays without triggering PMTUD blackholes). Configurable via `--mtu` for high-throughput LAN links.
- **Direct Keepalives & Roaming:** Lightweight WireGuard/Disco keepalives travel strictly P2P to maintain NAT pinholes only while a peer session is active. When a laptop changes networks (e.g., home Wi-Fi -> office Ethernet -> hotspot), `MagicSock` detects the interface/STUN IP change (debounced ≥5s), sends one `POST /v1/tenants/{tenantId}/nodes/{id}/endpoints` update to `fencepost-control`, and immediately re-punches direct UDP to active peers.

### Strict P2P Path Selection Priority

Every peer connection evaluates direct paths in strict priority order — **never relaying through `fencepost-control` or your GCP/Firebase project**:

1. **Tier 1 — LAN Direct UDP:** During startup and network changes, `fencepostd` enumerates local non-virtual interface IPv4/IPv6 addresses (e.g., `192.168.1.42:41820`) and advertises them in its endpoint list (supplemented by optional link-local multicast/mDNS discovery on the same subnet). Two devices in the same home/office connect directly at LAN wire speed — **works offline within `maxOfflineCacheHours` using the cached netmap**.
2. **Tier 2 — Direct WAN via UPnP / NAT-PMP / PCP:** On startup, `fencepostd` attempts automatic UDP port mapping on the local router (UPnP IGD, NAT-PMP, or PCP) for its bound UDP port. When successful, inbound peer connections arrive directly without needing hole-punch timing.
3. **Tier 3 — WAN Direct UDP Hole Punching (Two-Phase STUN + Disco Rendezvous):** Each peer probes public STUN (`stun.cloudflare.com:3478` / `stun.l.google.com:19302`) to discover its reflexive public `ip:port` and classify NAT behavior (easy cone vs. symmetric/hard). Because idle heartbeats are 90–120s, cold WAN punching uses a coordinated **two-phase rendezvous**:
   1. **Phase 1 (`punch`):** Initiator A probes STUN, posts `POST /v1/tenants/{tenantId}/nodes/{targetId}/punch` (`{ fromNodeId, punchId, endpoints, ttlSec: 120 }`). The server verifies ACL reachability between `fromNodeId` and `targetId`, applies per-sender rate limits, and appends the entry to the target's bounded `presence.pendingPunches` map (max 8 entries, keyed by `fromNodeId`). A immediately switches to **2s fast-poll** (for up to 60s) and attempts cached LAN/WAN endpoints (using the operator relay fallback for immediate first-packet delivery if available, so browsers do not time out waiting for cold punch).
   2. **Phase 2 (`punchAck` + synchronized fire):** Target B pops the punch signal atomically on its next heartbeat (preventing replay on subsequent 2s polls), re-probes STUN, switches to 2s fast-poll, and replies via `POST /v1/tenants/{tenantId}/nodes/{initiatorId}/punch` with `inReplyTo: punchId`, B's **fresh** LAN/STUN endpoints, and a synchronized `startAt = serverTime + 1s`. A receives `punchAck` within ≤2s; both peers fire simultaneous authenticated **Disco `Ping`/`Pong`** probes at `startAt`. Birthday-paradox port spraying is gated strictly to confirmed hard-to-easy symmetric NAT pairs with a bounded packet budget (`64–128` probes max) to avoid IDS alerts and router conntrack exhaustion.
4. **Escape Hatch (Authenticated Operator-Owned Relay):** If both peers sit behind mutually incompatible symmetric NATs or strict corporate firewalls blocking all outbound UDP (or during cold-punch warm-up), `fencepostd`:
   - Uses an operator-owned **relay/anchor peer** — by default the reachable `fencepost-connector` in the user's Strata cluster (`GET /v1/relay/ws` over TCP/443 via ingress or Cloudflare Tunnel) — or a custom `--relay-peer=<node>` (e.g., the user's own public VPS) to forward encrypted WireGuard ciphertext, **or**
   - Fails fast with clear diagnostics in `fencepost status` and `fencepost netcheck` (explaining which side is symmetric/UDP-blocked and how to fix it via UPnP, port forwarding, IPv6, or `--relay-peer`).

### Authenticated Relay Protocol (`--relay-peer` & `/v1/relay/ws`)

Both peer-hop forwarding (`--relay-peer`) and `fencepost-connector`'s TCP/443 WebSocket fallback (`GET /v1/relay/ws`) use the same minimal, authenticated DERP-like protocol so no relay endpoint can be abused as an open DoS amplifier:

- **Authentication:** On connect, the client proves identity with a signed Ed25519 `MachineKey` challenge-response (or a short-lived control-plane-signed relay ticket). Relays verify tenant membership and ACL eligibility before forwarding to any destination `NodeKey`.
- **Framing:** Length-prefixed binary frames carrying `[dstNodeKey (32B) | wireguardCiphertext]` (max payload `64 KiB`, opaque ciphertext — the relay never decrypts traffic).
- **Guardrails & keepalives:** Per-peer rate/bandwidth quotas prevent noisy-neighbor exhaustion. WebSocket relay connections send `30s` ping/pong keepalives (well under Cloudflare's 100s idle timeout). Because TCP-over-TCP tunneling can degrade throughput under packet loss, `MagicSock` continues attempting direct P2P UDP upgrades in the background and switches back automatically when a direct path succeeds.

```mermaid
sequenceDiagram
    autonumber
    participant A as "Peer A (Windows)"
    participant S as "Public STUN (20B UDP)"
    participant C as "fencepost-control (Scale-to-Zero)"
    participant B as "Peer B (Ubuntu / Cluster)"

    A->>S: "STUN Binding Request (UDP :3478)"
    S-->>A: "Reflexive endpoint A_pub"
    B->>S: "STUN Binding Request (UDP :3478)"
    S-->>B: "Reflexive endpoint B_pub"

    A->>C: "POST /endpoints (debounced, IP change) + GET /map (If-None-Match)"
    C-->>A: "Materialized snapshot [cached locally]"
    B->>C: "POST /endpoints (debounced, IP change) + GET /map (If-None-Match)"
    C-->>B: "Materialized snapshot [cached locally]"

    Note over A,B: "Phase 1: Initiator requests rendezvous (ACL-checked, rate-limited)"
    A->>C: "POST /nodes/B/punch (punchId, A_lan, A_pub)"
    Note over A: "A enters 2s fast-poll (optional relay carries 1st packets)"
    B->>C: "Heartbeat (pops pendingPunches atomically)"
    C-->>B: "punch (from A, punchId, A_lan, A_pub)"

    Note over B: "Phase 2: B re-probes STUN & replies with coordinated startAt"
    B->>S: "Fresh STUN probe"
    S-->>B: "B_pub_fresh"
    B->>C: "POST /nodes/A/punch (inReplyTo=punchId, B_lan, B_pub_fresh, startAt=now+1s)"
    A->>C: "Fast-poll heartbeat (<=2s, pops punchAck)"
    C-->>A: "punchAck (B_lan, B_pub_fresh, startAt)"

    par "Synchronized direct hole punch at startAt"
        A->>B: "Disco Ping (UDP to B_lan / B_pub_fresh)"
        B->>A: "Disco Ping (UDP to A_lan / A_pub)"
    end
    B-->>A: "Disco Pong (UDP direct)"
    Note over A,B: "100% P2P WireGuard UDP active — cloud completely idle"
```

---

## 5. Cryptography, Identity & Post-Quantum Security

Fencepost follows the cryptographic conventions and honest boundary documentation of `strata/docs/post-quantum.md`.

### Three-Key Node Separation

Each node generates and persists three distinct keypairs locally (OS-protected directory: `/var/lib/fencepost/` with `0600` on Linux, `%ProgramData%\Fencepost\` with `SYSTEM`/Administrators ACL on Windows). **No private key ever leaves the device.**

| Key | Algorithm | Purpose | Shared with Control Plane? |
| --- | --- | --- | --- |
| `MachineKey` | Ed25519 | Authenticates and signs the node's API calls to `fencepost-control` and relay handshakes | Public key only |
| `NodeKey` | Curve25519 (WireGuard) | Encrypts direct P2P WireGuard tunnel traffic | Public key only |
| `DiscoKey` | Curve25519 (NaCl Box) | Authenticates direct UDP NAT-traversal probes (`Ping`/`Pong`) | Public key only |

### Node Request Authentication (Canonical Signatures)

Every node-authenticated call to `fencepost-control` (heartbeats, netmap pulls, endpoint updates, punch triggers, logout) is signed with the node's Ed25519 `MachineKey`:

- **Headers:** `X-FP-Node-ID`, `X-FP-Timestamp` (RFC 3339 / Unix ms), `X-FP-Nonce` (128-bit random), and `X-FP-Signature` (base64 Ed25519 signature).
- **Signed payload:** `METHOD\nPATH\nQUERY\nTIMESTAMP\nNONCE\nSHA256(BODY)` (domain-separated with `"fencepost-req-v1\n"`).
- **Replay protection:** Control plane rejects timestamps outside a `±5 min` skew window; non-idempotent enrollment and device-poll endpoints additionally consume nonces transactionally (single-use).

### Transport Security (`tlsx`)

Control-plane HTTPS calls (`fencepostd` -> `fencepost-control`) use `github.com/radryc/tlsx` honoring the standard Strata environment contract:

- `STRATA_TLS_MODE=required`
- `STRATA_TLS_PQC=preferred` (default) or `required` — enforces TLS 1.3 with hybrid **`X25519MLKEM768`**, `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024` key exchange (note: applies end-to-end on self-hosted non-proxied deployments; managed cloud edges select TLS curves themselves).

### Data-Plane Hybrid Post-Quantum PSK (Protocol-Ready in v1, Active in Phase 3)

Standard WireGuard uses Curve25519 (`Noise_IKpsk2`), which is vulnerable to future harvest-now-decrypt-later (HNDL) quantum attacks unless paired with a symmetric pre-shared key (`PresharedKey`). To close both the initial-packet HNDL gap and achieve post-quantum forward secrecy (avoiding static ML-KEM decryption compromise), Fencepost uses **ephemeral ML-KEM-768 keys** with a **reliable 2-phase commit** over authenticated Disco:

1. Prior to sending application data (and periodically every 2–15 minutes, configurable via `off | preferred | required`), peers generate **fresh ephemeral ML-KEM-768 keypairs** (`crypto/mlkem` in Go 1.26). The optional long-term `pqPublicKey` in the netmap is reserved for capability advertisement / identity binding only — not long-term traffic decapsulation.
2. The lexicographically smaller `NodeKey` initiates a chunked, retransmitted 2-phase exchange over authenticated Disco (required because a 1,088-byte ML-KEM-768 ciphertext plus framing approaches the 1280-byte MTU):
   - `PROPOSE(epoch, eph_pk_or_ct)` -> `ACK(epoch)` -> `COMMIT(epoch)`
   - Neither peer swaps its active WireGuard `PresharedKey` until both sides acknowledge the same `epoch`, preventing the silent handshake-drop race inherent in WireGuard's single-PSK slot.
3. Both peers derive the 32-byte ratcheted PSK via `HKDF-SHA3-256(ikm = mlkem_ss || prev_psk, salt = SHA3-256(sorted(NodeKey_A || NodeKey_B) || eph_pk || ct || epoch), info = "fencepost-pq-psk-v2")`.
4. `fencepostd` injects the committed PSK into `wireguard-go` and triggers a clean handshake refresh; if `COMMIT` fails after bounded retries, peers fall back safely to `prev_psk` (or fail closed when policy is `required`).

### Zero-Trust Enforcement & Receiver-Side ACLs

- **Cloud Blindness:** `fencepost-control` only stores public keys, tags, ACL rules, and last-known endpoints. It never sees WireGuard private keys, PQ shared secrets, or user packets.
- **Receiver-Side Packet Filter:** `fencepost-control` compiles the network's declarative ACL policy into compact per-node filter rules cached inside each node's netmap. Every receiving `fencepostd` enforces those rules inside a stateful userspace L3/L4 filter *before* packets leave the TUN interface toward local services. A compromised sender cannot bypass ACLs by altering its own client.

### Honest Cryptographic Boundaries

1. **Initial Key Distribution Trust:** In v1, peers learn each other's `NodeKey` and `PQPublicKey` from `fencepost-control` (TOFU / control-plane-trusted). A fully compromised control plane could attempt a key-substitution attack during initial enrollment. Mitigation path (Phase 4): optional append-only signed key transparency log / node-key pinning verified out-of-band (similar to Tailscale Network Lock).
2. **Strict P2P NAT Boundaries:** Without a cloud-hosted relay, two peers behind **both** strict symmetric NAT (hard-to-hard) or an outbound-UDP-blocking corporate firewall cannot establish a direct UDP session automatically. Mitigations in Fencepost: UPnP/NAT-PMP/PCP auto-mapping, IPv6 direct connectivity (when available), birthday-paradox hole punching (hard-to-easy), clear `fencepost netcheck` diagnostics, and optional user-owned `--relay-peer` forwarding (e.g., routing through the user's own reachable VPS/cluster).
3. **Userspace Throughput:** `wireguard-go` avoids kernel driver installation issues and unifies Windows/Linux/Kubernetes code paths, delivering strong throughput (hundreds of Mbps to multi-Gbps on modern CPUs with GSO/GRO tuning), though still slightly below Linux kernel WireGuard at 10 Gbps+ line rates. Kernel fast-path is deferred to Phase 4.

---

## 6. MagicDNS & Strata Integration

### Embedded Split MagicDNS (`100.120.0.53:53`)

Every `fencepostd` instance runs an in-process DNS responder bound to the virtual IP `100.120.0.53:53` (distinct from Tailscale's `100.100.100.100:53`). The OS is configured with **strict split-DNS** — only Fencepost and Strata domains are routed to `100.120.0.53`. Public domains (`google.com`, `github.com`, `example.com`, corporate internal zones) continue to use the host's normal DNS resolver untouched.

#### Naming Hierarchy

| Query Pattern | Resolves To | Scope |
| --- | --- | --- |
| `<node>` (search domain `fp.internal`) | Peer's `100.120.x.y` | Single mesh network |
| `<node>.fp.internal` | Peer's `100.120.x.y` | Single mesh network |
| `<node>.<net>.mesh.<your-domain>` | Peer's `100.120.x.y` (optional) | Publicly valid DNS name pointing to private VPN IP (for ACME HTTPS certs) |
| `guardian.strata.local`, `monofs.strata.local`, `doctor.strata.local`, `authentik.strata.local`, `kestrel.strata.local`, `agent.strata.local`, `lb.strata.local`, `fcb.strata.local`, `atlas.strata.local`, `atlas-gateway.strata.local`, `grafana.strata.local`, `prometheus.strata.local` | Active Strata cluster's `fencepost-connector` VPN IP | Active default cluster |
| `*.lb.strata.local` (e.g. `8080.lb.strata.local`) | Active Strata cluster's `fencepost-connector` VPN IP | Active default cluster |
| `<svc>.<cluster>.strata.internal` | Specific `<cluster>` gateway VPN IP | Multi-cluster L4/gRPC peering (e.g., `monofs-router.region-b.strata.internal:9090`) |

Switching the active default cluster for `*.strata.local` takes one command:

```bash
fencepost strata list
fencepost strata use prod-eu    # re-points *.strata.local to prod-eu connector
```

> **OS & browser split-DNS gotchas (checked automatically by `fencepost doctor`):**
> - **Linux `.local` & `nsswitch.conf`:** On Ubuntu/Fedora, `systemd-resolved` and `avahi-daemon` both claim `.local`, and `/etc/nsswitch.conf` often lists `mdns4_minimal [NOTFOUND=return]` *before* `resolve`. Fencepost sets `~strata.local` as a unicast routing domain on the TUN link in `systemd-resolved`, and `fencepost doctor` checks `/etc/nsswitch.conf` ordering (plus `avahi` interference) to prevent 5-second mDNS timeouts or premature `NOTFOUND` returns.
> - **Windows bare `<node>` names:** NRPT rules only match domain suffixes (`.fp.internal`, `.strata.local`, `.strata.internal`), so Fencepost also appends `fp.internal` to the Wintun adapter's DNS search suffix list (leaving corporate AD suffixes untouched) and checks for Bonjour/mDNS `.local` conflicts.
> - **Browser DNS-over-HTTPS (DoH / TRR):** Chrome, Edge, and Firefox can enable DoH by default and bypass `100.120.0.53` completely for `*.strata.local` / `*.fp.internal`. `fencepost doctor` detects likely DoH bypasses and prints one-line browser/policy fix instructions.

### `fencepost-connector` (Unprivileged Kubernetes Gateway)

Strata's Helm chart enforces portability: **no `hostPath`, no `hostNetwork`, no Docker socket, and no privileged containers** (`strata/docs/install.md`). `fencepost-connector` preserves this guarantee completely:

- **Userspace networking:** Runs as a standard unprivileged Deployment in the `strata` namespace using **`gvisor/netstack`** — requires zero `CAP_NET_ADMIN`, zero `/dev/net/tun`, and zero `hostNetwork`.
- **Stateful identity across restarts:** Persists its generated keys and `nodeId` in a dedicated Kubernetes Secret (via minimal namespace-scoped RBAC limited to that single Secret name) or optional PVC, with Deployment `strategy: Recreate` (or leader election). Restarts reclaim the exact `100.120.x.y` IP, hostname, and tenant quota slot without breaking active clients or double-counting quota.
- **Same-host `kind` & K8s UDP reachability:** Unprivileged non-`hostNetwork` pods cannot run UPnP/NAT-PMP and advertise unreachable CNI pod IPs (`10.244.x.y`). To enable direct LAN/same-host UDP without hitting router NAT hairpinning, `fencepost-connector` supports an optional UDP `NodePort`/`LoadBalancer` Service (or `kind` `extraPortMappings` for UDP `41820` paired with `--advertise-endpoints <host-ip>:<port>`), and falls back to its authenticated TCP/443 WebSocket relay (`/v1/relay/ws`) whenever UDP is blocked.
- **Auth & tagging:** Bootstraps using a Kubernetes Secret containing a pre-auth key (`FENCEPOST_AUTH_KEY`), automatically tagged `tag:strata-cluster` and labeled with its cluster name (e.g., `strata-dev`, `region-b`). Tagged nodes drop personal `ownerUid` so `autogroup:self` rules never expose clusters to individual laptops.
- **Single-owner port routing (`lb-edge` vs. static forwards):**
  - **HTTP (`:80`):** Inspects HTTP `Host` headers — routes `<port>.lb.strata.local` and `<service_name>.lb.strata.local` to `lb-edge`'s allocated `external_port`, and forwards other `*.strata.local` hosts to the cluster Ingress controller (`ingress-nginx` or `traefik`), preserving `Host` headers.
  - **HTTPS (`:443`):** Uses **TLS SNI passthrough (no MITM termination)** to Ingress, routing to `lb-edge` only for routes flagged `TLS: true` in `lb-edge` metadata. Plaintext HTTP `lb-edge` services use `:80` or `:<external_port>` (or Phase 3 DNS-01 ACME TLS on `*.<cluster>.mesh.<your-domain>`).
  - **L4/gRPC direct forwards & collision prevention:** When `lbEdge.enabled` is active, **`lb-edge` owns all pinned and dynamic ports it publishes** (`3000, 8080, 8082, 8083, 8090, 9090, 18080, 28088, 10000-60000`) and `fencepost-connector` does **not** bind duplicate static forwards on `8080, 8090, 9090, 18080`. Static direct forwards apply only to non-`lb-edge` internal ports (`doctor-ingest:4317,4318`, `atlasd:30089`, plus `monofs-router:9090/8080`, `guardiand:8090`, `doctor-query:18080` *only* when `lb-edge` is disabled). `fencepost-connector` also enforces a reserved-port skip list (`80, 443, 4317, 4318, 30089`) so dynamic `lb-edge` allocations never cause `address already in use` errors.
- **Multi-cluster Strata peering & OIDC:** Primary and secondary Strata clusters each run `fencepost-connector`. Service-to-service peering (remote Guardian pushers, secondary `atlas-agent`, `monofs` replication) dials stable L4/gRPC VPN names (`monofs-router.primary.strata.internal:9090`, `atlasd.primary.strata.internal:30089`) over direct P2P WireGuard — eliminating `monofs.routerExternal`, `monofs.nodeExternal`, `atlas.grpcExternal`, and hardcoded `172.18.0.x` node IPs. For browser UIs / Authentik OIDC SSO on a non-default cluster, users run `fencepost strata use <cluster>` so `*.strata.local` Ingress rules and OIDC `redirect_uri` match unmodified (optional `Host` rewriting applies only to stateless HTTP APIs).

### `lb-edge` Compatibility & Optional Dynamic Port Integration

Fencepost is validated against Strata's existing L4 traffic plane (`lb/pkg/registry/server.go`, `lb/pkg/registry/state.go`, `lb/pkg/model/types.go`, and `strata/deploy/helm/strata/files/partitions/lb.yaml`):

- **Coexistence & zero-impact guarantee:** `fencepost-connector` and `lb-edge` operate on separate layers and do not conflict. `fencepost-connector` owns encrypted P2P L3/L4 VPN transport and MagicDNS, while `lb-edge` continues to own Strata's service registry, dynamic port allocator (`10000–60000` plus pinned ports `3000`, `8080`, `8082`, `8083`, `8090`, `9090`, `18080`, `28088`), round-robin TCP proxy, passive circuit breaker (3 consecutive dial failures), KVS-backed drain controller, and Prometheus/OTLP metrics. Existing `lb.strata.local` (`lb-edge:18081`) and `<port>.lb.strata.local` Ingress routes keep working unmodified.
- **Optional dynamic port sync (`--lb-registry`, zero changes required to `lb-edge`):** When enabled, `fencepost-connector` polls `lb-edge`'s existing registry API every `2s` (matching `LB_SYNC_EVERY`):
  - HTTP `GET http://lb-edge.<ns>.svc.cluster.local:18081/services` returning `model.Snapshot` (`account`, `service_name`, `protocol`, `description`, `external_port`, `backends`), **or**
  - gRPC `DiscoveryRegistry.ListServices` on `lb-edge.<ns>.svc.cluster.local:15051`
  - Optional `Authorization: Bearer <LB_REGISTRY_TOKEN>` (matching `BearerAuthUnaryInterceptor` / `authMiddleware`; unauthenticated in local dev stacks).
  - **Zero cloud control-plane churn:** Because wildcard `*.lb.strata.local` and cluster aliases already resolve locally via MagicDNS to the connector's single VPN IP, `lb-edge` port allocations and deregistrations stay 100% in-cluster with zero Firestore or control-plane writes.
- **Data-plane forwarding (preserves drains & circuit breakers):**
  - **L4 TCP/gRPC dynamic listeners:** For each allocated `external_port` in the `lb-edge` snapshot, `fencepost-connector` dynamically opens TCP listener `:<external_port>` on its `gvisor/netstack` VPN IP and proxies raw TCP into **`lb-edge`'s proxy listener** (never bypassing `lb-edge` directly to backend pods). This preserves `lb-edge` round-robin balancing, circuit breaking, KVS drains, PROXY v1 headers, and metrics. When `lb-edge` releases a port, `fencepost-connector` drains active connections and closes the listener.
  - **L7 HTTP/SNI convenience routing:** On VPN port `:80`, `fencepost-connector` inspects HTTP `Host` headers to route `<port>.lb.strata.local` and `<service_name>.lb.strata.local` directly to `lb-edge`'s allocated `external_port` — making dynamically allocated ports (`10000–60000`) immediately reachable over HTTP without editing `Ingress/strata-lb-ports` or `.Values.lb.portHosts`. On `:443`, `fencepost-connector` uses SNI passthrough only for routes flagged `TLS: true` in `lb-edge` metadata (no MITM termination).
- **Kubernetes `ClusterIP` Service port-list pitfall & solutions:** Dialing `Service/lb-edge` (`ClusterIP`) only reaches ports statically listed in `Service/lb-edge.spec.ports` (`3000, 8080, 8082, 8083, 8090, 9090, 18080, 28088, 15051, 18081, 19090`); dynamically allocated ports (`10000–60000`) are dropped by kube-proxy. Two unprivileged options solve this cleanly:
  1. **Headless Service pod-IP dialing (recommended standalone pod):** Add a headless Service (`lb-edge-headless`, `clusterIP: None`) selecting `app: lb-edge` so `fencepost-connector` dials the `lb-edge` pod IP directly on any dynamically opened port `1–65535`.
  2. **Sidecar mode:** Run `fencepost-connector` as an optional container inside the `lb-edge` Deployment pod, dialing `127.0.0.1:<external_port>` over pod loopback with zero extra network hop.
- **Port reservation & ACL boundary:** Ports `:80`, `:443`, `:4317`, `:4318`, and `:30089` stay in `fencepost-connector`'s reserved skip list so dynamic `lb-edge` allocations never collide with Ingress/OTLP/Atlas listeners. Receiver-side Fencepost ACLs still gate which VPN peers may reach `lb-edge` allocated ports (for example, pinned ports or `10000-60000`).
- **Multi-tenant filtering (optional):** Passing `--lb-account=<tenant-slug>` to `fencepost-connector` exposes only `lb-edge` services whose `guardian.intent/account` matches that tenant. Because `10000–60000` is a shared dynamic range, deploy **one `fencepost-connector` instance per tenant account** when strict tenant-level L4 isolation is required.

```mermaid
flowchart LR
    CLIENT["VPN Client (Windows / Linux)"] -->|"Direct P2P WireGuard UDP"| CONN["fencepost-connector (ACL + dynamic listeners)"]
    CONN -->|"TCP :external_port (pod IP or 127.0.0.1)"| LB["lb-edge (round-robin, CB, drains, metrics)"]
    LB -->|"Proxied TCP"| BACKENDS["Backend Pods"]
    CONN -.->|"2s poll: GET /services or gRPC ListServices"| LB
```

### Strata CLI & Helm Integration

Planned minimal touchpoints in the `strata` repository (Phase 2):

- **Helm values (`deploy/helm/strata/values.yaml`):**
  ```yaml
  fencepost:
    enabled: false
    clusterName: strata-dev
    controlUrl: ""                      # required: operator's control plane URL
    authKeySecret: fencepost-auth-key   # key: FENCEPOST_AUTH_KEY
    services:
      ingress: ingress-nginx-controller.ingress-nginx.svc.cluster.local
    lbEdge:
      enabled: auto                     # auto-discovers lb-edge when present; set false to disable
      registryHttpUrl: http://lb-edge.strata.svc.cluster.local:18081
      dialTarget: lb-edge-headless.strata.svc.cluster.local   # or 127.0.0.1 in sidecar mode
      tokenSecret: ""                   # optional: secret key for LB_REGISTRY_TOKEN
  ```
- **Plug-and-play `strata up --vpn`:**
  - **Zero cloud accounts required:** If `--fencepost-url` is omitted, `strata up --vpn` automatically deploys a lightweight in-cluster `fencepost-control` (`--store=sqlite`, pure-Go `modernc.org/sqlite`, `--auth-mode=invite` or Authentik OIDC), exposes it persistently out-of-band (`kind` `extraPortMappings` / NodePort on `localhost`/LAN IP, or Ingress / permanent Cloudflare Tunnel on remote clusters — **never torn down after join**), wires stateful `fencepost-connector` (plus optional UDP port mapping for same-host `kind`), auto-discovers `lb-edge`, and prints one copy-paste `fencepost join <invite-link>` command to run on your laptop.
  - **BYO cloud control plane:** Pass `strata up --vpn --fencepost-url https://vpn.<your-domain>` to attach the cluster to your own cloud or self-hosted control plane instead.
  - Skips the legacy `/etc/hosts` banner on completion.

### Optional Browser HTTPS Over VPN (Phase 3)

For teams that want green-lock HTTPS on Strata UIs without trusting self-signed CAs, `fencepost-connector` (or `cert-manager`) can request a wildcard Let's Encrypt certificate for `*.<cluster>.mesh.<your-domain>` using **DNS-01 ACME** (e.g., Cloudflare DNS provider) — never exposing the cluster to the public internet while still serving publicly trusted TLS certificates exclusively to authenticated VPN peers.

---

## 7. Cross-Platform Client Design & Packaging

### Daemon / CLI Split & Local IPC

Both Linux and Windows split Fencepost into a privileged background service (`fencepostd`) and an unprivileged user CLI (`fencepost`):

| OS | Daemon Process | Local IPC Channel | IPC Access Control | Config / Key / Cache Dir |
| --- | --- | --- | --- | --- |
| Ubuntu / Fedora | `fencepostd` (`systemd` service) | Unix socket `/run/fencepost/fencepostd.sock` | `root:fencepost` group (`0660`) | `/var/lib/fencepost/` (`0700`, daemon state & `config.yaml`); `/etc/fencepost/` (optional read-only admin override) |
| Windows 10 / 11 | `FencepostService` (Windows Service) | Named Pipe `\\.\pipe\fencepostd` | DACL allowing `SYSTEM`, Administrators, and interactive logged-in user (operator) | `%ProgramData%\Fencepost\` (admin-only ACL) |

> **IPC Privilege Boundary:** Day-to-day commands (`up`, `down`, `status`, `sync`, `strata use`, `doctor`, `ping`) work unprivileged via the local IPC channel. However, **changing `--control-url` or joining/re-enrolling against a different control server requires OS elevation** (`sudo`/root on Linux, UAC/Administrators on Windows) so an unprivileged process running as the desktop user cannot silently hijack machine-wide `*.strata.local` split-DNS.

### Optional System Tray Helper (Phase 4)

On Windows, `fencepostd` runs as a background service and publishes connection and security events over its local named pipe. An optional per-user tray helper displays taskbar notifications for those events and provides quick status/actions.

- `fencepostd` remains the always-on background service and owns the TUN/Wintun device, control-plane sync, local netmap cache, and IPC endpoint. The tray UI is never part of the privileged service process.
- A lightweight per-user tray helper starts in the interactive login session, connects to `fencepostd`, and shows taskbar/tray notifications for:
  - VPN connected/disconnected
  - Node revoked or key rejected
  - Offline netmap cache expired
  - Updates required / doctor warnings
- Clicking a notification opens `fencepost status` details or the relevant fix action.
- Tray notifications and the helper remain optional for headless or server installs and are grouped under the Phase 4 system tray milestone. Linux servers and CLI-only deployments continue to operate normally without any tray component.

### Platform Matrix & OS-Specific Engineering

#### Ubuntu (22.04 LTS / 24.04 LTS+, `amd64` / `arm64`)

- **Packaging:** Signed `.deb` package + APT repository + `curl -fsSL https://github.com/radryc/fencepost/releases/latest/download/install.sh | sh`.
- **Service:** `systemd` unit running with hardened sandboxing and minimal capabilities:
  - `AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE`
  - `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE`
  - `ProtectSystem=strict`, `ReadWritePaths=/var/lib/fencepost /run/fencepost` (runtime-written `config.yaml`, keys, and netmap cache live under `/var/lib/fencepost/`; `/etc/fencepost/config.yaml` is read-only admin override; `/etc/resolv.conf` write path is added only by the non-`systemd-resolved` fallback drop-in)
- **Tunnel & Routes:** `/dev/net/tun` interface (`fp0`) configured via Go `netlink`.
- **Split DNS:** `systemd-resolved` D-Bus API (`SetLinkDNS`, `SetLinkDomains` with routing-only prefix `~fp.internal`, `~strata.local`, `~strata.internal`). Cleanly falls back to `resolvconf` or scoped `/etc/resolv.conf` management if `systemd-resolved` is disabled (with atomic backup & restore on shutdown).

#### Fedora (40+, `x86_64` / `aarch64`)

- **Packaging:** Signed `.rpm` package + DNF repository + same `install.sh` auto-detector.
- **SELinux (First-Class Support):** Ships a compiled SELinux policy module (`fencepost.te` / `fencepost.pp`) installed automatically by RPM `%post` scriptlets. Labels `/usr/sbin/fencepostd` as `fencepost_exec_t`, `/var/lib/fencepost` as `fencepost_var_lib_t`, `/run/fencepost` as `fencepost_var_run_t`, and `/etc/fencepost` as read-only `fencepost_etc_t`, granting minimal permissions for `tun_socket`, `netlink_route_socket`, UDP/TCP socket binds, and `systemd-resolved` D-Bus communication. **Users never have to run `setenforce 0`.**
- **`firewalld` Integration:** Ships a `firewalld` service/zone snippet placing `fp0` in a dedicated `fencepost` zone and **dynamically registers the actual bound UDP port** (default `41820`, or fallback ephemeral port) via `firewalld` D-Bus so inbound peer UDP hole punching works immediately **without disabling `firewalld`**.
- **Split DNS:** `systemd-resolved` D-Bus API (Fedora's default resolver), setting `~strata.local` with unicast routing precedence over mDNS (and verified against `/etc/nsswitch.conf` by `fencepost doctor`).

#### Windows (10 / 11, `amd64` / `arm64`)

- **Packaging:** Signed `.msi` (WiX Toolset v4), `winget install Strata.Fencepost`, and PowerShell one-liner `irm https://github.com/radryc/fencepost/releases/latest/download/install.ps1 | iex`.
- **Virtual NIC:** Bundles the official WHQL-signed **`wintun.dll`** directly in the installer — zero reboot required, no "Install unsigned driver?" wizard, fast ring-buffer packet I/O.
- **Service:** Native Windows Service (`FencepostService`, auto-start on boot with failure recovery restart policy).
- **Routes:** Configured via `golang.zx2c4.com/wireguard/windows/tunnel/winipcfg` (Wait/LUID-based IP helper API, deterministic cleanup on disconnect).
- **Split DNS (NRPT):** Registers **Name Resolution Policy Table (NRPT)** rules (`.fp.internal`, `.strata.local`, `.strata.internal`, and configured mesh zones) pointing exclusively to `100.120.0.53`, plus adds `fp.internal` to the Wintun adapter's DNS search suffix list so bare `<node>` lookups resolve without disturbing corporate AD suffixes. Guarantees full removal of NRPT rules on `fencepost down`, service stop, and MSI uninstall — plus a startup orphan-rule sweep after unexpected power loss.
- **Windows Defender Firewall:** Installer creates minimal inbound/outbound rules for `fencepostd.exe` (UDP direct peer port) and interface-scoped traffic on the `Fencepost` Wintun adapter so Windows never pops up confusing firewall prompt dialogs.

### Target CLI Reference

Commands are organized with progressive disclosure so everyday users only ever need the first block:

```text
# Everyday commands (plug-and-play)
fencepost join <invite>       One-step setup from an invite link or code (saves server & connects)
fencepost up                  Connect (first run prompts once for your server domain + browser login)
fencepost down                Disconnect tunnel and cleanly revert routes/split-DNS
fencepost status [--json]     Show connection state, tenant quota (e.g., acme 6/10), peers, and RTT
fencepost doctor              Plain-English health check with one-line fix hints for any issue

# Operator & advanced commands / flags
fencepost up [flags]
  --control-url string        Set/override control plane URL (auto-discovers /.well-known/fencepost; requires elevation to switch)
  --auth-key-file string      Non-interactive enrollment from file (or FENCEPOST_AUTH_KEY env; preferred over CLI flags to avoid history/cmdline leaks)
  --auth-key string           Non-interactive enrollment (legacy/CI shorthand)
  --hostname string           Override node name in MagicDNS
  --advertise-tags strings    Request ACL tags (validated against policy tagOwners; tagged nodes drop user ownership)
  --stun strings              Override STUN servers (default public Cloudflare/Google STUN)
  --relay-peer string         Optional user-owned peer node for incompatible symmetric NATs
  --allow-relay-peer          Opt in to forwarding ciphertext for other authorized peers
  --mtu int                   Override tunnel MTU (default 1280)

fencepost sync                Force an immediate conditional netmap refresh from control plane
fencepost login               Authenticate browser session via device-code flow
fencepost logout              Revoke current node session and clear local machine key
fencepost ping <node|ip>      Send direct P2P Disco ping and report latency
fencepost netcheck            Probe STUN, NAT mapping type, UPnP/NAT-PMP, IPv4/IPv6
fencepost strata list         List reachable Strata cluster connectors
fencepost strata use <name>   Point *.strata.local MagicDNS to the specified cluster
fencepost lb list             Show live lb-edge allocated ports, protocols, and VPN endpoints
fencepost lb forward [--port N]  Mirror lb-edge allocated port(s) on local 127.0.0.1:<port> over VPN
fencepost tenant create <slug> --max-endpoints <Y>   Create a tenant with endpoint cap Y (platform_admin)
fencepost tenant list                                List tenants and used/limit endpoint counts
fencepost tenant set-quota <slug> --max-endpoints <Y>  Update endpoint cap Y (platform_admin)
fencepost tenant suspend|activate <slug>             Block/re-enable new enrollments for a tenant
fencepost routes              Inspect active VPN routes and split-DNS rules
fencepost version             Show binary version, commit, and platform details
```

---

## 8. Control Plane API, Tenants, Schema & ACL Policy

### Accounts, Tenants & Endpoint Quotas

Fencepost supports strict multi-tenant **accounts / tenants** where operators specify a hard cap `maxEndpoints` (`Y`) per tenant `X`:

- **Hierarchy & hard isolation:** `Tenant (Account)` -> `Network(s)` (default `1` per tenant for plug-and-play simplicity) -> `Endpoints (Nodes)`. Tenants are strictly isolated: peers in Tenant A never receive keys, IPs, MagicDNS records, or netmaps from Tenant B.
- **Roles (RBAC):**
  - `platform_admin` (configured at startup via `--platform-admins` / `FENCEPOST_PLATFORM_ADMINS`): creates/suspends/deletes tenants and sets `maxEndpoints` (`Y`).
  - `tenant_admin`: manages members, ACLs, auth keys, invites, and revokes devices inside their own tenant; can view quota usage (`used / limit`), but **cannot raise their own `maxEndpoints`**.
  - `member`: enrolls and uses their own devices within their tenant's cap.
- **Quota semantics (what counts toward `Y`):**
  - Every active (non-revoked, non-expired) registered node — Windows/Linux client, server, or `fencepost-connector` pod — consumes `1` endpoint slot.
  - Re-registering or refreshing an existing `MachineKey` / `nodeId` (reboot, key rotation, IP change) reuses its existing slot and never double-counts.
  - Revoking a node (`DELETE /v1/tenants/{tenantId}/nodes/{id}` or `fencepost logout`) immediately decrements `activeEndpointCount`.
  - Expired ephemeral nodes (for example, short-lived CI runners or temporary `kind` pods) are lazily reaped in a bounded batch (up to 10 nodes per transaction) where `ephemeral == true && leaseExpiresAt < now`, so dead pods never permanently lock a tenant out without scanning `presence` docs or exceeding Firestore transaction limits.
  - Special `maxEndpoints` values: `> 0` enforces a hard cap, `0` blocks all new enrollments, `-1` disables the cap (unlimited; convenient for single-user local `strata up --vpn`).
  - **Graceful quota reduction:** Lowering `maxEndpoints` below the current `activeEndpointCount` never kicks existing online devices offline; it blocks all *new* enrollments until `activeEndpointCount < maxEndpoints`.
- **Atomic enforcement (zero race conditions, zero steady-state cloud cost):**
  - Quota checks run **only** on registration and revocation — never on P2P traffic or conditional `304` netmap pulls.
  - Enforced atomically inside a single Firestore transaction (`--store=firestore`, with jittered exponential backoff retries on `ABORTED` contention), SQLite `BEGIN IMMEDIATE` transaction (`--store=sqlite`, pure-Go `modernc.org/sqlite`), or versioned per-tenant MonoFS CAS blob (`--store=monofs`, recommended only for small deployments; SQLite is preferred for in-cluster control planes to avoid circular MonoFS bootstrap dependencies).
- **Quota exceeded response (`403 Forbidden`):**
  ```json
  {
    "error": "tenant_endpoint_quota_exceeded",
    "tenantId": "acme",
    "used": 10,
    "limit": 10,
    "message": "Tenant 'acme' has reached its limit of 10/10 endpoints. Remove an unused device or ask your administrator to raise the quota."
  }
  ```
  The CLI renders that plain-English message directly so users know immediately what to do.
- **Invite links & `fencepost://` trust model:** Invite links carry `controlUrl` plus a short-lived opaque `inviteToken` (stored as SHA-256 hash in `tenants/{tenantId}/invites/{inviteHash}`) — **never** a raw reusable `authKey`. Clicking a `fencepost://` URI must display an interactive confirmation showing the target server domain and tenant before mutating config or enrolling. Single-user / local `strata up --vpn` setups auto-provision a `default` tenant transparently.

### Stateless REST API (`fencepost-control`)

Base URL: `https://api.vpn.<your-domain>` (user-configured at startup; also reachable via `https://vpn.<your-domain>/api/**` when behind a hosting rewrite). All endpoints are short-lived, stateless HTTPS calls designed for `min-instances=0` scale-to-zero execution. `MachineKey` endpoints use the canonical Ed25519 signature headers defined in §5.

| Method & Path | Auth | Call Frequency | Purpose |
| --- | --- | --- | --- |
| `GET /.well-known/fencepost` | Anonymous | First run / setup | Auto-discovery document returning `apiUrl`, `consoleUrl`, and default `stunServers` so users only ever need to enter a bare domain. |
| `POST /v1/admin/tenants` | `platform_admin` | On demand | Creates a tenant (`slug`, `name`, `maxEndpoints`, optional `maxNetworks`) and its default network. |
| `GET /v1/admin/tenants` | `platform_admin` | Console / CLI | Lists all tenants with `status`, `activeEndpointCount`, and `maxEndpoints`. |
| `PATCH /v1/admin/tenants/{tenantId}` | `platform_admin` | On demand | Updates tenant `maxEndpoints` (`Y`), `maxNetworks`, or `status` (`active` / `suspended`). |
| `DELETE /v1/admin/tenants/{tenantId}` | `platform_admin` | On demand | Deletes a tenant and revokes its nodes, auth keys, invites, and networks. |
| `GET /v1/tenants/{tenantId}/quota` | `tenant_admin` / `member` | Status / console | Returns `{ used, limit, remaining, status }` for the tenant. |
| `GET / POST / DELETE /v1/tenants/{tenantId}/members[/{uid}]` | `tenant_admin` | On demand | Lists, invites/adds, or removes tenant members and updates roles (`tenant_admin` / `member`). |
| `POST / GET / DELETE /v1/tenants/{tenantId}/invites[/{id}]` | `tenant_admin` | On demand | Creates, lists, or revokes short-lived opaque invite tokens (SHA-256 hash stored only). |
| `POST /v1/auth/device/start` | Anonymous / `MachineKey` | Login only | Starts OAuth2-style device login flow; returns `deviceCode`, `userCode`, and `verificationUrl` (`https://vpn.<your-domain>/login?code=...`). |
| `POST /v1/auth/device/approve` | User token (Firebase / OIDC) | Login only | Approves a pending `userCode` from the Web Console and binds it to the target tenant/network. |
| `POST /v1/auth/device/poll` | `MachineKey` signature | During login only | Polls for browser approval; returns signed short-lived enrollment grant scoped to the target tenant once user completes login (single-use nonce). |
| `POST /v1/nodes/register` | Enrollment grant, `inviteToken`, or `authKey` | Once / key rotation | Registers or refreshes a node (`MachineKey`, `NodeKey`, `DiscoKey`, optional `PQPublicKey`, OS metadata, tags validated against `tagOwners`). Atomically enforces tenant `maxEndpoints`, reaps up to 10 expired ephemeral nodes, allocates `100.120.x.y`, and rebuilds `snapshots/latest`. |
| `GET /v1/tenants/{tenantId}/nodes` | `tenant_admin` / `member` | Console / CLI | Lists tenant nodes merged with live `presence` online/offline status (scoped by ACL visibility). |
| `GET /v1/tenants/{tenantId}/nodes/{id}/map` | `MachineKey` signature | Sparse (`If-None-Match`) | Cold path. Serves the **materialized `snapshots/latest` doc** (1 Firestore read, or 0 on warm instance cache) with `ETag: "netmapVersion:policyVersion:keyEpoch"`; returns `304 Not Modified` when unchanged. Carries **no** presence or signaling state. |
| `POST /v1/tenants/{tenantId}/nodes/{id}/heartbeat` | `MachineKey` signature | Every **120s** idle (2s fast-poll) | Hot path. Updates `presence/{nodeId}` **without bumping `netmapVersion`**; atomically pops `pendingPunches`, lazily extends ephemeral `leaseExpiresAt` when `<50%` remains, and returns current `keyEpoch`/`netmapVersion`/`policyVersion` + `revoked`. |
| `POST /v1/tenants/{tenantId}/nodes/{id}/endpoints` | `MachineKey` signature | **Only on IP/NAT change** (≥5s debounce) | Updates node's LAN/WAN reflexive endpoints, bumps `netmapVersion`, and rebuilds `snapshots/latest`. Never called on heartbeats. |
| `POST /v1/tenants/{tenantId}/nodes/{id}/punch` | `MachineKey` signature | Missing direct path / `punchAck` | ACL-checked and rate-limited. Appends a bounded entry (120s expiry, max 8) to the target's `presence.pendingPunches`, popped atomically on the target's next heartbeat. |
| `GET /v1/tenants/{tenantId}/networks/{id}/policy` | `tenant_admin` | Console load | Reads the network's declarative ACL / MagicDNS policy JSON. |
| `PUT /v1/tenants/{tenantId}/networks/{id}/policy` | `tenant_admin` | Policy edit | Validates, saves, bumps `policyVersion`, and rebuilds `snapshots/latest` so peers pick up changes on next pull. |
| `GET / POST / DELETE /v1/tenants/{tenantId}/networks/{id}/dns-records[/{recordId}]` | `tenant_admin` | On demand | Manages custom MagicDNS overrides and rebuilds `snapshots/latest`. |
| `GET / POST / DELETE /v1/tenants/{tenantId}/networks/{id}/auth-keys[/{keyId}]` | `tenant_admin` | On demand | Lists, creates, or revokes reusable/single-use pre-auth keys (ephemeral or persistent, scoped tags, expiry). Stores **SHA-256 hash only**. |
| `DELETE /v1/tenants/{tenantId}/nodes/{id}` | `tenant_admin`, Owner, or node `MachineKey` | On revoke / `logout` | Revokes node, atomically decrements `activeEndpointCount`, bumps `netmapVersion` and `keyEpoch`, and rebuilds `snapshots/latest` so all honest peers evict its `NodeKey`. |
| `GET /healthz` | Anonymous | Health check | Liveness / readiness check for Cloud Run & self-hosted deployments. |

### Presence, Status & Signaling (Hot Path)

Fencepost deliberately splits **cold netmap state** (keys, endpoints, ACLs/policy — stored as a single materialized `snapshots/latest` doc, cached in memory on warm instances, served with `ETag: "netmapVersion:policyVersion:keyEpoch"` / `304`) from **hot presence/signaling state** (who is online, embedded `pendingPunches`, revocation notices — changes constantly). Keeping these paths separate allows the control plane to stay scale-to-zero while providing reliable two-phase NAT traversal and accurate status.

- **Heartbeat:** `POST /v1/tenants/{tenantId}/nodes/{id}/heartbeat` is a short, stateless HTTPS call (no WebSocket/SSE). Recommended default idle cadence is **120s** (configurable `90–120s` for cloud deployments; 120s keeps ~25 devices inside Firestore's free tier), switching to a fast **~2s cadence for up to 60s** while a punch rendezvous is active. It updates `presence/{nodeId}` without touching `netmapVersion`.
- **Heartbeat response & atomic pop:** `{ pendingPunches: [...], netmapVersion, policyVersion, keyEpoch, revoked, serverTime }`. Pending punch signals live directly on `presence/{nodeId}` (eliminating a separate per-heartbeat collection query) and are **atomically popped/cleared on delivery** so 2s fast-poll never replays stale signals. When `netmapVersion`, `policyVersion`, or `keyEpoch` differs from the client's cached tuple, the client immediately triggers `GET /map`.
- **Punch TTL:** `pendingPunches` entries expire after `max(120s, 2 × heartbeatInterval)` (e.g., `240s` at 120s idle cadence) so the target reliably receives them before expiry.
- **Online/offline status:** a node is `online` if `lastSeen` is within ~3× the heartbeat interval (e.g., ≤360s at 120s cadence), otherwise `offline`. Ephemeral nodes carry a `leaseExpiresAt` field on `nodes/{id}`, lazily refreshed on heartbeat only when `<50%` of the lease remains (e.g., every ~15 min for a 30-min lease), enabling safe bounded reaping inside registration transactions.
- **Peer-driven revocation & key epochs:** Security **never** relies on a compromised client obeying `revoked: true`. When `DELETE .../nodes/{id}` runs, the control plane bumps `keyEpoch` and rebuilds `snapshots/latest` without the revoked node. **All honest peers** observe the bumped `keyEpoch` on their next heartbeat, pull `GET /map`, and evict the revoked peer's `NodeKey` from WireGuard. Offline peers that never reconnect are bounded by `maxOfflineCacheHours` (default `24h`, range `1h–168h`).
- **Status/telemetry (optional):** heartbeats may include a compact path summary (e.g., `lan`/`wan`/`relay`/`none`, RTT, client version) so status views work even when P2P probes are failing. Keep payloads tiny; detailed diagnostics stay local or are exported via Doctor OTLP in Phase 4.
- **Backends & cost math:** Firestore stores presence in `tenants/{tenantId}/presence/{nodeId}` (1 write + 1 warm-cached read per heartbeat, zero separate punch-signal collection query) and caches immutable `MachineKey` public keys and `keyEpoch` in warm instance memory (15–30s TTL). At a **120s default idle heartbeat** (720 writes/day/device), ≤~25 devices stay inside Firestore's free tier (~18k writes/day, ~18–25k reads/day); 100 devices ≈ `$6–10/month`; 500 devices ≈ `$40–60/month`. A tighter 60s heartbeat doubles writes and caps the free tier at ~13 devices.

### Reference Firestore Collections Schema (`<your-gcp-project>`)

(Logical equivalent schema is used for `--store=sqlite` and `--store=monofs`.)

```text
tenants/{tenantId}
  name: string                   # e.g. "Acme Corp"
  slug: string                   # unique URL-safe identifier, e.g. "acme" (or "default")
  status: "active" | "suspended" # suspended blocks new enrollments
  maxEndpoints: number           # hard cap Y (>0 capped, 0 none, -1 unlimited)
  activeEndpointCount: number    # atomically updated inside register/revoke tx
  maxNetworks: number            # default 1
  defaultNetworkId: string
  createdAt: timestamp
  updatedAt: timestamp

tenants/{tenantId}/members/{uid}
  email: string
  role: "tenant_admin" | "member"
  addedAt: timestamp

tenants/{tenantId}/invites/{inviteHash}
  networkId: string
  createdByUid: string
  role: "member" | "tenant_admin"
  maxUses: number
  uses: number
  expiresAt: timestamp           # Firestore TTL: short-lived invite expiry
  revoked: bool

tenants/{tenantId}/networks/{networkId}
  name: string                   # e.g. "team-dev"
  cidr: string                   # default "100.120.0.0/13"
  domain: string                 # e.g. "fp.internal"
  publicMeshDomain: string       # optional, e.g. "mesh.<your-domain>"
  nextIPv4Cursor: number         # atomic allocator cursor (skips net/bcast & .0.53)
  netmapVersion: number          # bumped on node key/endpoint/policy change;
                                 # NEVER bumped by heartbeat/presence updates
  keyEpoch: number               # bumped on revocation/key rotation; returned by heartbeat
  policyJson: string             # validated ACL & autoApprover policy
  policyVersion: number
  maxOfflineCacheHours: number   # default 24 (range 1..168)
  createdAt: timestamp

tenants/{tenantId}/networks/{networkId}/snapshots/latest
  etag: string                   # "netmapVersion:policyVersion:keyEpoch"
  netmapVersion: number
  policyVersion: number
  keyEpoch: number
  compressedPayload: bytes       # gzip/zstd serialized netmap (chunked if >200 nodes)
  updatedAt: timestamp

tenants/{tenantId}/presence/{nodeId}
  networkId: string
  lastSeen: timestamp            # updated on every heartbeat
  expiresAt: timestamp           # Firestore TTL: ~3x heartbeat interval (readers check timestamp)
  clientVersion: string
  pathSummary: { type: "lan"|"wan"|"relay"|"none", rttMs: number } | null
  pendingPunches: map<fromNodeId, {
    punchId: string,
    inReplyTo: string | null,
    endpoints: string[],         # sender's fresh LAN + STUN candidates
    startAt: timestamp | null,   # coordinated fire time (set on punchAck)
    expiresAt: timestamp         # max(120s, 2x heartbeat interval)
  }>                             # max 8 entries; atomically popped on heartbeat read

tenants/{tenantId}/nodes/{nodeId}
  networkId: string
  ownerUid: string               # empty if tagged server/cluster key
  hostname: string               # MagicDNS label (unique per network)
  ipv4: string                   # e.g. "100.120.0.14"
  ipv6: string                   # reserved ULA inside fd46:706f:7374::/48
  machineKey: string             # base64 Ed25519 public key
  nodeKey: string                # base64 Curve25519 WireGuard public key
  discoKey: string               # base64 Curve25519 Disco public key
  pqPublicKey: string            # optional capability advertisement (ephemeral ML-KEM-768 used per session)
  os: "windows" | "ubuntu" | "fedora" | "k8s" | "linux"
  clientVersion: string
  tags: string[]                 # e.g. ["tag:strata-cluster"]
  clusterName: string            # optional, e.g. "strata-dev"
  relayPeer: bool                # optional user-owned peer-hop opt-in
  ephemeral: bool
  leaseExpiresAt: timestamp | null  # lazily refreshed on heartbeat when <50% remains (used for bounded tx reaping)
  endpoints: string[]            # last reported LAN + WAN ip:port list
  lastSeen: timestamp            # updated on register/endpoint change; live presence in presence/{nodeId}
  expiresAt: timestamp | null

tenants/{tenantId}/authKeys/{keyId}
  networkId: string
  keyHash: string                # SHA-256 hex (plaintext shown once at creation)
  createdByUid: string
  reusable: bool
  ephemeral: bool
  tags: string[]
  clusterName: string            # optional auto-label for strata connectors
  expiresAt: timestamp
  revoked: bool

tenants/{tenantId}/dnsRecords/{recordId}
  networkId: string
  name: string                   # e.g. "custom.strata.local"
  targetNodeId: string
  targetIPv4: string

deviceAuth/{deviceCodeHash}
  userCode: string               # short human code shown in CLI
  machineKey: string
  tenantId: string | null        # resolved from invite link or member's tenant
  approvedByUid: string | null
  networkId: string | null
  status: "pending" | "approved" | "expired"
  expiresAt: timestamp           # Firestore TTL: 10 minutes
```

### Declarative ACL Policy Example

Compiled by `fencepost-control` into receiver-side L3/L4 filter rules cached inside every node's netmap:

```json
{
  "groups": {
    "group:sre": ["admin@example.com"],
    "group:devs": ["alice@example.com", "bob@example.com"]
  },
  "tagOwners": {
    "tag:strata-cluster": ["group:sre"],
    "tag:workstation": ["group:sre", "group:devs"]
  },
  "acls": [
    {
      "action": "accept",
      "src": ["group:sre"],
      "dst": ["*:*"]
    },
    {
      "action": "accept",
      "src": ["group:devs"],
      "dst": ["tag:strata-cluster:80,443,3000,8080,8082,8083,8090,9090,18080,28088,10000-60000"]
    },
    {
      "action": "accept",
      "src": ["tag:strata-cluster"],
      "dst": ["tag:strata-cluster:8080,9090,30089,4317,4318"]
    },
    {
      "action": "accept",
      "src": ["autogroup:member"],
      "dst": ["autogroup:self:*"]
    }
  ],
  "strataClusters": {
    "default": "strata-dev",
    "aliases": [
      "guardian.strata.local",
      "monofs.strata.local",
      "doctor.strata.local",
      "authentik.strata.local",
      "kestrel.strata.local",
      "agent.strata.local",
      "lb.strata.local",
      "fcb.strata.local",
      "atlas.strata.local",
      "atlas-gateway.strata.local",
      "grafana.strata.local",
      "prometheus.strata.local",
      "*.lb.strata.local"
    ]
  }
}
```

---

## 9. Repository Structure, Tech Stack & Phased Roadmap

### Proposed Directory Layout

```text
fencepost/
  LICENSE
  README.md
  go.mod                        # module github.com/radryc/fencepost (go 1.26)
  cmd/
    fencepost/                  # Unprivileged user CLI
    fencepostd/                 # Privileged background daemon (Linux + Windows Service)
    fencepost-control/          # Stateless scale-to-zero control plane (Cloud Run / self-hosted)
    fencepost-connector/        # Unprivileged Kubernetes gateway (gvisor/netstack)
  pkg/
    api/                        # Shared wire types (netmap, endpoints, punch, policy, IPC)
    wgengine/                   # wireguard-go wrapper, MagicSock (conn.Bind), peer-hop, PQ-PSK hook
    nat/                        # Public STUN client, UPnP/NAT-PMP/PCP mapper, hole-punch engine
    disco/                      # NaCl-box direct UDP NAT probe protocol (Ping, Pong)
    magicdns/                   # Embedded 100.120.0.53:53 split-DNS server
    lbedge/                     # lb-edge /services + gRPC ListServices client & dynamic listener reconciler
    filter/                     # Stateful receiver-side L3/L4 ACL engine
    tun/                        # Platform TUN/Wintun/netstack + OS route/DNS adapters
    ipc/                        # Unix domain socket / Windows Named Pipe server & client
    store/                      # Control-plane Store interface (firestore, sqlite, monofs)
    policy/                     # ACL parser, validator, and per-node filter compiler
    pqc/                        # ML-KEM-768 PSK derivation (crypto/mlkem + HKDF-SHA3-256)
  web/                          # Static SPA (React/Vite/TS — loads runtime /config.json)
  deploy/
    firebase/                   # Reference firebase.json, firestore.rules, firestore.indexes.json
    terraform/                  # Optional parameterized GCP + DNS IaC modules
    helm/fencepost-connector/   # Standalone Helm chart (also vendored/referenced by Strata)
  packaging/
    deb/                        # Ubuntu systemd unit, postinst/prerm, nfpm config
    rpm/                        # Fedora SELinux fencepost.te, firewalld zone, nfpm config
    windows/                    # WiX v4 MSI manifest, wintun bundling, NRPT cleanup helper
    scripts/                    # install.sh (Ubuntu/Fedora) & install.ps1 (Windows)
  docs/
    design.md                   # This document
    cloud-setup.md              # Cloudflare & Firebase/GCP provisioning guide
```

### Core Tech Stack

- **Language:** Go `1.26` (aligning with `github.com/radryc/tlsx` and native `crypto/mlkem`).
- **WireGuard, NAT & TUN:** `golang.zx2c4.com/wireguard` (`wireguard-go`; evaluate Tailscale's fork for GSO/GRO batching), `golang.zx2c4.com/wintun` (Windows), `gvisor.dev/gvisor/pkg/tcpip` (build-tag isolated to `cmd/fencepost-connector` so Windows/Android builds stay lightweight), `github.com/vishvananda/netlink` (Linux).
- **Transport TLS:** `github.com/radryc/tlsx` (`STRATA_TLS_PQC=preferred|required`).
- **Cloud & Local Stores:** `firebase.google.com/go/v4`, `cloud.google.com/go/firestore`, and pure-Go **`modernc.org/sqlite`** (zero CGO for clean cross-compilation).
- **Web Console:** React + Vite + TypeScript + Firebase JS SDK (deployed to Firebase Hosting).
- **Packaging:** `nfpm` (`.deb` / `.rpm`), WiX Toolset v4 (`.msi`), Docker multi-arch (`linux/amd64`, `linux/arm64`) on `ghcr.io/radryc/strata/fencepost-*`.

### Phased Delivery Roadmap

| Phase | Scope | Exit Criteria |
| --- | --- | --- |
| **Phase 0: Foundations & Cloud Bootstrap** | Repo scaffold (`go.mod`, CI), runtime-only config loader (`FENCEPOST_*` / `--control-url`), parameterized Firebase/Cloud Run + DNS reference templates (`min-instances=0`, **no GCE VMs**). | `https://api.vpn.<your-domain>/healthz` responds cleanly on a user-provisioned project; scales to zero when idle; zero hardcoded domains/project IDs in source. |
| **Phase 1: Core P2P Mesh MVP** | `fencepost-control` (`/.well-known/fencepost`, multi-tenant accounts + atomic `maxEndpoints` quota enforcement, Ed25519 `MachineKey` request signing, device auth + invites, Firestore store with materialized `snapshots/latest` + warm cache, conditional `ETag`/`304` netmap pulls, 120s presence heartbeat with embedded atomic-pop `pendingPunches`), `fencepostd` + `fencepost` CLI (`join <invite>`, first-run prompt `up`, `doctor`, `tenant`, `wireguard-go`, `MagicSock` on `100.120.0.0/13` / UDP `41820` + CGNAT uplink exclusion, LAN + UPnP/NAT-PMP + two-phase STUN/Disco hole punching, local cached netmap) on **Ubuntu, Fedora, and Windows**. | Windows, Ubuntu, and Fedora join via 1-paste `fencepost join <invite>` or `fencepost up`, coexist cleanly with Tailscale, connect directly P2P over LAN (even offline within cache TTL), enforce tenant `maxEndpoints` atomically, and hole-punch via two-phase rendezvous with zero control-plane VPN payload traffic. |
| **Phase 2: MagicDNS, Strata Gateway, SQLite, ACLs & Web Console** | Embedded `100.120.0.53` split-DNS (`systemd-resolved` + Windows NRPT + search suffix + `doctor` checks for `nsswitch`/DoH), **pure-Go `--store=sqlite` (`modernc.org/sqlite`) + `--auth-mode=invite|oidc`**, **baseline receiver-side ACL enforcement (`pkg/filter`)**, stateful `fencepost-connector` (`gvisor/netstack`, Secret/PVC keys, single-owner `lb-edge` port routing, `/v1/relay/ws` authenticated fallback, optional `kind` UDP mapping), `fencepost lb list`, `fencepost strata use`, plug-and-play `strata up --vpn` (persistent out-of-band control URL), and static Web Console (`web/`, runtime `/config.json`, **Tenants & Endpoint Quotas** view). | User runs `strata up --vpn`, pastes the printed `fencepost join` command, and opens `guardian.strata.local`, `monofs.strata.local`, `doctor.strata.local`, `authentik.strata.local`, and dynamic `lb-edge` ports from Windows/Ubuntu/Fedora with **zero `/etc/hosts` edits, zero `kubectl port-forward`, and persistent control-plane access after join**. Two kind clusters peer via VPN names instead of NodePorts. |
| **Phase 3: Packaging, Hardening, PQ-PSK & MonoFS Mode** | Signed `.deb`/`.rpm`/`.msi` + APT/DNF/`winget`, Fedora SELinux `fencepost.te` (`var_lib`/`var_run`/`etc`) + dynamic `firewalld` port registration, multi-hop `--relay-peer` hardening, **ephemeral ML-KEM-768 PQ-PSK** 2-phase commit rotation, Cloudflare DNS-01 ACME HTTPS certs, `--store=monofs` CAS backend. | Fresh Ubuntu 24.04, Fedora 40 (SELinux enforcing + firewalld active), and Windows 11 install cleanly in < 1 minute; PQ-PSK rotates directly P2P without dropping TCP sessions. |
| **Phase 4: Polish & Observability** | Optional per-user system tray helper (Windows tray helper consumes `fencepostd` named-pipe connection/security events, with Linux desktop equivalent optional; never required on headless/server installs), Doctor OTLP telemetry export (peer RTT, path type, tunnel health), optional Linux kernel WireGuard fast-path, exit nodes, key transparency log. | Full visibility of mesh health inside Strata's Doctor dashboard. |
| **Phase 5: Mobile (Android)** | Android client using `VpnService` TUN file descriptor bridged via `gomobile` into the same pure-Go `wireguard-go`, `MagicSock`, and `MagicDNS` packages, with **1-tap `fencepost://` / QR code invite onboarding**. | Android device joins mesh in one scan/tap, resolves `*.strata.local` / `*.fp.internal`, and roams cleanly between Wi-Fi and cellular via P2P re-punch (or optional authenticated relay fallback). |

### Testing & Verification Strategy

- **Unit tests:** IPAM allocator concurrency, tenant `maxEndpoints` quota enforcement (concurrent race at `Y-1` cannot exceed `Y`, re-registration reuses slot without double-counting, lazy ephemeral expiry frees slots, graceful downgrade blocks new enrollments without disconnecting active peers, cross-tenant netmap isolation), STUN/UPnP/NAT-PMP parsing, Disco frame crypto/replay protection, ACL rule compiler and packet filter matching, MagicDNS split-query resolution, `HKDF-SHA3-256` PQ-PSK derivation.
- **In-memory simulated P2P network harness:** Spins up multiple `fencepostd` instances + stateless `fencepost-control` + synthetic STUN behind simulated LAN, easy-cone-NAT, UPnP-enabled-NAT, and hard-symmetric-NAT topologies to verify deterministic LAN preference, hole-punch success, **offline cached-netmap survival**, and **zero-cloud-data-plane** assertions in CI.
- **Cross-OS E2E matrix:** Automated VM tests on Ubuntu 24.04 (`systemd-resolved`), Fedora 40 (**SELinux enforcing + `firewalld` active**), and Windows 11 (`wintun.dll` + NRPT create/restore verification).
- **Strata integration test:** Runs `strata up --vpn` on a local `kind` cluster, joins a client node, asserts direct P2P HTTP/SSO reachability of `guardian.strata.local`, `monofs.strata.local`, `doctor.strata.local`, and `authentik.strata.local` without `/etc/hosts`, plus a two-cluster (`strata-dev` + `strata-region-b`) remote Guardian pusher smoke test over `*.strata.internal`.
