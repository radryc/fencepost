# Fencepost

**Plug-and-play, strictly P2P mesh VPN and MeshDNS for Strata and standalone Linux/Windows networks.**

[Design Document](docs/design.md) · [Cloud Setup Guide](docs/cloud-setup.md) · [Strata Platform](https://github.com/radryc/strata)

![Status: design](https://img.shields.io/badge/status-design%20%2F%20pre--implementation-orange)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

Fencepost removes Strata's manual networking setup — no `/etc/hosts`, no `kubectl port-forward`, no firewall or SELinux tweaking, and no networking background needed. **All VPN traffic flows directly peer-to-peer by default (zero bytes traverse `fencepost-control` or your GCP/Firebase project)**, with optional operator-owned relay fallback (`--relay-peer` or Pattern B Cloudflare Tunnel) carrying encrypted ciphertext only when direct UDP is blocked. The control plane is **100% bring-your-own and configured at startup** (nothing is hardcoded into the binaries).

## Key Capabilities

- **Plug-and-play UX** — Two-step onboarding: install once, then paste one invite (`fencepost join <invite-link>`) or run `fencepost up` (prompts once for your server domain via `/.well-known/fencepost` auto-discovery). Installers handle `systemd`, SELinux, `firewalld`, Wintun, Defender Firewall, and split-DNS automatically; `fencepost doctor` explains any issue in plain English.
- **100% P2P data plane by default** — Embedded `wireguard-go` tunnel with `MeshSock` (`100.120.0.0/13`, UDP `41820`, collision-safe): direct LAN UDP (works offline within cache TTL), automatic UPnP/NAT-PMP port mapping, and public-STUN + two-phase synchronized Disco UDP hole punching. Zero bytes of VPN data traverse `fencepost-control` or your GCP/Firebase project; optional authenticated relay fallback handles UDP-blocked networks.
- **Minimal, bring-your-own control plane** — No DNS domain, cloud project, or control URL is plumbed into the binaries. Run with a local in-cluster SQLite control plane (`strata up --vpn`, pure-Go `modernc.org/sqlite`), self-host (`--store=sqlite|monofs` + OIDC), or point at your own scale-to-zero cloud backend with materialized `ETag`/`304` netmap snapshots and no persistent streams.
- **Multi-tenant accounts & endpoint quotas** — Isolated tenant accounts with operator-configured `maxEndpoints` caps enforced atomically on enrollment (re-registrations never double-count; expired ephemeral nodes auto-reclaim slots). Single-user / local setups use an automatic `default` tenant transparently.
- **Cross-platform native clients** — Ubuntu (`.deb` + `systemd-resolved`), Fedora (`.rpm` + SELinux policy + dynamic `firewalld` port), and Windows (signed `.msi` / `winget` + bundled Wintun + NRPT split DNS). Android planned for Phase 5.
- **MeshDNS & `lb-edge` support for Strata** — Built-in `100.120.0.53:53` split-DNS (coexists cleanly with other overlay networks) resolves peer names (`<node>.fp.internal`), Strata UIs (`guardian.strata.local`, `monofs.strata.local`, `doctor.strata.local`, `authentik.strata.local`, and `*.strata.internal`), and automatically syncs allocated `lb-edge` ports through an unprivileged, stateful `gvisor/netstack` Kubernetes pod (`fencepost-connector`).
- **Strata-aligned security** — Control plane never sees WireGuard private keys or VPN packets; node requests use canonical Ed25519 `MachineKey` signatures; control HTTPS uses `tlsx` hybrid ML-KEM TLS 1.3 (`STRATA_TLS_PQC`, end-to-end on self-hosted non-proxied deployments), with ephemeral ML-KEM-768 WireGuard PSK rotation planned for Phase 3.

## Architecture Overview

```mermaid
flowchart LR
    subgraph Control["Control Plane (User-Configured)"]
        DNS["User DNS"]
        CTRL["fencepost-control (BYO Cloud or Self-Hosted)"]
    end

    STUN["Public STUN (UDP Reflection)"]
    WIN["Windows (Wintun)"]
    LIN["Ubuntu / Fedora (TUN)"]
    K8S["Strata K8s (fencepost-connector)"]

    DNS --> CTRL
    WIN -.->|"infrequent HTTPS / 304 poll"| CTRL
    LIN -.->|"infrequent HTTPS / 304 poll"| CTRL
    K8S -.->|"infrequent HTTPS / 304 poll"| CTRL
    WIN -.->|"STUN"| STUN
    LIN -.->|"STUN"| STUN
    WIN <-->|"Direct P2P WireGuard UDP (LAN/WAN)"| LIN
    LIN <-->|"Direct P2P WireGuard UDP (LAN/WAN)"| K8S
    WIN <-->|"Direct P2P WireGuard UDP (LAN/WAN)"| K8S
```

## Target Quickstart (Planned UX)

### 1. Install (once)

**Ubuntu & Fedora:**

```bash
curl -fsSL https://github.com/radryc/fencepost/releases/latest/download/install.sh | sh
```

**Windows (PowerShell):**

```powershell
winget install Strata.Fencepost
```

### 2. Join (plug-and-play)

```bash
# Paste an invite link from your team or `strata up --vpn`
fencepost join <invite-link>

# Or run bare `fencepost up` — prompts once for your server domain and opens browser login
fencepost up
```

### Strata Cluster (Zero Cloud Accounts Required)

```bash
# Starts a persistent in-cluster control plane, auto-discovers lb-edge ports,
# and prints one `fencepost join ...` command to paste on your laptop.
strata up --vpn

# Optional: connect the cluster to your own cloud control plane instead
# strata up --vpn --fencepost-url https://vpn.example.com

# Open http://guardian.strata.local — no /etc/hosts or port-forward needed
```

## Documentation

| Guide | What it covers |
| --- | --- |
| [docs/design.md](docs/design.md) | Plug-and-play UX principles, strict P2P WireGuard/MeshSock + UPnP/STUN hole punching, runtime-only BYO config, `lb-edge` dynamic port integration, PQC security, Windows/Ubuntu/Fedora packaging, API & store schema, roadmap (incl. Android Phase 5) |
| [docs/cloud-setup.md](docs/cloud-setup.md) | Optional BYO reference guide for deploying `fencepost-control` on your own Firebase/GCP project and your own DNS zone (e.g., Cloudflare) at scale-to-zero |

## Status

Pre-implementation design phase. Repository currently contains the design specification and BYO cloud reference guide.

## License

Apache-2.0. See [LICENSE](LICENSE).
