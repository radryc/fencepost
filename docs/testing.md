# Testing Fencepost

This document describes how to run the automated test suite and how to manually verify each implemented milestone. Most tests run unprivileged. Real TUN interface creation, route installation, and split-DNS changes require root or `CAP_NET_ADMIN` (and a resolver backend on the host).

## 1. Automated tests

From the repository root:

```bash
go build ./...
go vet ./...
go test ./...
go test -race ./...
```

Targeted runs:

```bash
go test -v ./pkg/store ./pkg/control
go test -v ./pkg/daemon ./pkg/wgengine
go test -v ./pkg/magicdns ./pkg/nat ./pkg/disco
go test -v ./pkg/policy ./pkg/filter ./pkg/tun ./pkg/ipc
go test -v ./pkg/relay ./pkg/kernelwg ./pkg/transparency ./pkg/lbedge ./pkg/connector
```

### What the automated tests cover

| Package | Coverage |
| --- | --- |
| `pkg/auth` | Canonical Ed25519 request signing, timestamps, skew checks. |
| `pkg/ipam` | IPv4 allocation, reserved MagicDNS IP skipping, pool exhaustion. |
| `pkg/keys` | Key generation, persistence permissions, stable node ID derivation. |
| `pkg/store` | Same conformance suite against in-memory, SQLite, MonoFS, and Firestore REST (fake endpoint) backends: quotas, concurrent race at cap, re-registration without double counting, ephemeral reaping (including persistence when quota rejects), revocation/key epoch, heartbeat punch popping, restart persistence, nonce replay, policy/DNS record versions, members, and device-auth records; Firestore optimistic-concurrency persistence across instances. |
| `pkg/control` | Full HTTP lifecycle: health/well-known, tenant quotas, invites, auth keys, register, signed map/ETag/304, heartbeat, endpoints, punch delivery, policy validation, custom DNS records, revocation, suspended tenants, replay rejection, members/roles, device login flow, OIDC and Firebase bearer verification + tenant role authorization, subnet-route/exit-node validation, signed key-transparency log registration/revocation entries and verification, and bootstrap tenant/auth-key/invite creation for Strata `--vpn`. |
| `pkg/client` | Invite link/token parsing, config/cache round-trip and permissions, invite validation. |
| `pkg/magicdns` | A/AAAA/PTR/custom records, NXDOMAIN/NODATA, cache replacement, TTL, UDP and TCP serving. |
| `pkg/ipc` | Unix socket permissions, stale socket cleanup, malformed requests, panic recovery, client calls. |
| `pkg/daemon` | Enrollment/late enrollment (including daemon-side IPC enrollment so unprivileged users can run `fencepost join` after package/service install), heartbeat/netmap loop, offline cache restore, MagicDNS, events, revocation, down/up suspension, mesh ping/punch, data-plane engine wiring and graceful TUN failure, Strata cluster selection, exit-node selection/persistence, advertised endpoints, relay listener wiring, kernel fast-path wiring. |
| `pkg/wgengine` | MagicSock endpoint discovery/STUN/probing/netmap updates, port fallback, full WireGuard packet exchange over MagicSock with in-memory TUNs, authenticated relay-tunneled WireGuard data path, advertised subnet/exit-node allowed IPs, ACL fail-closed behavior, kernel fast-path peer reconciliation with fake runner, engine OS/DNS error surfacing. |
| `pkg/nat` | STUN request/response parsing, XOR-MAPPED-ADDRESS/MAPPED-ADDRESS, NAT mapping classification, timeouts/cancellation, NAT-PMP map/unmap, UPnP IGD description/SOAP mapping, auto-mapper fallback. |
| `pkg/disco` | NaCl-box Ping/Pong framing, tamper/wrong-key rejection, UDP server probing. |
| `pkg/policy` | ACL schema validation, selector/port/group matching, rule ordering, default deny, fail-closed invalid policies. |
| `pkg/filter` | Receiver-side TUN write filtering, allowed/denied TCP ports, malformed packet drop, deny-all, offset handling. |
| `pkg/tun` | TUN route planning, mesh CIDR routes vs per-peer split routes on uplink overlap, DNS plan/search vs routing-only domains, resolvconf fallback/seams, direct resolv.conf backup/restore, invalid interface errors. |
| `pkg/pqc` | Ephemeral ML-KEM-768 two-phase PSK exchange (`propose`/`ack`/`commit`), deterministic initiator selection, HKDF-SHA3-256 derivation with epoch/previous-PSK binding, key confirmation, idempotent retransmission, tamper rejection and safe fallback to previous PSK, chunking/reassembly and live transport orchestration. |
| `pkg/telemetry` | OTLP/HTTP JSON metrics export for daemon health, peer paths/RTT, heartbeat/sync ages, DNS/data-plane state. |
| `pkg/strata` | Strata connector discovery from netmaps, active-cluster selection, default/policy aliases, and per-cluster `*.strata.internal` suffixes. |
| `pkg/lbedge` | lb-edge `/services` registry parsing/client (bearer auth, account filter, multiple snapshot shapes), HTTP Host/TLS SNI router, ClientHello SNI parser, dynamic TCP listener reconciler/drain proxy, local loopback forwarder. |
| `pkg/connector` | Unprivileged gateway: auth-key enrollment with `tag:strata-cluster`/cluster label, stateful File/PVC and minimal-RBAC Kubernetes Secret persistence, HTTP Host/SNI/static forwarding, lb-edge poll loop, status endpoint, health probes, relay listener, identity-preserving restart. |
| `pkg/relay` | Authenticated WebSocket relay protocol (`/v1/relay/ws`): Ed25519 MachineKey challenge-response, opaque `[NodeKey | ciphertext]` frames, frame/rate limits, netmap/ACL directory forwarding authorization, reconnect client, static directory tests. |
| `pkg/kernelwg` | Linux kernel WireGuard fast-path command planning/reconciliation via `ip`/`wg` with injectable runner: link/private-key creation, peer allowed-ips/endpoint/PSK sync, peer removal, cleanup, error propagation. |
| `pkg/transparency` | File-backed append-only Ed25519-signed hash-chained key transparency log, reload, chain/signature/tamper verification, since/head responses. |
| `pkg/tray` | Optional per-user notification helper event cursor/polling, event title/action formatting, desktop notifier selection with headless console fallback. |

## 2. Fast local end-to-end test (no root required)

This exercises the control plane, SQLite persistence, invite enrollment, CLI/daemon IPC, MagicDNS wiring, mesh endpoint discovery, ping/punch initiation, down/up lifecycle, doctor, and revocation.

```bash
# Build binaries
go build -o /tmp/fencepost-control ./cmd/fencepost-control
go build -o /tmp/fencepost ./cmd/fencepost
go build -o /tmp/fencepostd ./cmd/fencepostd

# Start control plane with SQLite
export FENCEPOST_ADMIN_TOKEN=test-admin
/tmp/fencepost-control \
  --listen 127.0.0.1:41899 \
  --admin-token "$FENCEPOST_ADMIN_TOKEN" \
  --api-url http://127.0.0.1:41899 \
  --store sqlite \
  --sqlite-path /tmp/fp-test/control.db &
echo $! > /tmp/fp-test-control.pid

CTRL=http://127.0.0.1:41899
curl -fsS "$CTRL/healthz"
curl -fsS "$CTRL/.well-known/fencepost"
```

Create a tenant and invite, enroll two nodes:

```bash
/tmp/fencepost tenant create acme --name "Acme" --max-endpoints 4 --control-url "$CTRL"
INVITE=$(/tmp/fencepost invite create acme --max-uses 3 --control-url "$CTRL")
LINK=$(printf '%s\n' "$INVITE" | sed -n 's/^  Invite link: //p')

/tmp/fencepost join "$LINK" --state-dir /tmp/fp-test/a --hostname alpha --ipc-socket /tmp/fp-test/daemon.sock
/tmp/fencepost join "$LINK" --state-dir /tmp/fp-test/b --hostname beta --ipc-socket /tmp/fp-test/daemon.sock
```

Start a daemon for `alpha` and exercise IPC commands:

```bash
/tmp/fencepostd \
  --state-dir /tmp/fp-test/a \
  --ipc-socket /tmp/fp-test/daemon.sock \
  --dns-listen off \
  --disco-listen 127.0.0.1:0 \
  --tun off \
  --heartbeat-interval 200ms &
echo $! > /tmp/fp-test-daemon.pid

/tmp/fencepost status --ipc-socket /tmp/fp-test/daemon.sock
/tmp/fencepost status --json --ipc-socket /tmp/fp-test/daemon.sock
/tmp/fencepost sync --ipc-socket /tmp/fp-test/daemon.sock
/tmp/fencepost ping beta --ipc-socket /tmp/fp-test/daemon.sock
/tmp/fencepost doctor --state-dir /tmp/fp-test/a --ipc-socket /tmp/fp-test/daemon.sock
/tmp/fencepost down --ipc-socket /tmp/fp-test/daemon.sock
/tmp/fencepost up --state-dir /tmp/fp-test/a --ipc-socket /tmp/fp-test/daemon.sock
```

Expected:
- `status` shows connected, tenant/node/IPv4, peer list, advertised endpoints, last heartbeat/sync.
- `ping beta` either reports `pong from ... via lan` if beta's daemon is running, or `punch initiated ...` when beta has no daemon/endpoints — proving the initiated-punch fallback.
- `down` suspends the daemon and closes mesh/TUN; `up` reconnects and re-publishes endpoints.
- `doctor` checks state, keys, configuration, control health, node auth, cache, daemon, data plane, split DNS, and MagicDNS.

Test revocation/logout and SQLite persistence:

```bash
/tmp/fencepost logout --state-dir /tmp/fp-test/b
# Restart the control plane against the same SQLite file:
kill $(cat /tmp/fp-test-control.pid)
/tmp/fencepost-control --listen 127.0.0.1:41899 --admin-token "$FENCEPOST_ADMIN_TOKEN" \
  --api-url "$CTRL" --store sqlite --sqlite-path /tmp/fp-test/control.db &
/tmp/fencepost tenant list --control-url "$CTRL"
curl -fsS -H "Authorization: Bearer $FENCEPOST_ADMIN_TOKEN" "$CTRL/v1/tenants/acme/quota"
```

The tenant/quota/node state must survive the restart.

Clean up temporary processes:

```bash
kill $(cat /tmp/fp-test-daemon.pid) $(cat /tmp/fp-test-control.pid) 2>/dev/null || true
rm -rf /tmp/fp-test /tmp/fp-test-*.pid
```

### Browser-assisted device login flow

With the control plane running and a tenant created:

```bash
# Terminal 1: starts login and prints a verification URL + approval code
/tmp/fencepost login --state-dir /tmp/fp-login-state \
  --control-url http://127.0.0.1:41899 --hostname browser-node

# Terminal 2: approve the code from Terminal 1 (or open the URL in the Web Console)
/tmp/fencepost device approve <CODE> --tenant acme --control-url http://127.0.0.1:41899
```

Expected: the login terminal polls with MachineKey-signed requests, receives a
single-use enrollment grant, registers the node, saves config/keys, and pulls
the netmap. Reusing the grant or polling after issuance fails with
`device_grant_used`.

## 3. Two-daemon mesh + endpoint/punch test

Run two daemons (one per enrolled state directory) on loopback UDP ports. Keep each state dir isolated and give each daemon its own IPC socket:

```bash
/tmp/fencepostd --state-dir /tmp/fp-test/a --ipc-socket /tmp/fp-test/a.sock \
  --dns-listen off --disco-listen 127.0.0.1:0 --tun off --heartbeat-interval 200ms &
/tmp/fencepostd --state-dir /tmp/fp-test/b --ipc-socket /tmp/fp-test/b.sock \
  --dns-listen off --disco-listen 127.0.0.1:0 --tun off --heartbeat-interval 200ms &

# Wait a few heartbeats, then:
/tmp/fencepost status --ipc-socket /tmp/fp-test/a.sock
/tmp/fencepost ping beta --ipc-socket /tmp/fp-test/a.sock
```

Expected: both daemons publish loopback endpoints; `ping beta` succeeds directly with `via lan`; peer list shows `path=lan` and RTT. The automated tests additionally verify the full two-phase punch path (`TestDaemonTwoPhasePunchProbesBothPeers`) and WireGuard encryption over MagicSock (`TestEngineWireGuardDataPlaneOverMagicSock`).

## 4. Privileged Linux TUN + routes + split-DNS test

Requires root or `CAP_NET_ADMIN` (and `CAP_NET_BIND_SERVICE` for port 53 if using `100.120.0.53:53`), `/dev/net/tun`, and `systemd-resolved` over D-Bus **or** `resolvconf` installed.

```bash
# Start control plane and enroll a node as in section 2, then:
sudo /tmp/fencepostd \
  --state-dir /var/lib/fencepost \
  --ipc-socket /run/fencepost/fencepostd.sock \
  --tun fp0 --mtu 1280 \
  --dns-listen 100.120.0.53:53 \
  --disco-listen :41820
```

Check status and OS state:

```bash
sudo fencepost status
# Expected: Data plane active, tun fp0, split DNS domains, routes, MagicDNS listening.

ip -4 addr show fp0            # node mesh IPv4/32 and reserved MagicDNS IP/32 assigned
ip link show fp0               # UP, mtu 1280
ip route show | grep 100.120   # mesh route or per-peer /32 routes
resolvectl status fp0          # DNS 100.120.0.53, domains fp.internal search + ~strata.*
resolvectl query <peer>.fp.internal

# The embedded resolver listens on the reserved MagicDNS IP/32 assigned to fp0:
ss -lunp | grep 100.120.0.53
```

On systems using `resolvconf` instead of systemd-resolved:

```bash
resolvconf -l
# Look for fp0.fencepost containing nameserver 100.120.0.53 and search fp.internal
```

On minimal systems with neither systemd-resolved nor `resolvconf`, fencepostd falls back to atomically managing `/etc/resolv.conf` (backup at `/etc/resolv.conf.fencepost.bak`) and restores the original on `down`/shutdown. It refuses to replace a symlink. In this mode MagicDNS forwards non-mesh DNS queries to the upstream nameservers captured from the original `/etc/resolv.conf`; queries for mesh suffixes always stay local.

Test `down` cleanup:

```bash
sudo fencepost down
ip link show fp0               # interface no longer exists
ip route show | grep 100.120   # routes removed
resolvectl status | grep -A3 fp0 || true   # link DNS reverted
```

### Testing privileged TUN/route steps without sudo

If sudo is unavailable but unprivileged user namespaces are enabled, the TUN/route/DNS integration can be exercised in an isolated user+network namespace:

```bash
unshare -Urn bash -c '
  ip link set lo up
  # run fencepost-control, fencepost join, and fencepostd here;
  # point DBUS_SYSTEM_BUS_ADDRESS at a non-existent bus and put a fake
  # resolvconf earlier in PATH to capture split-DNS apply/revert calls
'
```

This verifies real TUN creation, node/DNS `/32` addresses, mesh/CGNAT routes, MagicDNS binding/answers, and `down` cleanup without modifying the host network or DNS configuration.

### CGNAT overlap handling test

If an uplink prefix overlaps the mesh CIDR (for example ISP CGNAT `100.64.0.0/10` or a dummy interface with `100.64.0.1/10`), the daemon must fall back to per-peer `/32` routes and report excluded uplinks:

```bash
sudo ip link add cgnat0 type dummy
sudo ip addr add 100.64.0.1/10 dev cgnat0
sudo ip link set cgnat0 up
# Start/restart fencepostd with TUN enabled, then:
sudo fencepost status
# Expected: "Split routes: uplink overlap excluded: 100.64.0.0/10"
ip route show | grep 100.120   # only peer /32 routes, not 100.120.0.0/13
sudo ip link del cgnat0
```

### Real packet forwarding between two hosts

For real VPN traffic, run `fencepostd` with TUN enabled on two machines/VMs/namespaces that can reach the same control plane and each other on UDP 41820 (or their discovered reflexive endpoints). On each host verify:

```bash
ping <peer-mesh-ip>
# or use the mesh hostname:
getent hosts <peer>.fp.internal
nc -vz <peer>.fp.internal 443
```

Check path selection/RTT in `fencepost status` and verify with `tcpdump -i any udp port 41820` that peer traffic is direct P2P, not forwarded through the control plane.

## 5. ACL policy test

Policies are validated by the control plane and compiled per-node into the receiver-side packet filter. Example restricting clients to TCP 443 and 8000-8080 on a tagged server:

```bash
curl -fsS -X PUT \
  -H "Authorization: Bearer $FENCEPOST_ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  --data '{"acls":[{"action":"accept","src":["tag:client"],"dst":["tag:server:443,8000-8080"]}]}' \
  "$CTRL/v1/tenants/acme/networks/default/policy"
```

Assign `tag:client` / `tag:server` via auth-key tags (create auth keys with `"tags":["tag:server"]`, `"tags":["tag:client"]`) and register nodes with them. Verify:
- Control rejects invalid policies (bad action, missing src/dst, bad ports, unknown group) with HTTP 400 `invalid_policy`.
- Control rejects punch rendezvous with HTTP 403 `acl_denied` when the current policy has no accept path from the initiator to the target.
- Netmap pulls include the policy.
- With two real nodes, traffic to allowed ports succeeds and traffic to other ports is dropped by the receiver filter; automated tests cover this end-to-end in `TestEngineReceiverACLPolicy`, `pkg/policy`, and `pkg/filter`.

## 6. Control plane API/system tests

```bash
# Health/discovery
curl -fsS "$CTRL/healthz"
curl -fsS "$CTRL/.well-known/fencepost"

# Admin tenant/quota management
curl -fsS -H "Authorization: Bearer $FENCEPOST_ADMIN_TOKEN" "$CTRL/v1/admin/tenants"
curl -fsS -H "Authorization: Bearer $FENCEPOST_ADMIN_TOKEN" "$CTRL/v1/tenants/acme/quota"

# Suspend/activate
curl -fsS -X PATCH -H "Authorization: Bearer $FENCEPOST_ADMIN_TOKEN" \
  -H 'Content-Type: application/json' -d '{"status":"suspended"}' \
  "$CTRL/v1/admin/tenants/acme"
```

Quota rejection shape is verified by automated tests (`tenant_endpoint_quota_exceeded` with `tenantId`, `used`, `limit`, message). Replay protection, ETag/304, cross-tenant isolation, and revocation/key epoch are also automated.

## 7. Strata connector, lb-edge & cluster selection

### `fencepost strata list/use`

With a daemon connected to a netmap containing one or more `fencepost-connector` nodes (registered with an auth key carrying `tags: ["tag:strata-cluster"]` and a `clusterName`):

```bash
fencepost strata list
# NAME        CONNECTOR             IPV4           CONNECTORS  ACTIVE
# prod-eu     connector-prod-eu     100.120.0.30   1
# strata-dev  connector-strata-dev  100.120.0.20   1           *

fencepost strata use prod-eu
# Strata cluster set to prod-eu (100.120.0.30)
```

Expected:
- `*.strata.local` aliases (`guardian`, `monofs`, `doctor`, `authentik`, `lb`, `grafana`, … and wildcard `*.lb.strata.local`) resolve to the active cluster's connector IPv4.
- `<svc>.<cluster>.strata.internal` resolves to that specific cluster's connector IPv4, so primary/secondary cluster names keep working regardless of the active default cluster.
- The active selection is persisted in `config.yaml` (`activeCluster`) and applied live through `fencepostd` IPC (the CLI falls back to persisted config if the daemon is not running).

### `fencepost-connector`

Run the standalone gateway tests and build:

```bash
go test -v ./pkg/lbedge ./pkg/connector ./pkg/strata ./pkg/daemon
go build -o /tmp/fencepost-connector ./cmd/fencepost-connector
```

Create a pre-auth key for the cluster (reusable, tagged `tag:strata-cluster` with `clusterName`), then start the connector configured with the operator's control URL and an optional lb-edge registry:

```bash
curl -fsS -X POST -H "Authorization: Bearer $FENCEPOST_ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"reusable":true,"tags":["tag:strata-cluster"],"clusterName":"strata-dev"}' \
  "$CTRL/v1/tenants/acme/auth-keys"

FENCEPOST_CONTROL_URL="$CTRL" FENCEPOST_AUTH_KEY="fpsk_..." \
/tmp/fencepost-connector \
  --state-dir /tmp/fp-connector \
  --cluster-name strata-dev \
  --disco-listen 127.0.0.1:41821 \
  --advertise-endpoints 127.0.0.1:41821 \
  --lb-registry http://127.0.0.1:18081/services \
  --lb-dial 127.0.0.1 \
  --ingress ingress-nginx-controller.ingress-nginx.svc.cluster.local \
  --health-listen 127.0.0.1:41822
```

Expected behavior:
- First start enrolls a `k8s` node with `tag:strata-cluster`, the cluster name, a persistent identity, and consumes one tenant endpoint slot.
- Restarting with the same state directory (or the same Kubernetes Secret with `--state-secret <name>`) reuses the same `nodeId`, `100.120.x.y` address, and quota slot. The Helm chart under `deploy/helm/fencepost-connector/` defaults to a namespace-scoped ServiceAccount/Role limited to that single Secret, `strategy: Recreate`, no `hostNetwork`, no `hostPath`, and no privileged containers.
- The gateway listens on VPN port `:80` (`HTTP Host` routing for `<port>.lb.strata.local` / `<service>.lb.strata.local` to lb-edge, remaining `*.strata.local` hosts to Ingress, and `/.fencepost/lb/services` status JSON) and VPN port `:443` (TLS SNI passthrough only for lb-edge services marked `TLS: true`, otherwise Ingress).
- `GET /healthz` on `--health-listen` reports node/cluster/IPv4, active lb-edge service count/ports, and the last registry poll error.
- `--lb-account <tenant>` filters exposed lb-edge services by account; `--lb-registry off` disables polling and enables the built-in static forwards for `monofs-router`, `guardiand`, and `doctor-query` in addition to `doctor-ingest` and `atlasd`.
- Dynamic lb-edge listeners are reserved against ports `80, 443, 4317, 4318, 30089` and proxy raw TCP into lb-edge's proxy listener (headless pod IP or `127.0.0.1` sidecar), preserving drains/round-robin/circuit-breaking/metrics. The automated tests use fake listeners and httptest backends to verify HTTP Host routing, SNI passthrough, account filtering, listener removal/drain, and restart identity; the live Kubernetes pod and real `lb-edge` process are not run in unit tests.

### `fencepost lb list/forward`

From a client on the mesh with the active cluster selected:

```bash
fencepost lb list
# SERVICE  PORT   PROTOCOL  ENDPOINT              ACCOUNT  TLS  BACKENDS
# web      10001  tcp       100.120.0.20:10001    acme         10.0.0.5:8080
# secure   18443  tcp       100.120.0.20:18443    acme     yes 10.0.0.6:8443

fencepost lb forward --port 10001
# Forwarding 127.0.0.1:10001 -> 100.120.0.20:10001 (web)
```

`fencepost lb list` queries the active connector's VPN HTTP status endpoint `/.fencepost/lb/services` (over `--cluster`, `--connector`, or `--status-url` override); `fencepost lb forward` mirrors the requested allocated ports (or all when `--port` is omitted) on local `--listen` (default `127.0.0.1`) and runs until interrupted. The automated tests cover the status URL resolution, snapshot fetching, registry parsing, SNI parsing, and proxy/forwarder behavior; the CLI loop itself is exercised manually with a live cluster.

## 7b. Packages, one-step setup & Strata `up --vpn`

Build packages, archives, and interactive setup binaries:

```bash
./scripts/build-all.sh
```

Outputs include stable release assets in `dist/`:

- `fencepost_linux_amd64.deb`, `fencepost_linux_arm64.deb`
- `fencepost-linux-amd64.rpm`, `fencepost-linux-arm64.rpm`
- `fencepost-setup.sh` (Linux interactive installer/setup)
- `fencepost-setup.exe`, `fencepost-setup-arm64.exe` (Windows interactive installer/setup)
- per-platform `.tar.gz`/`.zip` archives (Windows zips include `fencepost-setup.exe`; Linux tarballs include `fencepost-setup.sh`)

Install directly with native package managers:

```bash
# Debian/Ubuntu
sudo apt install ./dist/fencepost_linux_amd64.deb
# or: sudo dpkg -i ./dist/fencepost_linux_amd64.deb

# Fedora/RHEL-compatible
sudo dnf install ./dist/fencepost-linux-amd64.rpm
# or: sudo rpm -Uvh ./dist/fencepost-linux-amd64.rpm
```

Package maintainer scripts create the `fencepost` group/state dirs, reload systemd, enable/start `fencepostd`, and print the single follow-up command `fencepost join '<invite-link>'`.

Interactive one-step setup (asks only install confirmation + invite link):

```bash
./dist/fencepost-setup.sh
# or non-interactive:
./dist/fencepost-setup.sh --invite "fencepost://join?..." --yes
```

On Windows run `fencepost-setup.exe` (UAC elevation prompt): it installs binaries + Wintun, updates PATH, adds the UDP 41820 firewall rule, installs/starts `FencepostService`, asks for the invite link, and enrolls via the daemon. See `docs/windows-validation.md` for the manual Windows runtime validation checklist.

Strata integration:

```bash
# In the Strata checkout:
./bin/strata up --vpn
# Existing cluster with a reachable control URL:
./bin/strata up --cluster existing --vpn --fencepost-url https://api.vpn.example.com
```

`--vpn` enables the Strata chart's `fencepost` resources (SQLite control-plane Deployment/Service/PVC, bootstrap connector auth key + long-lived invite Secret, unprivileged connector Deployment with lb-edge sync/relay, kind/k3d NodePort mappings), skips the legacy `/etc/hosts` banner, and prints one `fencepost join "fencepost://..."` link. No manual curl/Secret/Helm steps are required. The client then runs `fencepost-setup.sh` / `fencepost-setup.exe`, pastes that link, and opens `http://guardian.strata.local` through MagicDNS.

Automated tests cover control bootstrap tenant/auth-key/invite creation, daemon IPC enroll, package build artifacts, and Strata CLI dry-run `--vpn` wiring. Live kind/k3d installs and Windows runtime steps require a machine with Docker/Windows as documented.

## 8. Firestore, Firebase auth & browser popup login

Automated coverage runs the full store conformance suite against a fake Firestore REST endpoint (optimistic updateTime conflict retries included) and verifies Firebase Auth ID tokens with a fake securetoken JWKS server.

Run against a real emulator/project:

```bash
# Local Firestore emulator (no credentials required when FIRESTORE_EMULATOR_HOST is set)
FIRESTORE_EMULATOR_HOST=127.0.0.1:8080 /tmp/fencepost-control \
  --listen 127.0.0.1:41899 --api-url http://127.0.0.1:41899 \
  --store firestore --gcp-project demo-project \
  --auth-mode firebase --firebase-jwks-url "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com" \
  --platform-admins admin@example.com
```

Expected:
- `--store=firestore` persists the control-plane state in the Firestore document `fencepost/state` using transactional updateTime preconditions with retry on contention; quota enforcement/IPAM remain atomic across instances.
- `--auth-mode=firebase --gcp-project=<project>` verifies Firebase ID tokens (issuer `https://securetoken.google.com/<project>`, audience `<project>`, Google securetoken JWKS) and authorizes platform admins/tenant roles the same way as OIDC.
- Browser login: configure `firebase: {apiKey, authDomain, projectId, appId, messagingSenderId, provider}` in the Web Console runtime `/config.json`. The login view shows **Sign in with Firebase**; clicking it loads the Firebase JS compat SDK dynamically, opens a Google/GitHub popup, acquires an ID token, and connects the console/device approval UI without rebuilding the static SPA. For self-hosted/CLI use, the admin token and `fencepost device approve` flow still work.

## 9. Relay fallback (`/v1/relay/ws`, `--relay-peer`)

The authenticated WebSocket relay forwards only opaque WireGuard ciphertext frames between authenticated netmap peers whose ACL policy permits communication:

```bash
# Serve /v1/relay/ws from a daemon (or connector public ingress target)
/tmp/fencepostd --state-dir /tmp/fp-test/a --relay-listen 127.0.0.1:41823 ...

# Client daemon uses a direct relay URL, or resolves --relay-peer <node> from the netmap
/tmp/fencepostd --state-dir /tmp/fp-test/b --relay-url ws://127.0.0.1:41823/v1/relay/ws ...
/tmp/fencepostd --state-dir /tmp/fp-test/b --relay-peer relay-vps ...
```

Expected:
- Handshake: server challenge -> Ed25519 MachineKey signed response (canonical RELAY request) -> `ready`; unknown/replayed/wrong-key handshakes are rejected.
- Frames are length-prefixed binary `[32-byte destination NodeKey | WireGuard ciphertext]` capped at 64 KiB; the relay rewrites the source NodeKey when forwarding to the destination and never decrypts payloads.
- Per-session byte quotas, control ping/pong keepalives (30s default), reconnect/backoff, and ACL-denied destination rejection are enforced.
- With a relay configured, WireGuard uses `relay:<peerID>` for immediate first-packet delivery until direct P2P UDP probe succeeds, then switches back to the direct endpoint; `fencepost status` reports `path=relay` while relay is active. Automated tests cover relay auth/forwarding/ACL denial/rate/framing and a full WireGuard data-plane exchange over the relay; a live ingress/Cloudflare Tunnel deployment is validated manually.

## 10. Subnet routes & exit nodes

Advertise additional CIDRs or opt in as an exit node:

```bash
fencepost up --advertise-routes 10.50.0.0/24,192.168.50.0/24 --advertise-exit-node
fencepost exit-node               # show current exit node and available exit-capable peers
fencepost exit-node exit-gw       # select by node name/id/IP (requires node advertising --advertise-exit-node)
fencepost exit-node none          # clear and restore default routing
```

Expected:
- Control validates/normalizes advertised CIDRs (dedup/mask; default routes rejected with `invalid_routes`; use `ExitNode`), includes them in netmaps, and preserves them across re-registration.
- Peers add advertised CIDRs to the peer's WireGuard `allowed_ip` list; the local OS route plan includes them through the TUN. Traffic to `10.50.0.x` reaches the advertising node's TUN (covered by `TestEngineSubnetRoutesAndExitNodeAllowedIPs`).
- Selecting an exit node adds `0.0.0.0/0` + `::/0` to that peer's WireGuard allowed IPs and `0.0.0.0/1` + `128.0.0.0/1` TUN routes (preserving the underlying default uplink route); clearing removes them. The selection is persisted in `config.yaml` (`exitNode`) and applied live through IPC. The OS default-route behavior requires privileged validation on a real/isolated host; unit tests cover plan/route/policy/daemon/IPC behavior.

## 11. Key transparency log

Enable an append-only signed key log on the control plane:

```bash
/tmp/fencepost-control ... --transparency-key-file /var/lib/fencepost/transparency.key
fencepost transparency log --pin --control-url "$CTRL"
fencepost transparency log --verify-key <base64-public-key>   # from GET /v1/transparency/key
```

Expected:
- `GET /v1/transparency/key` returns the Ed25519 log public key; `GET /v1/transparency/log?since=N` returns hash-chained entries; `/.well-known/fencepost` advertises `transparencyKey`/`transparencyUrl`.
- Every node registration/update/revocation appends a signed entry containing tenant/network/node/MachineKey/NodeKey; the private key persists in `--transparency-key-file` and entries in `--transparency-log-file` (default `<key-file>.log`).
- `fencepost transparency log` verifies hash continuity and Ed25519 signatures, fails on tampering/key mismatch, supports `--pin` (stored in `config.yaml`) and `--json`/`--since`/`--tenant` display filtering. Automated tests cover tamper/chain/signature failures and control registration/revocation entries.

## 12. Linux kernel WireGuard fast path

Opt-in experimental Linux fast path using the kernel WireGuard module via `ip` and `wg`:

```bash
sudo /tmp/fencepostd --kernel-wireguard --kernel-listen-port 41820 --tun fp0 ...
```

Expected:
- Requires Linux, the `wireguard` kernel module, `ip`, and `wg`; `fencepostd` creates the kernel link, installs private key/listen port, syncs peers/allowed-IPs/endpoints/presigned keys (including PQ-PSK rotation and advertised subnet/exit routes), reuses the same TUN route/split-DNS planning, and deletes the link on shutdown.
- Because kernel WireGuard owns the UDP socket, this mode disables the userspace MagicSock UDP discovery/hole-punching/PQ transport and the userspace receiver-side ACL filter; use the default userspace mode when NAT traversal, PQ transport, or receiver ACL filtering is required.
- Automated tests use an injectable command runner to verify link/peer/PSK/endpoint/removal/cleanup command reconciliation and daemon wiring. It has not been executed against a live kernel WireGuard module in CI; validate on a disposable Linux host/namespace.

## 13. Cross-platform builds

```bash
./scripts/build-all.sh
```

Produces Linux (`amd64`, `arm64`), Windows (`amd64`, `arm64`), and macOS (`amd64`, `arm64`) archives in `dist/` containing `fencepost`, `fencepostd`, `fencepost-control`, `fencepost-tray`, and `fencepost-connector`, plus `SHA256SUMS`. Override `FENCEPOST_VERSION`, `FENCEPOST_COMMIT`, `FENCEPOST_DATE`, or `FENCEPOST_DIST_DIR` as needed.

## 14. Fuzzing/race/stress checks

```bash
# Race detector across all packages
go test -race ./...

# Focused concurrency stress (24 concurrent registrations against quota=3)
go test -race -count=20 ./pkg/store -run TestQuotaConcurrentRace

# Repeat daemon/mesh tests to catch timing flakes
go test -race -count=10 ./pkg/daemon -run 'TestDaemonMesh|TestDaemonTwoPhase'
go test -race -count=10 ./pkg/wgengine -run TestEngineWireGuard
```

## 15. Known test limitations

- Windows service wrapper, named-pipe IPC transport, and Wintun creation are cross-compiled in CI/build checks, but Windows runtime behavior (NRPT split-DNS, Windows route configuration, service installation, firewall) is not yet tested end-to-end.
- Real systemd-resolved D-Bus calls cannot be exercised without a running system bus; the `resolvconf` fallback is covered by tests and the D-Bus path should be validated on a systemd host as in section 4.
- Direct managed `/etc/resolv.conf` fallback is unit-tested with temporary files (atomic backup/restore and symlink refusal); exercise it end-to-end only on a disposable host/namespace because it rewrites the resolver config while active.
- Real TUN tests require root/CAP_NET_ADMIN and are not part of the unprivileged unit suite; the WireGuard data path is covered in userspace by `TestEngineWireGuardDataPlaneOverMagicSock`, and the TUN/route/DNS integration can be exercised in an unprivileged user+network namespace as shown in section 4.
- Firestore store: the adapter persists a compact transactional state document (`fencepost/state`) with optimistic `updateTime` preconditions/retries; per-collection Firestore documents/schema splitting and a live Cloud Firestore/emulator run are not exercised in CI (automated tests use a fake Firestore REST server). Firebase popup login is implemented in the static console via runtime config/dynamic SDK loading; automated tests verify token verification/roles but not a real browser popup/Google IdP.
- Relay fallback is covered by protocol/auth/ACL/full WireGuard-over-relay tests and daemon/connector listener wiring; live Cloudflare Tunnel/ingress and multi-relay topologies are not exercised. The relay rate limiter is a simple per-session token bucket, not a global multi-tenant quota.
- Exit nodes/subnet routes are verified at plan, WireGuard allowed-IP, daemon config/IPC, and control validation layers; actual OS default-route replacement via the `0.0.0.0/1`+`128.0.0.0/1` rules should be validated on a privileged test host/namespace. Traffic to private RFC1918 ranges while an exit node is active is not specially excluded by route policy.
- Linux kernel WireGuard fast path is command-planned/tested with a fake runner only; real kernel module execution, ACL filtering, and NAT traversal in kernel mode are not implemented/validated (userspace mode remains the full-featured default).
- Key transparency is a file-backed signed hash-chained log on the control plane (plus client verification/pinning); it is not a distributed gossip/consensus log and is disabled unless `--transparency-key-file` is configured.
- Windows MSI/WiX build and Windows runtime validation (Wintun, service, NRPT, firewall, installer repare) are pending a Windows machine; see `docs/windows-validation.md` for the exact checklist. Linux `.deb`/`.rpm` packages are built with nfpm in `scripts/build-all.sh`; a full install/uninstall cycle on a disposable VM should still be exercised. Live Kubernetes `lb-edge` deployment/Helm install and lb-edge gRPC `ListServices` (HTTP `/services` is used) remain unvalidated/future work. Android (Phase 5) remains intentionally out of scope.
- PQ-PSK: chunked authenticated UDP transport orchestration is implemented over the mesh payload channel (`propose`/`ack`/`commit`), commits install rotated preshared keys into WireGuard, retries are idempotent, and periodic rotation is controlled by `--pq-rotation-interval` (`FENCEPOST_PQ_ROTATION_INTERVAL`, default `10m`, `off` disables). Tests cover chunk reassembly, live two-daemon rotation, tamper rejection, and WireGuard PSK retention.
- OTLP telemetry can be enabled with `--otlp-endpoint http://collector:4318` (or `FENCEPOST_OTLP_ENDPOINT`) and `--otlp-interval 30s`; tests cover payload structure and daemon export wiring.
