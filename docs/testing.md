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
```

### What the automated tests cover

| Package | Coverage |
| --- | --- |
| `pkg/auth` | Canonical Ed25519 request signing, timestamps, skew checks. |
| `pkg/ipam` | IPv4 allocation, reserved MagicDNS IP skipping, pool exhaustion. |
| `pkg/keys` | Key generation, persistence permissions, stable node ID derivation. |
| `pkg/store` | Same conformance suite against in-memory, SQLite, and MonoFS backends: quotas, concurrent race at cap, re-registration without double counting, ephemeral reaping (including persistence when quota rejects), revocation/key epoch, heartbeat punch popping, restart persistence, nonce replay, policy/DNS record versions, members, and device-auth records. |
| `pkg/control` | Full HTTP lifecycle: health/well-known, tenant quotas, invites, auth keys, register, signed map/ETag/304, heartbeat, endpoints, punch delivery, policy validation, custom DNS records, revocation, suspended tenants, replay rejection, members/roles, device login flow, OIDC bearer verification + tenant role authorization. |
| `pkg/client` | Invite link/token parsing, config/cache round-trip and permissions, invite validation. |
| `pkg/magicdns` | A/AAAA/PTR/custom records, NXDOMAIN/NODATA, cache replacement, TTL, UDP and TCP serving. |
| `pkg/ipc` | Unix socket permissions, stale socket cleanup, malformed requests, panic recovery, client calls. |
| `pkg/daemon` | Enrollment/late enrollment, heartbeat/netmap loop, offline cache restore, MagicDNS, events, revocation, down/up suspension, mesh ping/punch, data-plane engine wiring and graceful TUN failure. |
| `pkg/wgengine` | MagicSock endpoint discovery/STUN/probing/netmap updates, port fallback, full WireGuard packet exchange over MagicSock with in-memory TUNs, ACL fail-closed behavior, engine OS/DNS error surfacing. |
| `pkg/nat` | STUN request/response parsing, XOR-MAPPED-ADDRESS/MAPPED-ADDRESS, NAT mapping classification, timeouts/cancellation, NAT-PMP map/unmap, UPnP IGD description/SOAP mapping, auto-mapper fallback. |
| `pkg/disco` | NaCl-box Ping/Pong framing, tamper/wrong-key rejection, UDP server probing. |
| `pkg/policy` | ACL schema validation, selector/port/group matching, rule ordering, default deny, fail-closed invalid policies. |
| `pkg/filter` | Receiver-side TUN write filtering, allowed/denied TCP ports, malformed packet drop, deny-all, offset handling. |
| `pkg/tun` | TUN route planning, mesh CIDR routes vs per-peer split routes on uplink overlap, DNS plan/search vs routing-only domains, resolvconf fallback/seams, direct resolv.conf backup/restore, invalid interface errors. |
| `pkg/pqc` | Ephemeral ML-KEM-768 two-phase PSK exchange (`propose`/`ack`/`commit`), deterministic initiator selection, HKDF-SHA3-256 derivation with epoch/previous-PSK binding, key confirmation, idempotent retransmission, tamper rejection and safe fallback to previous PSK, chunking/reassembly and live transport orchestration. |
| `pkg/telemetry` | OTLP/HTTP JSON metrics export for daemon health, peer paths/RTT, heartbeat/sync ages, DNS/data-plane state. |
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

## 7. Cross-platform builds

```bash
./scripts/build-all.sh
```

Produces Linux (`amd64`, `arm64`), Windows (`amd64`, `arm64`), and macOS (`amd64`, `arm64`) archives in `dist/` containing `fencepost`, `fencepostd`, `fencepost-control`, and the optional `fencepost-tray` helper, plus `SHA256SUMS`. Override `FENCEPOST_VERSION`, `FENCEPOST_COMMIT`, `FENCEPOST_DATE`, or `FENCEPOST_DIST_DIR` as needed.

## 8. Fuzzing/race/stress checks

```bash
# Race detector across all packages
go test -race ./...

# Focused concurrency stress (24 concurrent registrations against quota=3)
go test -race -count=20 ./pkg/store -run TestQuotaConcurrentRace

# Repeat daemon/mesh tests to catch timing flakes
go test -race -count=10 ./pkg/daemon -run 'TestDaemonMesh|TestDaemonTwoPhase'
go test -race -count=10 ./pkg/wgengine -run TestEngineWireGuard
```

## 9. Known test limitations

- Windows service wrapper, named-pipe IPC transport, and Wintun creation are cross-compiled in CI/build checks, but Windows runtime behavior (NRPT split-DNS, Windows route configuration, service installation, firewall) is not yet tested end-to-end.
- Real systemd-resolved D-Bus calls cannot be exercised without a running system bus; the `resolvconf` fallback is covered by tests and the D-Bus path should be validated on a systemd host as in section 4.
- Direct managed `/etc/resolv.conf` fallback is unit-tested with temporary files (atomic backup/restore and symlink refusal); exercise it end-to-end only on a disposable host/namespace because it rewrites the resolver config while active.
- Real TUN tests require root/CAP_NET_ADMIN and are not part of the unprivileged unit suite; the WireGuard data path is covered in userspace by `TestEngineWireGuardDataPlaneOverMagicSock`, and the TUN/route/DNS integration can be exercised in an unprivileged user+network namespace as shown in section 4.
- Relay fallback, connector, `lb-edge`/Strata CLI integration, Firestore store, Firebase browser popup auth, packaging tool execution, Windows firewall runtime validation, and tray helper are future milestones and not covered yet.
- PQ-PSK: chunked authenticated UDP transport orchestration is implemented over the mesh payload channel (`propose`/`ack`/`commit`), commits install rotated preshared keys into WireGuard, retries are idempotent, and periodic rotation is controlled by `--pq-rotation-interval` (`FENCEPOST_PQ_ROTATION_INTERVAL`, default `10m`, `off` disables). Tests cover chunk reassembly, live two-daemon rotation, tamper rejection, and WireGuard PSK retention.
- OTLP telemetry can be enabled with `--otlp-endpoint http://collector:4318` (or `FENCEPOST_OTLP_ENDPOINT`) and `--otlp-interval 30s`; tests cover payload structure and daemon export wiring. Android (Phase 5) is intentionally out of scope for now.
