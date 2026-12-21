# Docker builds

```bash
# Control plane
docker build -f deploy/docker/control.Dockerfile -t fencepost-control:local .

# Client daemon + CLI (requires --cap-add NET_ADMIN and /dev/net/tun for TUN mode)
docker build -f deploy/docker/daemon.Dockerfile -t fencepostd:local .

# Unprivileged Strata Kubernetes gateway (no capabilities, no hostNetwork, no /dev/net/tun)
docker build -f deploy/docker/connector.Dockerfile -t fencepost-connector:local .
```

The Helm chart for the connector is under `deploy/helm/fencepost-connector`. It
uses a namespace-scoped ServiceAccount/Role limited to the connector's state
Secret (or an optional PVC), `strategy: Recreate`, and probes `/healthz` on the
container health port.
