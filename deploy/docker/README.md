# Docker builds

```bash
# Control plane
docker build -f deploy/docker/control.Dockerfile -t fencepost-control:local .

# Client daemon + CLI (requires --cap-add NET_ADMIN and /dev/net/tun for TUN mode)
docker build -f deploy/docker/daemon.Dockerfile -t fencepostd:local .
```
