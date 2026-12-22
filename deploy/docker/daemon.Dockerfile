FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/fencepost ./cmd/fencepost && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/fencepostd ./cmd/fencepostd

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates iproute2 && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/fencepost /usr/bin/fencepost
COPY --from=build /out/fencepostd /usr/sbin/fencepostd
VOLUME ["/var/lib/fencepost"]
EXPOSE 41820/udp 100.120.0.53/53/udp 100.120.0.53/53/tcp
# The daemon requires CAP_NET_ADMIN and /dev/net/tun when running with a TUN device.
ENTRYPOINT ["/usr/sbin/fencepostd", "--state-dir", "/var/lib/fencepost", "--ipc-socket", "/run/fencepost/fencepostd.sock"]
