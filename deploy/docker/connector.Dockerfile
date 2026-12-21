FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" \
    -o /out/fencepost-connector ./cmd/fencepost-connector

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/fencepost-connector /usr/local/bin/fencepost-connector
USER 65532:65532
EXPOSE 41820/udp 41822/tcp 41823/tcp
ENTRYPOINT ["/usr/local/bin/fencepost-connector"]
