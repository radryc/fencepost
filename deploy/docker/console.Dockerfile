FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "-s -w" \
    -o /out/fencepost-console ./cmd/fencepost-console

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/fencepost-console /usr/local/bin/fencepost-console
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/fencepost-console"]
