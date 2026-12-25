# syntax=docker/dockerfile:1

FROM golang:1.27-trixie AS builder

ARG TARGETOS=linux
ARG TARGETARCH=amd64

WORKDIR /src

COPY go.mod ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY cmd ./cmd
COPY internal ./internal

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/luks-mountd ./cmd/luks-mountd

FROM debian:trixie-slim

# Keep Debian glibc and install full operational/debug utilities so operators
# can exec into the container to inspect blkid, cryptsetup, mount, smartctl, and HTTP endpoints.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
      ca-certificates \
      cryptsetup \
      smartmontools \
      util-linux \
      e2fsprogs \
      ntfs-3g \
      curl \
      jq \
      procps \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /out/luks-mountd /usr/local/bin/luks-mountd

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/luks-mountd", "-healthcheck"]

ENTRYPOINT ["/usr/local/bin/luks-mountd"]
