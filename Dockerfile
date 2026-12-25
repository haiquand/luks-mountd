# syntax=docker/dockerfile:1

FROM golang:1.27-trixie AS builder

ARG TARGETOS=linux
ARG TARGETARCH=amd64

WORKDIR /src

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY cmd ./cmd
COPY internal ./internal

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/luks-mountd ./cmd/luks-mountd

FROM debian:trixie-slim

# Keep glibc (Debian) for future host HAL .so preload compatibility, while
# installing only minimal binaries (cryptsetup-bin instead of cryptsetup
# metapackage) and stripping docs/man/locales/smartd in a single layer.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
      -o Dpkg::Options::=--path-exclude=/usr/share/doc/* \
      -o Dpkg::Options::=--path-exclude=/usr/share/man/* \
      -o Dpkg::Options::=--path-exclude=/usr/share/info/* \
      -o Dpkg::Options::=--path-exclude=/usr/share/locale/* \
      cryptsetup-bin \
      smartmontools \
      util-linux \
    && rm -rf \
      /usr/sbin/smartd \
      /etc/smartd.conf \
      /etc/smartmontools \
      /usr/share/doc/* \
      /usr/share/man/* \
      /usr/share/info/* \
      /usr/share/locale/* \
      /var/lib/apt/lists/* \
      /var/cache/apt/archives/* \
      /var/log/* \
      /tmp/*

COPY --from=builder /out/luks-mountd /usr/local/bin/luks-mountd

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/luks-mountd", "-healthcheck"]

ENTRYPOINT ["/usr/local/bin/luks-mountd"]
