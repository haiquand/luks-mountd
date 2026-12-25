# syntax=docker/dockerfile:1

FROM golang:1.26-bookworm AS builder

ARG TARGETOS=linux
ARG TARGETARCH=amd64

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/luks-mountd ./cmd/luks-mountd

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
      cryptsetup \
      smartmontools \
      util-linux \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /out/luks-mountd /usr/local/bin/luks-mountd

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/luks-mountd", "-healthcheck"]

ENTRYPOINT ["/usr/local/bin/luks-mountd"]
