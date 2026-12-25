# luks-mountd

A minimal, security-focused HTTP daemon that manages on-demand unlock, mount, read-only remount, and safe unmount of a LUKS-encrypted cold-backup drive—designed for containerized NAS and GitOps workflows.

## Why luks-mountd?

Instead of granting backup containers full `CAP_SYS_ADMIN` / `--privileged` access or keeping cold-backup passphrases in plaintext environment variables, `luks-mountd` isolates block-device privileges behind a small authenticated HTTP API and decrypts its SOPS/age configuration strictly in memory on demand.

## Security Boundaries

- **Zero plaintext secret caching**: SOPS + age configuration is decrypted strictly in-process using the official `github.com/getsops/sops/v3/decrypt` Go SDK (no external `sops` CLI binary required). The LUKS passphrase is kept in `[]byte`, passed to `cryptsetup open --type luks --key-file -` via `stdin`, and zeroed with `clear()` immediately after use. Only the SHA-256 digest of `helper_token` is cached in memory (keyed by file path, size, and mtime) and compared with `crypto/subtle.ConstantTimeCompare`.
- **Safe mount propagation handling**: Identifies its own mounted filesystem by comparing `/dev/mapper/<name>`'s `(major, minor)` device numbers against the topmost entry of `/proc/self/mountinfo` (avoiding `/dev/dm-X` alias mismatches). A single underlying bind mount with `Root != "/"` (e.g., Docker `:rshared`) is never treated as occupied and is never unmounted.
- **No lazy or forced unmounts**: `umount` is invoked strictly without `-l`, `--lazy`, or `-f`. Transient busy targets are retried (default 3 attempts, 2s interval) before returning `409 target_busy`.
- **Symlink-safe sentinel verification**: Optional `sentinel_rel_path` checks use Go 1.24 `os.OpenRoot(mountTarget)` to block symlink escapes outside the mount root.
- **Strict input validation & error redaction**: Whitelists for `luks_uuid`, `mapper_name`, `smart_device_type`, and relative `sentinel_rel_path`. HTTP error responses never expose decrypted payloads, passphrases, or raw command `stderr`.

## Configuration & Environment Variables

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `MOUNT_TARGET` | Yes | — | Absolute mount point path (must not be `/`). |
| `COLD_CONFIG_SOPS_FILE` | One of File/Glob | — | Path to a single SOPS-encrypted YAML config file. |
| `COLD_CONFIG_SOPS_GLOB` | One of File/Glob | — | Glob pattern matching **exactly one** regular SOPS config file. |
| `SOPS_AGE_KEY_FILE` | Recommended | — | Path to the host age private key (`0600` or `0400` recommended). |
| `LISTEN_ADDR` | No | `127.0.0.1:9090` | TCP address for the HTTP server (also used by `-healthcheck`). |

`COLD_CONFIG_SOPS_FILE` and `COLD_CONFIG_SOPS_GLOB` are mutually exclusive: setting both or neither causes startup to fail immediately. If `COLD_CONFIG_SOPS_GLOB` is set and currently matches 0 files (e.g., before GitOps sync completes), the daemon logs a warning and starts normally.

See [examples/cold-drive.sops.example.yaml](examples/cold-drive.sops.example.yaml) and [examples/.sops.example.yaml](examples/.sops.example.yaml) for the encrypted configuration schema.

## HTTP API

All endpoints except `GET /healthz` require `Authorization: Bearer <helper_token>`.

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/healthz` | No | Liveness probe (`200 {"ok":true}`). |
| `GET` | `/status` | Yes | Returns `disk_present`, `luks_open`, `mounted`, `mount_mode`, and `mount_target`. |
| `POST` | `/mount` | Yes | Optional JSON body `{"read_only":false}` (max 4096 bytes). Unlocks (if closed), mounts, verifies `mountinfo` and optional sentinel. |
| `POST` | `/remount-ro` | Yes | Runs `sync -f`, unmounts cleanly, remounts read-only, and verifies `ro` via `mountinfo`. |
| `POST` | `/unmount` | Yes | Idempotently syncs, unmounts (only if top mount matches this mapper), and closes LUKS. |
| `GET` | `/smart` | Yes | Reserved for M2 (`501 {"error":"not_implemented"}`). |
| `POST` | `/smart/test` | Yes | Reserved for M2 (`501 {"error":"not_implemented"}`). |

### Error Codes

| HTTP Status | Error Code | Meaning |
| --- | --- | --- |
| `400` | `invalid_request` | Malformed JSON, unknown fields, or oversized request body. |
| `401` | `unauthorized` | Missing, malformed, or invalid bearer token. |
| `409` | `operation_in_progress` | Another mutating storage operation holds the lock. |
| `409` | `target_disk_not_present` | `/dev/disk/by-uuid/<luks_uuid>` does not exist. |
| `409` | `not_luks_device` | Target device is not `crypto_LUKS`. |
| `409` | `mount_target_occupied` | Mount target is occupied by a different device. |
| `409` | `mount_mode_mismatch` | Already mounted with a different `ro`/`rw` mode. |
| `409` | `not_mounted` | Operation requires the target mapper to be mounted. |
| `409` | `target_busy` | `umount` or `cryptsetup close` failed after retries. |
| `422` | `disk_unhealthy` / `self_test_failed` | Reserved for M2 SMART health checks. |
| `500` | `sentinel_missing` | Configured sentinel file missing or escapes mount root. |
| `500` | `config_unavailable` | SOPS config missing, unreadable, invalid, or failed to decrypt. |
| `500` | `internal_error` | Redacted unexpected failure. |
| `501` | `not_implemented` | SMART endpoints not yet enabled. |

## Docker Compose Deployment

See [examples/docker-compose.example.yml](examples/docker-compose.example.yml) for a full deployment example using `:rshared` bind mount propagation and the built-in `/usr/local/bin/luks-mountd -healthcheck` probe.

A sample orchestrator workflow is provided in [examples/drey-job.example.yaml](examples/drey-job.example.yaml).

## Development & Testing

```bash
# Run unit tests with the race detector
make test

# Static analysis
make vet

# Build a static binary (CGO_ENABLED=0)
make build

# Build the container image
make docker-build IMAGE_NAME=ghcr.io/<owner>/luks-mountd:latest
```

## License

See [LICENSE](LICENSE).
