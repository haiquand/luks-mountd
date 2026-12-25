# luks-mountd

A minimal, zero-dependency (Go standard library only) HTTP daemon that manages on-demand unlock, mount, read-only remount, safe unmount, and SMART health checks for a LUKS-encrypted cold-backup drive—designed for Docker Compose, Doco-CD, and Dockhand workflows.

## Why luks-mountd?

Instead of granting backup containers full `CAP_SYS_ADMIN` / `--privileged` access, `luks-mountd` isolates block-device privileges behind a small authenticated HTTP API and reads all configuration strictly from environment variables or Docker secret files (`*_FILE`).

## Security Boundaries

- **Zero external Go dependencies**: Built solely on the Go standard library (`0` third-party modules in `go.mod`).
- **Environment scrubbing & secret isolation**: On startup, `NewEnvLoader()` reads and validates all settings, stores only the SHA-256 digest of `HELPER_TOKEN` (compared with `crypto/subtle.ConstantTimeCompare`), zeroes the plaintext token slice immediately, and unsets `LUKS_PASSPHRASE` and `HELPER_TOKEN` from the process environment so child processes (`smartctl`, `mount`, `blkid`, etc.) never inherit secrets. `Load()` returns an isolated `[]byte` copy of the passphrase passed via `stdin` to `cryptsetup open --type luks --key-file -` and zeroed with `defer cfg.ClearSecrets()`.
- **Safe mount propagation handling**: Identifies its own mounted filesystem by comparing `/dev/mapper/<name>`'s `(major, minor)` device numbers against the topmost entry of `/proc/self/mountinfo` (avoiding `/dev/dm-X` alias mismatches). A single underlying bind mount with `Root != "/"` (e.g., Docker `:rshared`) is never treated as occupied and is never unmounted.
- **No lazy or forced unmounts**: `umount` is invoked strictly without `-l`, `--lazy`, or `-f`. Transient busy targets are retried (default 3 attempts, 2s interval) before returning `409 target_busy`.
- **Symlink-safe sentinel verification**: Optional `SENTINEL_REL_PATH` checks use Go 1.24+ `os.OpenRoot(mountTarget)` to block symlink escapes outside the mount root.
- **Strict input validation & error redaction**: Whitelists for `LUKS_UUID`, `MAPPER_NAME`, `SMART_DEVICE_TYPE`, and relative `SENTINEL_REL_PATH`. HTTP error responses never expose passphrases, tokens, or raw command `stderr`.

## Configuration & Environment Variables

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `LUKS_UUID` | Yes | — | LUKS partition UUID (matches `/dev/disk/by-uuid/<LUKS_UUID>`). |
| `LUKS_PASSPHRASE` | Yes | — | LUKS unlock passphrase (unset from process env after startup load). |
| `HELPER_TOKEN` | Yes | — | HTTP Bearer token (hashed to SHA-256, cleared, and unset after startup load). |
| `MOUNT_TARGET` | No | `/mnt/cold` | Absolute mount point path (must not be `/`). |
| `LISTEN_ADDR` | No | `127.0.0.1:9090` | TCP address for the HTTP server (also probed by `-healthcheck`). |
| `MAPPER_NAME` | No | `luks-cold` | Device-mapper name under `/dev/mapper/` (`^[a-zA-Z0-9_-]{1,64}$`). |
| `SMART_DEVICE_TYPE` | No | `""` | `smartctl -d` whitelist (`""`, `auto`, `sat`, `sntjmicron`, `sntrealtek`, `sntasmedia`, `usbjmicron`, `usbcypress`, `usbsunplus`). |
| `SENTINEL_REL_PATH` | No | `""` | Relative sentinel file verified strictly under `MOUNT_TARGET`. |
| `IDLE_SPINDOWN_DELAY` | No | `600` (`10m`) | Delay after `POST /unmount` before issuing L1 `smartctl -s standby,now` (seconds like `600`, or Go duration like `600s`/`10m`; `0` or `off` disables). |

See [examples/.env.example](examples/.env.example) for a complete placeholder template.

## HTTP API

All endpoints except `GET /healthz` require `Authorization: Bearer <HELPER_TOKEN>`.

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/healthz` | No | Liveness probe (`200 {"ok":true}`). |
| `GET` | `/status` | Yes | Returns `disk_present`, `luks_open`, `mounted`, `mount_mode`, and `mount_target`. |
| `POST` | `/mount` | Yes | Optional JSON body `{"read_only":false}` (max 4096 bytes). Unlocks (if closed), mounts, verifies `mountinfo` and optional sentinel. |
| `POST` | `/remount-ro` | Yes | Runs `sync -f`, unmounts cleanly, remounts read-only, and verifies `ro` via `mountinfo`. |
| `POST` | `/unmount` | Yes | Idempotently syncs, unmounts (only if top mount matches this mapper), closes LUKS, and schedules idle L1 spindown (`IDLE_SPINDOWN_DELAY`). |
| `POST` | `/eject` | Yes | Safely syncs/unmounts/closes LUKS (if active), verifies unmounted/closed, spins down the disk (`smartctl -s standby,now` + non-waking `-n standby -i` check), and writes `1` to `/sys/block/<disk>/device/delete` (requires `/sys:/sys` mount in Docker). |
| `GET` | `/smart` | Yes | Runs `smartctl` health inspection. Supports `?fail_on_unhealthy=true` (`422` with full report JSON). |
| `POST` | `/smart/test` | Yes | Starts `short`/`long` self-test (`{"mode":"short","wait":false}`). Returns `202` async, `200` sync pass, or `422` sync failure. |

### Error Codes

| HTTP Status | Error Code | Meaning |
| --- | --- | --- |
| `400` | `invalid_request` | Malformed JSON, unknown fields, invalid query param, or oversized request body. |
| `401` | `unauthorized` | Missing, malformed, or invalid bearer token. |
| `409` | `operation_in_progress` | Another mutating storage operation holds the lock. |
| `409` | `target_disk_not_present` | `/dev/disk/by-uuid/<LUKS_UUID>` does not exist. |
| `409` | `not_luks_device` | Target device is not `crypto_LUKS`. |
| `409` | `mount_target_occupied` | Mount target is occupied by a different device. |
| `409` | `mount_mode_mismatch` | Already mounted with a different `ro`/`rw` mode. |
| `409` | `not_mounted` | Operation requires the target mapper to be mounted. |
| `409` | `target_busy` | `umount` or `cryptsetup close` failed after retries. |
| `409` | `self_test_already_running` | A SMART self-test is already active. |
| `422` | `disk_unhealthy` / `self_test_failed` | SMART health check or self-test failed. |
| `500` | `sentinel_missing` | Configured sentinel file missing or escapes mount root. |
| `500` | `config_unavailable` | Configuration source conflict, invalid value, or closed loader. |
| `500` | `internal_error` | Redacted unexpected failure. |

## Docker Compose Deployment

See [examples/docker-compose.example.yml](examples/docker-compose.example.yml) for a full deployment example using `:rshared` bind mount propagation and the built-in `/usr/local/bin/luks-mountd -healthcheck` probe. A sample orchestrator workflow is provided in [examples/drey-job.example.yaml](examples/drey-job.example.yaml).

## Container Debugging & Manual Verification

The runtime image includes `cryptsetup`, `smartmontools`, `util-linux`, `e2fsprogs`, `curl`, `jq`, and `procps` for direct troubleshooting:

```bash
# Enter the running container
docker exec -it luks-mountd bash

# Inspect disk, LUKS mapping, mount propagation, and SMART data
ls -l /dev/disk/by-uuid/
blkid -o value -s TYPE /dev/disk/by-uuid/<LUKS_UUID>
cryptsetup status <MAPPER_NAME>
findmnt -o TARGET,SOURCE,PROPAGATION,OPTIONS /srv/cold-mount
smartctl -H -A -c -l selftest /dev/<DISK>

# Verify HTTP API endpoints locally
curl -fsS http://127.0.0.1:9090/healthz | jq .
curl -fsS -H "Authorization: Bearer <HELPER_TOKEN>" http://127.0.0.1:9090/status | jq .
curl -fsS -H "Authorization: Bearer <HELPER_TOKEN>" http://127.0.0.1:9090/smart | jq .
curl -fsS -X POST -H "Authorization: Bearer <HELPER_TOKEN>" -H "Content-Type: application/json" \
  -d '{"read_only":false}' http://127.0.0.1:9090/mount | jq .
curl -fsS -X POST -H "Authorization: Bearer <HELPER_TOKEN>" http://127.0.0.1:9090/unmount | jq .
```

## Development & Testing

```bash
# Run unit tests with the race detector
make test

# Static analysis
make vet

# Build a static binary (CGO_ENABLED=0)
make build

# Build the container image
make docker-build IMAGE_NAME=ghcr.io/haiquand/luks-mountd:latest
```

## License

See [LICENSE](LICENSE).
