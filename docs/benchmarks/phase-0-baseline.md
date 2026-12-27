# Phase 0 Baseline Benchmark — `dogploy` Control Plane

Date: 2026-12-27
Commit base: `9761488` (Phase 0, prior to commit of `e2e_phase0.rs` and this report)

## Environment

- OS / Kernel: `Linux 7.0.0-44-generic #44~24.04.1-Ubuntu SMP PREEMPT_DYNAMIC x86_64 GNU/Linux`
- Architecture: `x86_64`
- Rust toolchain: `rustc 1.99.0 (b940084d7 2026-09-28)` / `cargo 1.99.0 (5f94df478 2026-08-27)`
- Build profile: `cargo build --release -p dogploy-server` (default release profile, **not stripped**)
- Database: `postgres:16-alpine` (Docker container `dogploy-test-pg`, loopback `127.0.0.1:15432`)
- Runtime deps: **zero Node.js**, **zero Redis**

## Binary Size (`target/release/dogploy`)

| Metric | Measured Value |
|---|---|
| File size (`stat -c '%s'`) | `18,164,856` bytes (`17.32 MiB` / `18.16 MB`, `ls -lh`: `18M`) |
| Format | ELF 64-bit LSB pie executable, x86-64, dynamically linked, **not stripped** |
| Sections (`size`) | `text = 14,860,676`, `data = 301,224`, `bss = 1,152`, `dec = 15,163,052` |
| Embedded `web/dist/` | `7.0M` total, `194` files excluding `.gitkeep` (`168` files / `6.6M` in `web/dist/assets/`) |
| `rust-embed` compression | **None** (`rust-embed = "8"` default features without `compression`; assets embedded uncompressed) |

## Idle RSS Measurement

### Methodology

1. Ran `target/release/dogploy migrate` against a fresh PostgreSQL 16 database (`dogploy_bench`), applying all `229` journaled upstream Drizzle migrations.
2. Generated a fresh `BETTER_AUTH_SECRET` via `target/release/dogploy init-secret` (ephemeral, never committed).
3. Launched `exec target/release/dogploy serve --host 127.0.0.1 --port 18345 --base-path <tmp> --migrations-dir <repo>/migrations-upstream` with `cwd=/tmp` (confirming `web/dist/` is served from the binary rather than disk).
4. Sent one HTTP request each to:
   - `GET /api/health` (`200`, `{"ok":true}`)
   - `GET /` (`200`, byte-identical to `web/dist/index.html`, `Cache-Control: no-store`, all 7 security headers)
   - `GET /assets/index-zw5l_oAa.js` (`200`, `919,754` bytes, byte-identical, `Cache-Control: public, max-age=31536000, immutable`)
   - `GET /assets/index-1OHDzlti.css` (`200`, `217,393` bytes, byte-identical, `Cache-Control: public, max-age=31536000, immutable`)
   - `GET /api/__document-props` (`200`, 7 expected camelCase keys)
5. Waited `3` seconds for idle settle, then verified `/proc/<pid>/cmdline` and read `/proc/<pid>/status` (`Name: dogploy`).

### Measured `/proc/172742/status`

| Metric | Raw Value (`/proc`) | Equivalent |
|---|---|---|
| `VmRSS` (idle resident set) | `10,844 kB` | **`10.59 MiB`** (`11.10 MB`) |
| `VmHWM` (peak resident set) | `11,160 kB` | `10.90 MiB` (`11.43 MB`) |
| `RssAnon` (heap / stack / anon) | `1,256 kB` | `1.23 MiB` |
| `RssFile` (executable, embedded assets, shared libs) | `9,588 kB` | `9.36 MiB` |
| `RssShmem` | `0 kB` | `0 MiB` |
| `VmSize` | `424,628 kB` | `414.68 MiB` |
| `VmPeak` | `425,528 kB` | `415.55 MiB` |
| `Threads` | `7` | — |

### Scope Exclusions & Context

- **Excluded from control-plane RSS:** PostgreSQL, Docker Engine, and Traefik memory are **not** included in `dogploy`'s `VmRSS`. For transparency, the disposable `postgres:16-alpine` container (`dogploy-test-pg`) used `42.92 MiB` (`docker stats --no-stream`) during this run.
- **Target comparison:** Phase 0 idle control-plane RSS (`10.59 MiB`) is well below the design spec target of `< 40 MB` RSS.
- **Dokploy Node.js reference estimate:** The design phase references `~500–950 MB` for upstream Dokploy Node.js as a rough **reference estimate** (not locally benchmarked in Phase 0). A live side-by-side benchmark against Dokploy `v0.32.0` is scheduled for the Phase 1 gate.
- **Phase 0 caveat:** Phase 0 does not yet include runtime subsystems (Docker `bollard` client, SSH connection pool, deployment FIFO queue, or cron scheduler), so idle and active RSS will rise in Phases 1–4. Binary size can also be reduced later via `strip = true`, LTO, or `rust-embed` compression if desired.

## Parity Baseline

Output of `scripts/parity-check.py --upstream <dokploy-ref> --output scripts/parity-baseline.json` (exit `0`):

```text
OSS routers: 58, procedures: 669, implemented: 0, proprietary leaks: 0
```
