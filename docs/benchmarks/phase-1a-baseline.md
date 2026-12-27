# Phase 1a Baseline Benchmark

Measured on **2026-12-27** against the optimized release binary (`target/release/dogploy`) with all **350 / 669** OSS tRPC procedures registered, the embedded `web/dist/` SPA, and a freshly migrated disposable `postgres:16-alpine` database (`229` upstream migrations applied).

## Scope & Exclusions

- Measures **only the `dogploy` server process** (`dogploy serve`).
- External infrastructure processes (**PostgreSQL**, **Docker daemon**, **Traefik**) are **excluded** from the `VmRSS` / `VmHWM` / `VmSize` measurements below.

## Binary Size

| Artifact | Size |
| --- | --- |
| `target/release/dogploy` | `35,478,752` bytes (`33.84 MiB` / `34M`) |

## Idle Memory Footprint

Methodology:
1. Generated a fresh 64-char secret with `target/release/dogploy init-secret`.
2. Ran `target/release/dogploy migrate --migrations-dir <repo>/migrations-upstream` from `cwd=/tmp`.
3. Started `target/release/dogploy serve --migrations-dir <repo>/migrations-upstream` from `cwd=/tmp` against `postgres:16-alpine`.
4. Hit `GET /api/health` (`HTTP 200 OK`, `11` bytes) and `GET /` (`HTTP 200 OK`, `732` bytes).
5. Waited `3` seconds, then read `/proc/<pid>/status`.

| Metric | Value | Gate |
| --- | --- | --- |
| `VmRSS` | `11,560 kB` (`11.29 MiB`) | `< 40 MiB` (**PASS**) |
| `VmHWM` | `11,560 kB` (`11.29 MiB`) | — |
| `VmSize` | `437,780 kB` (`427.52 MiB`) | — |
| `VmSwap` | `0 kB` | — |
| `Threads` | `7` | — |

## Parity & Verification Snapshot

- **OSS parity (`scripts/parity-baseline.json`):** `350 / 669` procedures (`58` OSS routers)
- **Proprietary leaks:** `0`
- **Unmatched implemented procedures:** `[]`
- **Clippy:** `cargo clippy --workspace --all-targets -- -D warnings` — **0 warnings**
- **Tests:** Workspace suite (`--test-threads=1` against `postgres:16-alpine`) — all tests passed, including `e2e_phase1a2` (`websocket_auth_confinement_logs_and_pty_terminal` and `full_phase1a2_flow_and_hardening_regressions`).
