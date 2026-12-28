# Development Guide

## Prerequisites

- Rust (stable toolchain, with `clippy`)
- Node.js + npm (for building `web/`)
- Docker (for disposable PostgreSQL 16 test containers)
- Python 3 (for `scripts/parity-check.py`)

## Build

```bash
# 1. Build the static frontend SPA (embedded by rust-embed at compile time)
cd web && npm ci && npm run build && cd ..

# 2. Build the Rust workspace
cargo build --workspace
```

After changing files under `web/src/`, rebuild `web/dist/` and trigger a re-embed:

```bash
cd web && npm run build && cd ..
touch crates/dogploy-server/src/spa.rs
cargo build -p dogploy-server
```

## Lint

```bash
cargo clippy --workspace --all-targets -- -D warnings
```

## Testing

Integration tests run against a real PostgreSQL 16 database. Spin up a disposable container for the run:

```bash
CID=$(docker run -d --rm -e POSTGRES_PASSWORD=postgres -p 127.0.0.1::5432 postgres:16-alpine)
trap 'docker rm -f "$CID" >/dev/null 2>&1 || true' EXIT
PORT=$(docker port "$CID" 5432/tcp | head -n1 | awk -F: '{print $NF}')
until docker exec "$CID" pg_isready -U postgres >/dev/null 2>&1; do sleep 0.5; done

TEST_DATABASE_URL="postgres://postgres:postgres@127.0.0.1:${PORT}/postgres" \
  cargo test --workspace -- --test-threads=1
```

> Always pass `--test-threads=1` when running integration suites that share a single PostgreSQL instance.

## Parity Check

`scripts/parity-check.py` compares implemented tRPC procedures in `crates/dogploy-server/src/api/` against a read-only checkout of upstream `Dokploy/dokploy` `v0.32.0`:

```bash
python3 scripts/parity-check.py \
  --upstream /path/to/dokploy-v0.32.0 \
  --output scripts/parity-baseline.json
```

Expected invariants:
- `proprietary_leaks == 0`
- `unmatched_implemented == []`
- `total_implemented_procedures == 667` out of `669` (only the 2 excluded `enterpriseProcedure` endpoints remain unregistered).
