# syntax=docker/dockerfile:1

# Stage 1: Build static React 19 + Vite 8 SPA
FROM oven/bun:1-alpine AS web-builder
WORKDIR /app/web
COPY web/package.json web/bun.lock ./
RUN bun install --frozen-lockfile --ignore-scripts
COPY web/ ./
RUN bun run build

# Stage 2: Build Rust release binary (embeds web/dist via rust-embed)
FROM rust:1-bookworm AS rust-builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY --from=web-builder /app/web/dist ./web/dist
RUN cargo build --release --locked -p dogploy-server

# Stage 3: Minimal runtime image (no Node.js, no Redis)
FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        docker.io \
        git \
        openssh-client \
        rclone \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/dogploy
COPY --from=rust-builder /app/target/release/dogploy /usr/local/bin/dogploy
COPY migrations-upstream /opt/dogploy/migrations-upstream

ENV HOST=0.0.0.0 \
    PORT=3000 \
    BASE_PATH=/etc/dokploy \
    MIGRATIONS_DIR=/opt/dogploy/migrations-upstream

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -fsS http://127.0.0.1:${PORT}/api/health >/dev/null || exit 1

CMD ["dogploy", "serve"]
