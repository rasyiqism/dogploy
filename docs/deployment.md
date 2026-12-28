# Deployment Guide

This guide covers running `dogploy` locally and deploying it to a production VPS.

## Local Development Run

### 1. Start PostgreSQL 16

```bash
docker run -d --name dogploy-local-pg \
  -e POSTGRES_PASSWORD=postgres \
  -e POSTGRES_DB=dogploy \
  -p 127.0.0.1:5439:5432 \
  postgres:16-alpine
```

### 2. Initialize single-node Docker Swarm (for local deploys)

```bash
docker swarm init --advertise-addr 127.0.0.1
```

### 3. Build UI and binary

```bash
cd web && npm ci && npm run build && cd ..
cargo build -p dogploy-server
```

### 4. Generate secrets and run

```bash
export BETTER_AUTH_SECRET="$(./target/debug/dogploy init-secret)"
export ENCRYPTION_KEY="$(./target/debug/dogploy init-secret)"
export DATABASE_URL="postgres://postgres:postgres@127.0.0.1:5439/dogploy"
export HOST=127.0.0.1
export PORT=3000
export BASE_PATH="$PWD/.dogploy-data"

./target/debug/dogploy serve
```

Verify health:

```bash
curl http://127.0.0.1:3000/api/health
# {"ok":true}
```

---

## Production VPS Deployment

### 1. Build the release binary

```bash
cd web && npm ci && npm run build && cd ..
cargo build --release -p dogploy-server
```

Copy `target/release/dogploy` and `migrations-upstream/` to your VPS (for example `/opt/dogploy/`).

### 2. Initialize standalone Swarm safely

For an independent single-node VPS:

```bash
docker swarm init --advertise-addr 127.0.0.1
```

### 3. Firewall rules (`ufw`)

Keep Docker Swarm management ports closed from the public internet:

```bash
ufw allow 22/tcp
ufw allow 80/tcp
ufw allow 443/tcp
# Do NOT expose 3000, 2377, 7946, or 4789 publicly.
ufw enable
```

### 4. Environment file (`/etc/dogploy/dogploy.env`)

```bash
chmod 600 /etc/dogploy/dogploy.env
```

```env
DATABASE_URL=postgres://dogploy:STRONG_PASSWORD@127.0.0.1:5432/dogploy
BETTER_AUTH_SECRET=<output of: /opt/dogploy/dogploy init-secret>
ENCRYPTION_KEY=<output of: /opt/dogploy/dogploy init-secret>

HOST=127.0.0.1
PORT=3000
BASE_PATH=/etc/dokploy
MIGRATIONS_DIR=/opt/dogploy/migrations-upstream
PUBLIC_URL=https://panel.example.com

SECURE_COOKIES=true
TRUST_PROXY=true
```

> **Important:** Back up `ENCRYPTION_KEY` offline. All stored provider tokens, SSH keys, S3 secrets, and SMTP passwords are encrypted with it (`enc:v1:`).

### 5. `systemd` unit (`/etc/systemd/system/dogploy.service`)

```ini
[Unit]
Description=dogploy control plane
After=network-online.target docker.service postgresql.service
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/dogploy/dogploy.env
WorkingDirectory=/opt/dogploy
ExecStart=/opt/dogploy/dogploy serve
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
```

Enable and start:

```bash
systemctl daemon-reload
systemctl enable --now dogploy
systemctl status dogploy
```

### 6. Reverse proxy (TLS)

Terminate HTTPS with Traefik, Caddy, or Nginx and proxy to `http://127.0.0.1:3000` (with WebSocket upgrade support enabled for `/listen-deployment`, `/drawer-logs`, `/docker-container-logs`, `/docker-container-terminal`, and `/terminal`). Keep `HOST=127.0.0.1` so port `3000` is never directly reachable from the internet.

## Upgrading

1. Back up PostgreSQL and `/etc/dogploy/dogploy.env` (`ENCRYPTION_KEY`).
2. Replace `/opt/dogploy/dogploy` and `/opt/dogploy/migrations-upstream/`.
3. Restart the service: `systemctl restart dogploy`. Any new migrations are applied automatically on startup.
