# Desain `dogploy`: Porting Backend Dokploy ke Rust (PostgreSQL + Static Vite SPA)

- **Tanggal:** 2026-12-27
- **Status:** Siap direview & disetujui user (builder check selesai)
- **Workspace:** `/media/rasyiqi/7653717A1C07B131/dogploy`
- **Repository:** `https://github.com/rasyiqism/dogploy.git`
- **Referensi upstream (sudah di-clone untuk inspeksi):** `Dokploy/dokploy` `v0.32.0` (`canary` HEAD `e4e60cf64ed7c7c4081783ca843e387a4854be1b`; release tag `v0.32.0` = `4a224a1488a4a232308286ceb97b4122e189e2c1`) — salinan referensi di folder scratch sementara.

---

## 1. Tujuan dan Alasan (*Intent & Why*)

Pengguna adalah pengguna **Dokploy self-hosted** yang mengelola **banyak VPS independen**, dan ingin **versi Rust (`dogploy`) dengan workflow penuh Dokploy** (tanpa fitur enterprise berbayar) agar **control plane jauh lebih lega di memori**.

Penghematan RAM difokuskan pada **server utama (control plane)**:
- Menggantikan server Node.js (tRPC + SSR TanStack Start) dengan satu binary Rust (`axum` + `tokio`) yang men-serve UI sebagai aset static embedded (**0 MB runtime Node.js** di produksi).
- Tetap **tanpa Redis** (selaras dengan Dokploy `v0.32.0` yang sudah menghapus Redis legacy dan memakai antrean in-memory per grup/server).
- Tetap menggunakan **PostgreSQL** (`pg`) — bisa dipakai untuk **DB baru/kosong** (bootstrap 231 migrasi SQL Drizzle) maupun **DB PostgreSQL Dokploy `v0.32.0` yang sudah ada** (single-writer, aman di-rollback ke Dokploy asli).
- Remote VPS tetap hanya menjalankan Docker Engine, Traefik, dan aplikasi pengguna (bukan control plane).

---

## 2. Goals, Non-Goals, dan Anti-Goals

### Goals
1. **Parity workflow penuh Dokploy self-hosted (OSS Apache-2.0)** secara bertahap: seluruh 59 file router non-proprietary (minus `stripe`) dan seluruh fitur self-hosted yang dipakai pengguna sehari-hari.
2. **Kompatibilitas PostgreSQL Dokploy `v0.32.0`:**
   - Bootstrap DB baru/kosong menggunakan 231 file SQL migrasi di `apps/dokploy/drizzle/` (sampai `0228_vault_onepassword.sql`) dan `_journal.json` (format `__drizzle_migrations`).
   - Attach *in-place* ke DB Dokploy `v0.32.0` + `/etc/dokploy` yang sudah ada tanpa migrasi destruktif, menjaga kompatibilitas rollback ke Node.js Dokploy.
3. **Clone langsung UI/UX Apache-2.0 Dokploy, lalu restyle di fase akhir:** memakai `apps/dokploy/src/` (React 19.2 + Vite 8 + Tailwind v4 + TanStack Router) yang di-build menjadi **static SPA** dan di-embed ke dalam binary Rust (`rust-embed`) agar flow, fitur, dan UX sama persis sejak awal; setelah parity fungsi selesai, lakukan **refactor visual/branding/style** agar identitas visual `dogploy` berbeda dari Dokploy (dengan tetap menjaga `LICENSE`/`NOTICE` Apache-2.0).
4. **Multi-VPS independen & kompatibilitas single-node Swarm sejak Phase 1:** mengelola remote deployment servers, build servers, dan `/api/connect` onboarding via SSH; menggunakan **Docker Swarm Service API** via `bollard` untuk aplikasi & DB (sesuai perilaku asli Dokploy).
5. **Efisiensi memori terukur:** target idle control plane Rust **< 40 MB RSS** (di luar proses PostgreSQL, Docker Engine, dan Traefik) untuk skala 5–50 VPS, diverifikasi dengan benchmark nyata terhadap Dokploy Node.js `v0.32.0`.

### Non-Goals
1. **Fitur enterprise / berbayar (`/proprietary`, `LICENSE_PROPRIETARY`)** — dikecualikan sepenuhnya:
   - `audit-log`, `cloud-server`, `custom-role`, `forward-auth`, `license-key`, `resource-limit-profile`, `scim`, `sso`, `whitelabeling`.
2. **Billing / SaaS (`stripe` & mode `IS_CLOUD`):** dikecualikan dari `dogploy` self-hosted.
3. **Mengganti Docker Engine atau Traefik di managed VPS:** tetap dipakai agar routing, middleware, redirect, basic auth, dan SSL Let's Encrypt identik dengan Dokploy.
4. **Mengecilkan RAM aplikasi pengguna atau Docker daemon di remote VPS.**

### Anti-Goals (Gagal walau secara teknis jalan)
1. **Merusak DB PostgreSQL Dokploy `v0.32.0` yang ada** (alter/drop destruktif, mengubah hash password, atau mengubah format enkripsi `enc:v1:` sehingga rollback gagal).
2. **Menyertakan runtime Node.js di produksi** (SSR Node atau proses sidecar JS).
3. **Menyalin kode dari direktori `/proprietary`** atau menghapus lisensi/atribusi Apache-2.0 (`LICENSE` & `NOTICE`).
4. **Menaruh stub palsu di UI/API** yang terlihat sukses padahal belum mengeksekusi aksi asli (selama bertahap, route Phase 2–4 disembunyikan lewat feature flag atau mengembalikan error `not_implemented` yang eksplisit).
5. **Mengekspos eksekusi SSH/Docker/WebSocket terminal tanpa otorisasi sesi & organisasi** (wajib parity `ws/authorize.ts` & `ws/container-ownership.ts`).
6. **Menyimpan/memakai `HARDCODED_LEGACY_SECRET` pada instalasi baru** (hanya boleh sebagai *decrypt-only* fallback jika migrasi dari DB lama).

---

## 3. Fakta Terverifikasi dari Repo `Dokploy/dokploy` `v0.32.0` (*Constraints*)

Seluruh poin ini diverifikasi langsung dari clone `e4e60cf64ed7c7c4081783ca843e387a4854be1b`:

- **Toolchain lokal:** `rustc 1.99.0`, `cargo 1.99.0`, `docker 29.10.2`, `node v24.21.0`, `bun 1.4.2`, `git`, `gh`.
- **Lisensi (`LICENSE.MD`):** semua kode **di luar `/proprietary`** = **Apache License 2.0**; semua di dalam `/proprietary` = `LICENSE_PROPRIETARY` (dikecualikan).
- **Swarm dipakai default oleh app & semua DB:**
  - `packages/server/src/utils/builders/index.ts` dan seluruh 6 builder database (`postgres`, `mysql`, `mariadb`, `mongo`, `redis`, `libsql`) memanggil `docker.getService(appName)` & `docker.createService(...)`.
  - `compose.ts` memakai `docker compose` dan tetap memeriksa konflik service Swarm (`docker service ls -q`).
  - Artinya **single-node Swarm Service API wajib di Phase 1**; hanya manajemen cluster multi-node (`cluster`, `swarm` join/node UI) yang ditunda ke Phase 4.
- **Auth & Password:** `better-auth` (`1.6.23`), hashing password memakai **`bcrypt` cost 10** (`bcrypt.hashSync(password, 10)`). Config secret dibaca dari `BETTER_AUTH_SECRET` / `BETTER_AUTH_SECRET_FILE`.
- **Enkripsi Secret DB (`packages/server/src/lib/encryption.ts`):**
  - Prefix `enc:v1:`, cipher **AES-256-GCM**, `IV = 12 byte`, `AuthTag = 16 byte`, format base64 `[iv | authTag | ciphertext]`.
  - Key derivation: `HMAC-SHA256(secret, "dokploy:db-encryption:v1")`.
  - Primary key dari `ENCRYPTION_KEY` (atau `ENCRYPTION_KEY_FILE`) fallback `BETTER_AUTH_SECRET`; fallback decrypt list mencakup derived `BETTER_AUTH_SECRET`, legacy hardcoded key (decrypt-only), dan file backup `encryption.key`.
- **Wire Protocol:**
  - tRPC v11 (`httpBatchLink`, `httpBatchStreamLink`, `httpLink`) dengan **`superjson`** di `/api/trpc`.
  - tRPC WS subscription di `/drawer-logs`.
  - Raw WebSockets: `/docker-container-logs`, `/docker-container-terminal`, `/listen-deployment`, `/terminal`, `/sandbox-exec`.
  - REST routes: `/api/health`, `/api/connect` (one-line bash remote VPS onboarding), `/api/agent/metrics`, `/api/deploy/github`, `/api/providers/{github,gitlab,gitea}/*`, `/api/mcp`, `/api/openapi`. (`/api/stripe/webhook` dikecualikan.)
- **Queue:** sudah tanpa Redis (`apps/dokploy/server/queues/in-memory-queue.ts` — FIFO per grup/server dengan concurrency yang dapat dikonfigurasi).
- **Migrations:** **231 file SQL** di `apps/dokploy/drizzle/` (sampai `0228_vault_onepassword.sql`) + `meta/_journal.json`.
- **UI Coupling Proprietary:** **59 router non-proprietary** vs **9 router `/proprietary`**; di `apps/dokploy/src/` ada **224 referensi** ke fitur/komponen proprietary (terpusat di `src/components/proprietary/` plus beberapa import di settings/domain/users/header).
- **Security Headers:** `X-Frame-Options: DENY`, `CSP`, `Permissions-Policy`, `X-Permitted-Cross-Domain-Policies: none`, `Cross-Origin-Opener-Policy: same-origin`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`.

---

## 4. Pendekatan yang Dipertimbangkan (*Approaches*)

| Pendekatan | Ringkasan | Trade-off | Keputusan |
|---|---|---|---|
| **Opsi 1 — Rust + SQLite + Embedded SPA** | Ganti Node.js, Postgres, dan Redis dengan 1 binary Rust + SQLite (WAL). | RAM paling minim (~20–40 MB), tapi **tidak bisa langsung nempel ke DB Postgres Dokploy**. | Tidak dipilih |
| **Opsi 2 — Rust + PostgreSQL + Embedded SPA** | Port backend Apache-2.0 Dokploy ke Rust (`axum` + `sqlx` Postgres + queue in-process tanpa Redis) + adaptasi UI Vite Apache-2.0 sebagai static SPA embedded. | Tetap perlu PostgreSQL, tapi **0 MB RAM Node.js & kompatibel langsung dengan DB/schema Dokploy `v0.32.0`**. | **Dipilih pengguna** |
| **Opsi 3 — Clean-room Rewrite** | Backend Rust baru + UI baru meniru UX Dokploy. | Bebas dari kompatibilitas tRPC/`superjson`/`better-auth`, tapi jauh lebih lambat & tidak memanfaatkan UI Dokploy. | Tidak dipilih |

---

## 5. Rancangan Arsitektur (*The How*)

### 5.1 Struktur Repository (`github.com/rasyiqism/dogploy`)
```text
dogploy/
├── Cargo.toml                  # Rust workspace
├── LICENSE                     # Apache-2.0
├── NOTICE                      # Atribusi Dokploy/dokploy + pinned SHA
├── crates/
│   ├── dogploy-server/         # Entrypoint binary, Axum router, static SPA embed, WS, security headers
│   ├── dogploy-trpc/           # Codec & dispatcher tRPC v11 (batch, batch-stream, superjson)
│   ├── dogploy-auth/           # Kompatibilitas better-auth (bcrypt, cookie/session, org, 2FA, API key)
│   ├── dogploy-crypto/         # enc:v1: AES-256-GCM + key fallback + secret resolution
│   ├── dogploy-db/             # sqlx Postgres queries + bootstrap 231 Drizzle SQL migrations
│   ├── dogploy-queue/          # Per-server FIFO deployment queue + concurrency + graceful shutdown
│   ├── dogploy-runtime/        # Bollard (Swarm services + containers), SSH runner, build/deploy pipeline
│   ├── dogploy-traefik/        # Generator config dinamis Traefik, middleware, redirect, certs
│   ├── dogploy-cron/           # Scheduler cron (backup, volume backup, schedules, cleanup)
│   └── dogploy-integrations/   # Git providers, webhooks, SMTP, registries, S3, notifications, DNS, vault
├── web/                        # Adaptasi Apache-2.0 Dokploy apps/dokploy/src/ -> static Vite SPA
├── migrations-upstream/        # Salinan Apache-2.0 apps/dokploy/drizzle/ (231 SQL + _journal.json)
├── scripts/                    # Parity checker (router/procedure OSS vs pinned Dokploy)
└── docs/superpowers/specs/     # Dokumen desain
```

### 5.2 Wire Protocol & Auth
1. **`/api/trpc/<procedure>`:** tRPC v11 (`httpBatchLink` + `httpBatchStreamLink` + `httpLink`) dengan codec `superjson` (`Date`, `BigInt`, `Map`, `Set`, `undefined`, `referentialEqualities`) dan format error tRPC v11 (termasuk custom error `sensitive-action` dan `sign-in-requirement`).
2. **`/api/auth/*`:** subset HTTP `better-auth` yang dipakai UI (sign-in, sign-up/onboarding, sign-out, get-session, org switch/invite/member, 2FA TOTP, API key, reset password) dengan **`bcrypt` cost 10** dan tabel/cookie kompatibel `better-auth 1.6.23`.
3. **WebSockets:** `/drawer-logs` (tRPC WS v11), `/listen-deployment`, `/docker-container-logs`, `/docker-container-terminal`, `/terminal`, serta `/sandbox-exec` (Phase 4). Semua wajib cek session & kepemilikan org/server/container sebelum exec/SSH.
4. **REST non-tRPC:** `/api/health`, `/api/connect` (Phase 1), `/api/deploy/github` & `/api/providers/{github,gitlab,gitea}/*` (Phase 1b), `/api/agent/metrics` (Phase 3), `/api/mcp` & `/api/openapi` (Phase 4).

### 5.3 Adaptasi Frontend (`web/`)
- Clone langsung file Apache-2.0 dari `apps/dokploy/src/`, `public/`, dan konfigurasi Vite/Tailwind/TS apa adanya agar seluruh flow, form, dan UX langsung sama dengan Dokploy (jangan redesign visual dulu di Phase 0–4).
- Lepas **224 referensi `/proprietary`**: hapus folder `src/components/proprietary/` dan ganti pemanggil di settings/domain/users/header dengan fallback OSS (fitur enterprise non-aktif).
- Ubah plugin `tanstackStart` SSR menjadi build static SPA (`index.html` + `createRoot` + `@tanstack/react-router`).
- Hasil `web/dist/` di-embed via `rust-embed` (kompresi brotli/gzip pre-built), fallback `index.html` untuk SPA routes.
- Route Phase 2–4 yang belum selesai disembunyikan lewat feature flag OSS/phase sehingga tidak memunculkan tombol rusak.
- Refactor visual (design tokens, palet, tipografi, logo, branding `dogploy`, dan penyesuaian layout/style) dikerjakan **terakhir di Phase 5** setelah parity fungsi terkunci.

### 5.4 PostgreSQL, Bootstrap, & Cutover Safety
- **Fresh empty DB:** saat startup (atau subcommand `dogploy migrate`), jika schema belum ada, jalankan 231 migrasi SQL upstream berurutan sesuai `meta/_journal.json` dan catat di tabel kompatibel `__drizzle_migrations`.
- **Existing `v0.32.0` Dokploy DB:** verifikasi versi migrasi terbaru di DB. **Single-writer** — jangan menjalankan `dogploy` dan Node.js Dokploy menulis ke DB yang sama secara bersamaan; migrasi tambahan (jika perlu) wajib memakai prefix `dogploy_*` dan bersifat additive agar rollback ke Node.js Dokploy selalu aman.
- **Schema drift policy:** jika DB berada di versi lebih lama/lebih baru yang tidak dikenal, **tolak startup dengan pesan jelas** (bukan menebak/alter otomatis), kecuali user memberi flag override eksplisit.
- **Path & secret host:** hormati `BASE_PATH` default `/etc/dokploy` (configurable via env) dan format `enc:v1:` AES-256-GCM sehingga SSH key, registry password, env, dan Traefik YAML yang ada tetap terbaca.
- **Legacy secret hardening:** `HARDCODED_LEGACY_SECRET` hanya dipakai sebagai *decrypt-only* fallback; instalasi baru wajib memakai `BETTER_AUTH_SECRET` / `BETTER_AUTH_SECRET_FILE` (gagal startup dengan panduan jelas atau auto-generate saat bootstrap CLI, bukan diam-diam memakai secret hardcoded).

### 5.5 Multi-VPS Runtime, Swarm, Queue & Traefik
- **Local Docker (`bollard`):** mendukung **Swarm Service API** (`create_service`, `update_service`, `inspect_service`, `list_services`, `remove_service`) sekaligus Container/Compose/Image/Volume/Network API.
- **Remote VPS (Deployment & Build Servers):** async SSH pool lazy (hemat RAM, connect on-demand + reuse + idle timeout), mendukung `root` atau passwordless `sudo` + `bash`, PTY streaming untuk web terminal, dan streaming stdout/stderr tanpa buffering besar untuk log.
- **Topology eksekusi:** binary `dogploy` dapat dijalankan native di host **atau** dalam container ringan (dengan mount `/var/run/docker.sock` & `/etc/dokploy`). Builder eksternal (`nixpacks`, `railpack`, `buildpacks`, `docker`) dan tool dump/restore DB dijalankan di **target/build server** (via local shell / SSH) atau container ephemeral — tidak dibundle ke dalam binary `dogploy`.
- **Queue (`dogploy-queue`):** FIFO per server/group dengan batas concurrency per server (port `in-memory-queue.ts`). Karena single-writer, startup menandai baris `deployment` berstatus `running` yang menggantung sebagai `error`/cancelled (parity `initCancelDeployments()`).
- **Traefik (`dogploy-traefik`):** generator config dinamis YAML, middleware, redirect, basic auth, custom certificates, dan helper reload untuk lokal & remote VPS.

### 5.6 Keamanan Control Plane
- Command shell/SSH wajib memakai quoting/escaping ketat tanpa interpolasi input mentah.
- Semua query resource wajib scope `organizationId` & membership/role OSS Dokploy.
- **Anti-SSRF ramah self-hosted:** blokir metadata cloud (`169.254.169.254`, `fd00:ec2::254`, link-local) dan loopback untuk callback URL/webhook tak tepercaya; izinkan RFC1918/LAN, Tailscale/WireGuard (`100.64.0.0/10`), dan hostname jaringan Docker lewat kebijakan yang bisa dikonfigurasi.
- Header keamanan HTTP Dokploy dipertahankan penuh.

### 5.7 Roadmap Parity Bertahap (Full Self-Hosted OSS Dokploy)

- **Phase 0 — Repo Setup, Pinning, License & Parity Matrix**
  - Inisialisasi `git` di `dogploy` dengan remote `https://github.com/rasyiqism/dogploy.git`, salin `LICENSE` + `NOTICE` + `migrations-upstream/` (pinned `v0.32.0` commit `e4e60cf64ed7c7c4081783ca843e387a4854be1b`).
  - Buat parity checker otomatis dari 59 router OSS (`scripts/`).
  - Setup workspace Cargo + `web/` static SPA build (tanpa 224 referensi `/proprietary` & tanpa SSR) yang bisa serve halaman login + shell terhadap `/api/health` dan `/api/auth/*`.
- **Phase 1a — Core Foundation & Multi-VPS App/Compose Deployment (Single-Node Swarm)**
  - Routers: `user`, `organization`, `admin`, `settings`, `overview`, `server`, `serverSecurity`, `sshKey`, `project`, `environment`, `tag`, `application`, `compose`, `deployment`, `domain`, `port`, `mounts`, `redirects`, `security`, `certificates`, `network`, `docker`, `dockerImage`, `dockerVolume`, `dockerDiskUsage`, `registry`, `sensitiveAction`, `patch`, `rollbacks`.
  - REST: `/api/connect` (remote VPS onboarding).
  - WS: `/listen-deployment`, `/drawer-logs`, `/docker-container-logs`, `/docker-container-terminal`, `/terminal`.
  - Build pipeline: Dockerfile, Docker image, Git URL/SSH, Compose, Nixpacks/Railpack/Buildpacks/Static, single-node Swarm service deploy, Traefik config sync.
- **Phase 1b — Git Providers, Push Webhooks & SMTP Email** *(melengkapi kebutuhan harian self-hosted Phase 1)*
  - Routers: `gitProvider`, `github`, `gitlab`, `bitbucket`, `gitea`, `azureDevops`, serta pengiriman email dasar (`notification` SMTP subset untuk org invite & reset password; fallback log aman jika SMTP belum dikonfigurasi).
  - REST: `/api/deploy/github`, `/api/providers/{github,gitlab,gitea}/*`.
  - **Phase 1 Gate:** bootstrap DB baru berhasil + attach ke DB `v0.32.0` aman rollback + deploy aplikasi nyata ke minimal 1 remote VPS + benchmark idle RSS < **40 MB** vs Dokploy Node.js.
- **Phase 2 — Managed Databases, Backups & Schedules**
  - Routers: `postgres`, `mysql`, `mariadb`, `mongo`, `redis`, `libsql` (Swarm services sesuai upstream), `backup`, `volumeBackups`, `destination`, `schedule`.
  - Cron runner (`dogploy-cron`) + S3-compatible upload/restore (client ringan agar ukuran binary & RAM tetap kecil).
- **Phase 3 — Previews, Full Notifications, DNS/Vault/Telemetry & Transfer**
  - Routers: `previewDeployment`, `notification` (Slack/Discord/Telegram/Gotify/Resend/dll. penuh), `dnsProvider`, `telemetryProvider`, `vaultProvider`, `projectExportImport`, `transfer`, `ownershipTransfer`.
  - REST: `/api/agent/metrics`.
- **Phase 4 — Cluster Multi-Node, AI, MCP, OAuth & Sandbox**
  - Routers: `cluster`, `swarm` (multi-node join/node management), `ai`, `mcp`, `sandbox`.
  - REST/WS: `/api/mcp`, `/api/openapi`, `@better-auth/oauth-provider`, `/sandbox-exec`.
  - Gate fungsi: 100% OSS self-hosted procedure hijau di parity matrix.
- **Phase 5 — Visual & Brand Style Refactor**
  - Refactor tema, palet warna, tipografi, ikon/logo, copy/branding `dogploy`, dan detail style di `web/` agar tampil berbeda dari Dokploy sambil mempertahankan seluruh flow, form, dan UX yang sudah lolos parity.

---

## 6. Yang Diserahkan ke Implementer (*Left to the Builder*)

- Pilihan crate SSH (`russh` vs `openssh`/`ssh2`), cron (`tokio-cron-scheduler` vs `cron` + loop), dan S3 (`rust-s3`/`object_store`/`aws-sdk-s3` — prioritaskan jejak memori kecil).
- Implementasi internal codec `superjson` (dengan fixture unit test dari output JS `superjson` asli).
- Pilihan allocator (`mimalloc`/`jemalloc` vs glibc) bila benchmark Phase 1 RSS mendekati batas 40 MB.
- Struktur logging (`tracing`), CI workflow, Dockerfile produksi, dan harness test (unit test + Postgres ephemeral + mocked/test SSH & Docker).

---

## 7. Keputusan Default yang Saya Ambil (*Builder Calls — Mohon Dicek Saat Review*)

1. **Dukungan DB ganda (Fresh + In-place):** `dogploy` mendukung **DB PostgreSQL baru/kosong** (via 231 migrasi SQL Drizzle) **dan** attach *in-place* ke DB Dokploy `v0.32.0` (single-writer, tanpa dual-write bersamaan, aman rollback).
2. **Pin commit:** mengacu pada `canary` HEAD `e4e60cf64ed7c7c4081783ca843e387a4854be1b` (`v0.32.0`); menolak startup jika schema drift tak dikenal.
3. **Target RAM & skala default:** idle RSS **< 40 MB** (di luar PostgreSQL, Docker Engine, Traefik), pool SQLx kecil (default min 2 / max 10), SSH lazy pool untuk ~5–50 VPS.
4. **Topologi eksekusi:** support native binary maupun container (mount Docker socket & `/etc/dokploy`); tool build & DB dump dijalankan di target/build host atau container ephemeral.
5. **Anti-SSRF ramah self-hosted:** blokir metadata cloud & loopback untuk callback URL tak tepercaya; izinkan RFC1918/LAN, Tailscale/WireGuard (`100.64.0.0/10`), dan Docker-network hostnames via config.
6. **Hardening secret legacy:** `HARDCODED_LEGACY_SECRET` hanya *decrypt-only*; instalasi baru wajib secret acak / `BETTER_AUTH_SECRET`.
7. **Urutan & penyembunyian UI:** Git providers (`github`/`gitlab`/`gitea`/`bitbucket`/`azureDevops`) + webhooks + SMTP ditarik ke **Phase 1b**; route Phase 2–4 disembunyikan lewat feature flag sampai siap; `@better-auth/oauth-provider` + `/api/openapi` masuk Phase 4 bersama `/api/mcp`.
8. **Pengecualian `stripe` & `/proprietary`:** 9 router `/proprietary` dan `stripe` dikecualikan penuh dari `dogploy` self-hosted.
