# Sphere Deployment & Production Operations Guide (Render + Vercel)

This document provides a production runbook for deploying the **Sphere DevSecOps Engine** on **Render** (Backend API & Scanners) and **Vercel** (Frontend SPA).

---

## 1. Architecture & Design Rationale

### Why SQLite on Persistent Disk + Single Worker?
- **Hermetic State & Zero External Latency**: Sphere uses SQLite mounted on a Render persistent SSD disk (`/var/data/secureflow.db`). This avoids provisioning external database instances, removes connection pool latency, and guarantees persistence across restarts.
- **Strict Single-Worker Requirement (`--workers 1`)**: Uvicorn is explicitly configured to run with a single worker process:
  1. Real-time in-memory scan progress indicators and status stores (`_scan_status_store`) are synchronized across requests.
  2. Cancellation tokens (`VerificationCancelToken`) and in-memory background verification tasks require a shared event loop.
  3. Single-worker execution prevents concurrent write locks or database busy contention on SQLite while maintaining high throughput for asynchronous I/O.
- **Root-Owned Mount Permissions (`entrypoint.sh` + `gosu`)**: Render mounts persistent disks as `root` (UID 0). Sphere's container entrypoint starts as root, ensures `/var/data` and upload directories exist and are chowned to `sphereuser:sphereuser` (UID 10001), and then drops privileges via `gosu sphereuser` before launching Uvicorn.
- **Disk Topology**:
  - `/var/data` (Persistent Disk, 10 GB): Hosts the SQLite database (`/var/data/secureflow.db`) and retained scan ZIP uploads (`/var/data/uploads`). Survives all container redeployments and restarts.
  - `/app/temp_clones` (Ephemeral Container Storage): Used for shallow git clones and static analysis AST parsing. Cleaned up immediately after scan completion/failure and wiped on container restarts.

### Sizing & Pricing Tier Requirements
- **Render Instance**: Requires **Standard** ($25/month, 1 CPU, 2 GB RAM) for reliable production operations.
  > [!IMPORTANT]
  > Render **does not support persistent disks on the Free tier**. The **Starter** plan ($7/month) provides only 512 MB RAM, which is insufficient for Semgrep AST tree construction and git clone operations (which require 400 MB to 750 MB of memory and will trigger kernel out-of-memory `SIGKILL`). The **Standard** plan (2 GB RAM) is required to attach the 10 GB persistent disk and safely run scans.
- **Vercel Frontend**: Fully supported on the Vercel **Hobby** (Free) tier.
- **Concurrency Guard**: A global concurrency semaphore (`MAX_CONCURRENT_SCANS=2`) limits simultaneous scan pipelines, preventing memory spikes.

---

## 2. Environment Variables Specification

### Render Backend Service

| Variable | Description | Default | Required in Production? |
| :--- | :--- | :--- | :--- |
| `ENVIRONMENT` | Target runtime environment (`production` or `development`) | `development` | **Yes** (Set to `production`) |
| `JWT_SECRET_KEY` | Cryptographically random secret key (minimum 32 characters) | None | **Yes** (`sync: false`, user supplies) |
| `ALLOWED_ORIGINS` | Comma-separated list of allowed CORS client origins (no wildcards) | `http://localhost:5173` | **Yes** (`sync: false`, e.g. `https://sphere-security.vercel.app`) |
| `MAX_CONCURRENT_SCANS` | Global semaphore limit for simultaneous scan pipelines | `2` | No (Recommended: `2`) |
| `DATABASE_PATH` | Path to persistent SQLite database file | `/var/data/secureflow.db` | No (Auto-detected if `/var/data` exists) |
| `DATA_DIR` | Base directory for persistent disk data | `/var/data` | No |
| `GROQ_API_KEY` | API Key for Groq Llama-3 LLM (Auto-fix planning & Chat) | None | Optional (`sync: false`) |
| `GEMINI_API_KEY` | API Key for Google Gemini 1.5 Pro/Flash | None | Optional (`sync: false`) |
| `MAX_USER_ZIPS` | Maximum retained ZIP scans per registered user | `5` | No |
| `MAX_REPO_SIZE_BYTES` | Maximum uncompressed clone size permitted | `104857600` (100 MB) | No |
| `MAX_UPLOAD_SIZE_BYTES`| Maximum uploaded ZIP payload size | `26214400` (25 MB) | No |
| `CLIENT_IP_HEADER` | Header supplying client IP (`xff-rightmost`, `true-client-ip`, `cf-connecting-ip`) | `xff-rightmost` | No |
| `DEBUG_CLIENT_IP` | Enable debug logging of resolved client IP and header source (`1` or `0`) | `0` (off) | No |

### Vercel Frontend Service

| Variable | Description | Example Value |
| :--- | :--- | :--- |
| `VITE_API_URL` | Base URL of deployed Render backend service | `https://sphere-backend.onrender.com` |

---

## 3. GitHub Personal Access Token (PAT) Required Scopes

When publishing verified automated fixes and monitoring CI statuses via Sphere, users supply a GitHub Personal Access Token. This token is held **strictly in React component memory (`useState`)** and is never persisted to `localStorage`, `sessionStorage`, cookies, or backend databases.

The PAT must be granted the following minimal scopes:
- **`Contents` (Read and write)**: Required to inspect target branch blob SHAs and commit verified code/manifest fixes via the Git Data API.
- **`Pull requests` (Read and write)**: Required to open draft pull requests and mutate non-breaking PRs to "Ready for Review".
- **`Workflows` (Read and write)**: Required if applying remediations to `.github/workflows/*.yml` files (GitHub blocks modifying workflow files without this scope).
- **`Checks` (Read-only)**: Required to poll GitHub Actions check-runs and commit status suites for CI feedback.

---

## 4. Step-by-Step Render Deployment (Backend)

### Step 4.1: Connect Repository to Render
1. Log in to [Render Dashboard](https://dashboard.render.com).
2. Click **New +** > **Blueprint**.
3. Select your repository (`Sphere`).
4. Render will detect `render.yaml` in the root directory.

### Step 4.2: Verify Web Service Configuration
If deploying manually:
- **Service Type**: Web Service
- **Runtime**: Docker (`Dockerfile`, Docker Context: `backend`)
- **Instance Type**: Standard (1 CPU, 2 GB RAM)
- **Health Check Path**: `/health`
- **Start Command**: Handled via Dockerfile CMD (Docker services do not require startCommand)
- **Disk**: Name `sphere-data`, Mount Path `/var/data`, Size `10 GB`.

### Step 4.3: Set Environment Variables
```bash
ENVIRONMENT=production
JWT_SECRET_KEY=<generate via: openssl rand -hex 32>
ALLOWED_ORIGINS=https://<your-vercel-domain>.vercel.app
MAX_CONCURRENT_SCANS=2
DATABASE_PATH=/var/data/secureflow.db
DATA_DIR=/var/data
GROQ_API_KEY=<your-groq-api-key>
```

---

## 5. Step-by-Step Vercel Deployment (Frontend)

1. Log in to [Vercel Dashboard](https://vercel.com) and import the `Sphere` repository.
2. Set **Root Directory** to `frontend`.
3. Set **Framework Preset** to `Vite`.
4. Set Environment Variable:
   ```bash
   VITE_API_URL=https://sphere-backend.onrender.com
   ```
5. Click **Deploy**. Vercel will build assets using `vite build` and configure SPA client-side routing via `frontend/vercel.json`.

---

## 6. SQLite Automated Backups

Because SQLite runs on a persistent disk, regular online backups protect against volume failure or corruption.

### Performing an Online Backup (Zero-Locking)
Sphere provides a native Python backup script (`scripts/backup_db.py`) utilizing Python's `sqlite3.backup()` API, which performs non-blocking, zero-locking page replication:
```bash
# Inside the container or via Render SSH:
python scripts/backup_db.py /var/data/secureflow.db /var/data/backup_$(date +%F).db
```
Alternatively, SQLite CLI is installed in the container:
```bash
sqlite3 /var/data/secureflow.db ".backup /var/data/backup_$(date +%F).db"
```

### Automated Nightly Backup Cron
Add a lightweight scheduled job or cron script to upload the snapshot to offsite cloud storage (e.g. AWS S3, Cloudflare R2, or Google Cloud Storage):
```bash
#!/bin/bash
BACKUP_FILE="/tmp/sphere_backup_$(date +%Y%m%d_%H%M%S).db"
python scripts/backup_db.py /var/data/secureflow.db "$BACKUP_FILE"
# Sync to S3 or R2
# aws s3 cp "$BACKUP_FILE" s3://your-sphere-backups/
rm -f "$BACKUP_FILE"
```

---

## 7. Redeployment Behavior & Rollback Plan

### Redeployment Downtime Expectations
> [!NOTE]
> Because Render persistent disks are mounted as a single-attach block device (ReadWriteOnce), Render **cannot run blue/green zero-downtime container swaps** while a disk is attached. During redeployments, Render stops the previous container before attaching the disk to the new container. This results in a **brief deployment gap (~15–30 seconds)**.
>
> The Sphere frontend handles this gracefully: if a user has the application open during a deployment, the dashboard displays a non-disruptive alert banner indicating that the backend is reconnecting.

### Rollback on Render (Backend)
1. Go to the **Deploys** tab of the `sphere-backend` service.
2. Select the previous stable deployment.
3. Click **Rollback to this deploy**.
4. Render stops the container, reattaches the `/var/data` disk, and starts the previous image.

### Rollback on Vercel (Frontend)
1. Navigate to the **Deployments** tab in Vercel.
2. Find the previous stable deployment.
3. Click **...** > **Promote to Production** (routes instantly in < 5 seconds).

### Database Schema Compatibility
All migrations in `app/database.py` are guarded using `PRAGMA table_info` checks (`ALTER TABLE scans ADD COLUMN ...`). Schema extensions are strictly backwards-compatible, ensuring rollbacks do not cause query failures on older revisions.

---

## 8. Post-Deployment Client IP Verification

To verify that reverse proxy headers are correctly handled and client spoofing cannot manipulate rate-limiting buckets:

1. Obtain your workstation's actual public egress IP:
   ```bash
   MY_IP=$(curl -s https://ifconfig.me)
   echo "Real public egress IP: $MY_IP"
   ```
2. Enable `DEBUG_CLIENT_IP=1` in Render service environment variables.
3. Send a test probe request injecting faked/spoofed `X-Forwarded-For` and `True-Client-IP` headers:
   ```bash
   curl -X POST https://sphere-backend.onrender.com/api/auth/login \
     -H "Content-Type: application/json" \
     -H "X-Forwarded-For: 10.0.0.1, 172.16.0.2, 198.51.100.25" \
     -H "True-Client-IP: 203.0.113.88" \
     -d '{"username":"probe","password":"wrong_password"}'
   ```
4. Inspect Render runtime application logs:
   ```text
   INFO: Client IP resolved: <MY_IP> via X-Forwarded-For
   ```
   **Verification Check**:
   - The resolved IP must match `$MY_IP` (appended on the right by Render's edge proxy).
   - The resolved IP must **NOT** be `10.0.0.1` (the client's spoofed leftmost header) or `203.0.113.88` (the unverified client-supplied True-Client-IP).
   - This proves that edge-set headers are distinguished from client-supplied values.
5. Set `DEBUG_CLIENT_IP=0` (or unset) once verification is complete to minimize production log volume.

