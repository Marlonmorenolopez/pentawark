# PentaWark — Deployment and Operations Guide

**Installation, configuration, execution, and troubleshooting**  
**Observed package version:** 5.0.0  
**Review date:** December 4, 2026  
**Basis:** `docker-compose.yml`, `Dockerfile.frontend`, `server/Dockerfile`, `.env.example`, `start.sh`, and `verify.sh` from the audited ZIP.

> This guide describes the Docker deployment included in the repository. The example configuration contains development values and must not be considered secure for an installation exposed to the Internet.

---

## 1. Deployment architecture

PentaWark is deployed through Docker Compose. The stack integrates the Next.js frontend, Flask API, Celery processes, Redis, analysis tools, and three vulnerable labs.

### 1.1 Defined services

| Service | Responsibility | Host port |
|---|---|---:|
| `frontend` | Next.js web interface | 3000 |
| `api` | Flask/Gunicorn API | 5000 |
| `celery-worker` | Asynchronous execution | Not published |
| `celery-beat` | Task scheduling | Not published |
| `redis` | Broker, cache, and storage | 127.0.0.1:6379 |
| `zap` | OWASP ZAP daemon | 8080 |
| `sqlmapapi` | Internal SQLMap API | 127.0.0.1:8775 |
| `juice-shop` | OWASP Juice Shop lab | 3001 |
| `dvwa` | DVWA lab | 3002 |
| `dvwa-db` | DVWA database | Not published |
| `webgoat` | WebGoat lab | 3003 |
| `msfrpcd` | Metasploit RPC | Not published |

### 1.2 Networks and volumes

Compose declares two bridge networks:

- `pentawark-net` — main application network.
- `lab-net` — network for labs and services that need to communicate with them.

Declared volumes:

`redis-data`, `scan-reports`, `dvwa-db-data`, `msf-data`, `nuclei-templates`, `dependency-check-data`, `juice-shop-data`, and `webgoat-data`.

Docker network segmentation does not replace the host computer's firewall rules. Ports published as `5000:5000`, `8080:8080`, and `3001:3000` may be accessible from other computers depending on the host network and firewall. Redis and SQLMap API are explicitly published on loopback (`127.0.0.1`).

---

## 2. Prerequisites

### 2.1 Docker Compose requirements

- Docker Engine or Docker Desktop running.
- Docker Compose v2 (`docker compose`; the older `docker-compose` executable is not the primary requirement).
- Git, if cloning the repository.
- Sufficient memory, storage, and CPU for multiple containers and scanners. Tool images and vulnerability databases can consume considerable disk space.

The project does not publish a single verified CPU/RAM requirement for all scans. Load depends on the number of concurrent jobs, selected intensity, and enabled tools. Start with low concurrency and monitor resources rather than assuming a universal minimum.

### 2.2 Windows

On Windows, Docker Desktop with virtualization/WSL 2 enabled is recommended. The Docker commands below can be run in PowerShell.

The `start.sh` and `verify.sh` scripts are Bash scripts. On Windows, WSL or Git Bash is required to run them. They are not native PowerShell scripts.

### 2.3 Local development without containers

For local frontend development, `package.json` declares Node.js `>=20`, pnpm `>=8`, and `pnpm@8.15.0` as the package manager. The backend requires Python and the dependencies listed in `server/requirements.txt`, in addition to Redis and any services required by the module being used. Docker deployment is the recommended reproducible path for the full stack.

---

## 3. Obtain the code

### Option A — Clone Git

```powershell
git clone https://github.com/Marlonmorenolopez/pentawark.git
cd pentawark
```

If you already have the local repository, enter its root folder (the one containing `docker-compose.yml` and `package.json`).

### Option B — Extract a ZIP

1. Extract the package into a working folder.
2. Open PowerShell at the project root.
3. Verify that `docker-compose.yml`, `.env.example`, `server/`, `app/`, `components/`, and `lib/` exist.

Do not run destructive Docker cleanup commands if you need to preserve data from other projects.

---

## 4. Prepare environment variables

### 4.1 Create `.env`

From PowerShell at the project root:

```powershell
Copy-Item .env.example .env
notepad .env
```

Do not share `.env`, include it in screenshots, or commit it to the repository. `.env.example` is a template; `.env` contains the effective values.

### 4.2 Critical variables to change

Do not start an instance accessible from other computers while retaining example passwords.

| Variable | Use | Recommendation |
|---|---|---|
| `SECRET_KEY` | Flask secret key | Generate a long random value; do not keep `dev-key-change-in-production`. |
| `API_TOKEN` | Authentication token for protected routes | Set a strong secret and review authentication on every route before exposing the service. |
| `REDIS_PASSWORD` | Redis password | Replace `changeme-redis-password`. |
| `ZAP_API_KEY` | Internal ZAP API access | Change the development key. |
| `SQLMAP_API_PASSWORD` | SQLMap API access | Change the example value. |
| `MSF_PASSWORD` | Metasploit RPC access | Change the example value. |
| `MYSQL_ROOT_PASSWORD` / `MYSQL_PASSWORD` | DVWA DB credentials | Change them if the lab will be on a shared network. |

Example for generating hexadecimal secrets with OpenSSL, if installed:

```bash
openssl rand -hex 32
```

Do not reuse the same key across services.

### 4.3 Optional API keys

These integrations may require keys from external providers:

- `VIRUSTOTAL_API_KEY`
- `ABUSEIPDB_API_KEY`
- `GOOGLE_SAFE_BROWSING_API_KEY`
- `NVD_API_KEY` (speeds up NVD synchronization/lookups used by Dependency-Check)

If left empty, the corresponding sources may be limited or unavailable; the rest of the stack may still start.

### 4.4 Code Security variables

- `CODE_SCAN_MAX_ZIP_MB`: ZIP limit; observed default: 50.
- `CODE_SCAN_VAULT_KEY`: Fernet key shared by the API and worker for temporary custody of cryptographic material. If key inspection is enabled, both instances must receive exactly the same key.
- `CODE_SCAN_VAULT_TTL`: lifetime of the temporary vault.
- `CODE_SCAN_ALLOW_PRIVATE_WITHOUT_TOKEN`: keep `false` except in an isolated environment with an approved exception.
- `CODE_SCAN_REVEAL_SECRETS`: the audited `.env.example` sets it to `true`. Change it to `false` as the normal operating policy; reveal complete secrets only when an authorized need and secure channel exist.

### 4.5 Target restrictions

The audited `docker-compose.yml` sets:

```dotenv
RESTRICT_TO_LAB_TARGETS=false
ALLOWED_LAB_TARGETS=juice-shop:3000,dvwa:80,webgoat:8080
```

With `RESTRICT_TO_LAB_TARGETS=false`, the backend does not restrict all scans exclusively to these labs. Before using an instance dedicated only to labs, set `RESTRICT_TO_LAB_TARGETS=true` for both API and worker and verify resolution/validation behavior with your authorized targets. Do not assume the default configuration is a closed sandbox.

### 4.6 Job configuration

- `JOB_BACKEND=auto`: attempts Celery and may fall back to threads.
- `JOB_BACKEND=celery`: forces Celery; an active `celery-worker` is required.
- `JOB_BACKEND=thread`: forces threads inside the backend process.
- `CELERY_WORKER_CONCURRENCY`: worker concurrency (example value: 2).
- `SCHEDULER_POLL_SECONDS`: scheduled-task polling interval.

---

## 5. Build and start the stack

### 5.1 Recommended full startup

To build and start the twelve services defined in Compose:

```powershell
docker compose up -d --build
```

This is the recommended method when Celery Worker and Celery Beat must also run.

### 5.2 Partial startup with `start.sh`

In Bash/WSL/Git Bash:

```bash
bash start.sh
```

The script checks Docker/Compose, creates `.env` from `.env.example` if it does not exist, builds the API and SQLMap API, builds the frontend, and starts Redis, ZAP, labs, Metasploit, API, and frontend.

**Important limitation:** the `start.sh` script in the snapshot does not explicitly run `celery-worker` or `celery-beat`. If you need Celery processing and scheduled tasks, start those services as well:

```powershell
docker compose up -d celery-worker celery-beat
```

Or use the full startup command `docker compose up -d --build`.

### 5.3 Check services

```powershell
docker compose ps
```

View backend logs:

```powershell
docker compose logs -f api
```

View frontend logs:

```powershell
docker compose logs -f frontend
```

View Celery logs:

```powershell
docker compose logs -f celery-worker
```

### 5.4 Local addresses

| Resource | URL |
|---|---|
| Frontend | http://localhost:3000 |
| Backend health | http://localhost:5000/api/health |
| OpenAPI specification | http://localhost:5000/api/openapi.yaml |
| OWASP ZAP API | http://localhost:8080 |
| Juice Shop | http://localhost:3001 |
| DVWA | http://localhost:3002 |
| WebGoat | http://localhost:3003 |

Redis (6379) and SQLMap API (8775) are published only on `127.0.0.1` according to the reviewed Compose file. Access to these services from another computer is not recommended.

---

## 6. Deployment verification

### 6.1 Quick verification in PowerShell

```powershell
Invoke-RestMethod http://localhost:5000/api/health
```

It should return a JSON object with backend status. The `storage` field may indicate `connected` if Redis responds or `fallback` if the backend is using alternative storage.

Check the frontend:

```powershell
try { (Invoke-WebRequest http://localhost:3000 -UseBasicParsing).StatusCode } catch { $_.Exception.Message }
```

Check the labs:

```powershell
3001,3002,3003 | ForEach-Object {
    $port = $_
    $result = Test-NetConnection -ComputerName localhost -Port $port -WarningAction SilentlyContinue
    [PSCustomObject]@{ Port = $port; TcpTestSucceeded = $result.TcpTestSucceeded }
} | Format-Table -AutoSize
```

### 6.2 `verify.sh` script

In Bash/WSL/Git Bash:

```bash
bash verify.sh
```

The script checks a subset of containers, endpoints, labs, tools inside the backend, and Redis. A successful `verify.sh` result does not replace functional testing of every module or a deployment security audit.

### 6.3 Check all services

```powershell
docker compose ps
```

Review whether `frontend`, `api`, `redis`, `zap`, labs, and `celery-worker` are in the expected states. Celery Beat does not have an active healthcheck in the reviewed definition; check its status and logs rather than expecting a `healthy` marker.

---

## 7. Day-to-day operations

### 7.1 Restart a service

```powershell
docker compose restart api
```

Replace `api` with `frontend`, `celery-worker`, `celery-beat`, or another defined service.

### 7.2 Rebuild after changes

```powershell
docker compose up -d --build
```

To rebuild only one service and its dependencies, use `docker compose up -d --build <service>` and check its logs.

### 7.3 Stop the platform

```powershell
docker compose down
```

This command stops and removes containers and networks created by Compose, but keeps named volumes.

### 7.4 Remove volumes

```powershell
docker compose down -v
```

> **WARNING:** `-v` removes the volumes declared by the project and may delete history, reports, lab data, databases, and persistent caches. Do not run it during source-code cleanup or without first backing up any required data.

---

## 8. Troubleshooting

### 8.1 The API does not start

```powershell
docker compose logs --tail 200 api
```

Check `SECRET_KEY`, the Redis connection, environment variables, and availability of ZAP/Metasploit. In production mode, the backend validates that `SECRET_KEY` does not retain development values.

### 8.2 The frontend shows API errors

```powershell
docker compose logs --tail 200 frontend
docker compose logs --tail 200 api
```

Check `BACKEND_URL` in the frontend container (in Compose it should point to the `api:5000` service), and verify that `api` is healthy.

### 8.3 Redis appears disconnected

```powershell
docker compose ps redis
docker compose logs --tail 100 redis
```

Check that `REDIS_PASSWORD` matches the Redis, API, and worker configuration. If Redis is unavailable, some storage may fall back to process memory and be lost on restart.

### 8.4 Celery does not process jobs

```powershell
docker compose ps celery-worker celery-beat
docker compose logs --tail 200 celery-worker
docker compose logs --tail 200 celery-beat
```

Check `JOB_BACKEND`, the Redis broker, the `fast`/`heavy` queues, `PYTHONPATH`, and shared variables between API and worker. For scheduled tasks, verify that Beat and Worker are active.

### 8.5 A scanner is unavailable

Review the `api` service logs, the executable's availability inside the container, and the tool timeout. Also check whether an API key is required. Do not interpret a `skipped`, `error`, or `unavailable` status as a clean result.

### 8.6 Code analysis rejects a ZIP

Verify that the file has a `.zip` extension, does not exceed `CODE_SCAN_MAX_ZIP_MB`, and that the total request size is within the Flask limit. Check the shared `scan-reports` volume when Celery is used.

### 8.7 A cryptographic key cannot be inspected

Check `CODE_SCAN_VAULT_KEY`, confirm that API and worker have exactly the same key, and review `CODE_SCAN_VAULT_TTL`, `API_TOKEN`, and `CODE_SCAN_ALLOW_PRIVATE_WITHOUT_TOKEN`. Do not disable privacy controls merely to remove an error without understanding the cause.

---

## 9. Deployment security

Before allowing access from other computers:

1. Change all example credentials and generate unique `SECRET_KEY` and `API_TOKEN` values.
2. Review all routes without authentication; setting `API_TOKEN` does not protect endpoints that do not use `require_token`.
3. Do not use `NEXT_PUBLIC_API_TOKEN` as a backend authentication secret; any public value can be inspected in the browser.
4. Decide and configure `RESTRICT_TO_LAB_TARGETS` according to the scope; the audited Compose file sets it to `false`.
5. Restrict ports `5000`, `8080`, and lab ports through a firewall or proxy. Keep Redis and SQLMap API on loopback.
6. Review `CODE_SCAN_REVEAL_SECRETS`; the audited `.env.example` uses `true`.
7. Restrict access to reports, history, backups, and volumes.
8. Do not scan assets outside a current written authorization.

**Production status:** the included configuration must not be considered hardened for public exposure. It requires a specific review of authentication, authorization, network security, secret management, and service publication.

---

## 10. Local frontend development

In an environment with Node.js 20 or later and pnpm 8 or later:

```powershell
pnpm install
pnpm dev
```

The app normally runs at `http://localhost:3000`. The frontend expects the backend to be reachable at the destination configured by the `/api/*` rewrite (`BACKEND_URL`, default `http://localhost:5000`).

Available validation commands:

```powershell
pnpm check:skills
pnpm type-check
pnpm build
```

The `lint` script declared in `package.json` uses `next lint`; verify its compatibility with Next.js 16 before including it in a mandatory pipeline.

---

## 11. Deployment checklist

- [ ] I am at the repository root and `docker-compose.yml` exists.
- [ ] Docker Engine and Compose v2 are running.
- [ ] `.env` exists and contains no example credentials.
- [ ] `SECRET_KEY` and `API_TOKEN` are random and private values.
- [ ] `CODE_SCAN_REVEAL_SECRETS` has been reviewed.
- [ ] `RESTRICT_TO_LAB_TARGETS` matches the authorized scope.
- [ ] Published ports have been reviewed and restricted.
- [ ] All twelve services have started when the full stack is required.
- [ ] API, frontend, Redis, and labs respond.
- [ ] Celery Worker and Beat are active if distributed/scheduled jobs are used.
- [ ] Storage has been checked and a backup policy defined.
- [ ] The operator has authorization for every target.

---

**End of guide.** For available routes, see `api.en.md`. For ethical controls and limitations, see `ETICA_Y_LEGALIDAD.en.md`.
