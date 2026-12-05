# PentaWark — Complete Technical Documentation

**Modular cybersecurity platform for authorized penetration testing, OSINT, digital footprint analysis, and code security**  
**Declared package version:** 5.0.0  
**Documentation review date:** December 4, 2026  
**Review basis:** source code and configuration included in the PentaWark ZIP received for this audit. The local repository copy may contain later changes.

> **Accuracy note:** This document describes what could be verified in the reviewed code and configuration. It does not present a control as implemented when it is only proposed. Tool, service, and route counts must be checked again whenever a new repository version is integrated.

---

## Contents

1. Overview
2. Solution architecture
3. Repository structure
4. Functional modules
5. Skills catalog and integration
6. Pentesting workflow
7. Digital Footprint
8. OSINT
9. Code security analysis
10. Findings, remediation, scoring, and reports
11. API and component communication
12. Docker infrastructure
13. Configuration and environment variables
14. Security, known limitations, and pending decisions
15. Tests, development commands, and maintenance
16. Project evolution conventions

---

## 1. Overview

PentaWark is a modular platform that brings security assessment capabilities together through a web interface and a service-based backend. Its functional scope includes:

- **Pentesting:** reconnaissance, enumeration, and analysis of applications and services within an authorized scope.
- **Digital Footprint:** queries to external reputation, exposure, and digital-surface sources.
- **OSINT:** searches for public information associated with email addresses, usernames, and domains.
- **Code Security:** static analysis, detection of secrets, vulnerable dependencies, backdoors, and cryptographic material.
- **Labs:** deliberately vulnerable services for controlled practice.
- **History, comparison, scheduling, and reports:** result lookup, job tracking, scan comparison, and report generation.

The platform integrates a Next.js/React frontend, a Flask/Python backend, asynchronous execution, Redis, Celery, and security tools deployed or installed inside containers.

### 1.1 Scope of this documentation

This document explains the architecture and the contracts between components. It does not replace:

- The deployment guide (`GUIA_DESPLIEGUE_PentaWark.en.md`).
- The endpoint reference (`api.en.md`).
- The guide for registering and integrating Skills (`adding-a-skill.en.md`).
- The responsible-use rules (`ETICA_Y_LEGALIDAD.en.md`).

### 1.2 Declared versions and observed discrepancies

The reviewed snapshot contains the following values:

| Source | Observed value |
|---|---:|
| `package.json` | `5.0.0` |
| `/api/health` response | `5.0.0` |
| `server/openapi.yaml` (`info.version`) | `5.1.0` |
| `next.config.mjs` (`NEXT_PUBLIC_APP_VERSION`) | `3.0.0` |

These values are not aligned. The package version and health endpoint match, but OpenAPI and the frontend's public variable show different values. They should be normalized as a maintenance task; this document does not change the code or decide the release version.

---

## 2. Solution architecture

### 2.1 Logical view

The solution can be understood as four blocks:

1. **Presentation:** Next.js pages, React components, navigation, internationalization, and result visualization.
2. **API and orchestration:** Flask validates requests, coordinates modules, creates jobs, normalizes results, and publishes statuses.
3. **Execution and persistence:** Celery/threads execute tasks; Redis stores statuses and supports queues/cache; Docker volumes preserve selected files and databases.
4. **External engines and labs:** scanners, intelligence sources, and vulnerable applications communicate with the backend through the container network or external services.

```text
Browser
   │
   ▼
Next.js / React frontend (port 3000)
   │  /api/* proxy configured in next.config.mjs
   ▼
Flask backend (port 5000)
   ├── Pentesting
   ├── Digital Footprint
   ├── OSINT
   ├── Code Security
   ├── History / remediation / reports
   │
   ├── Redis (state, cache, and broker)
   ├── Celery Worker / Celery Beat
   └── Docker tools and labs
```

The diagram is conceptual: not every operation follows the same execution pattern. Pentesting, Code Security, and some OSINT tasks run as jobs with an identifier and status lookup; Digital Footprint has a synchronous endpoint that returns the result when processing finishes.

### 2.2 Frontend

The frontend is built with:

- Next.js 16 (`^16.2.9` declared in `package.json`).
- React and React DOM 19 (`^19.2.7`).
- TypeScript (`^5.4.0`).
- Tailwind CSS 3 (`^3.4.17`).
- `next-intl` for internationalization.
- UI components based on Radix UI and custom components.
- `recharts`, `framer-motion`, and Lucide React for visualization, animation, and icons.

The main navigation includes pages for Pentesting, Digital Footprint, OSINT, code analysis, labs, history, scheduling, settings, dashboard, and documentation.

### 2.3 Backend

The backend is built with Flask and Python. Its responsibilities include:

- Exposing routes under the `/api` prefix.
- Validating inputs and targets.
- Coordinating the orchestrators for each module.
- Running background jobs.
- Querying Redis and storing statuses/results.
- Registering and verifying findings.
- Generating HTML, JSON, PDF, and CSV reports.
- Sending email or webhook notifications when configured.

### 2.4 Asynchronous execution

`server/job_executor.py` manages job dispatch. The `JOB_BACKEND=auto` value attempts to use Celery when the broker is available and can fall back to threads (`threading`) when it is not. The `celery` and `thread` modes are also supported.

- **Celery Worker:** executes analysis tasks in the `fast` and `heavy` queues.
- **Celery Beat:** schedules periodic checks for scheduled scans; it does not run scanners by itself.
- **Redis:** acts as the Celery broker/configuration service and as an application data store.

For distributed execution to work correctly, the API and worker must share the configuration, keys, and volumes required by the tasks.

---

## 3. Repository structure

The following tree summarizes folders and files whose structural responsibilities were verified in the audited snapshot. It is intentionally selective: it does not list every internal file and excludes temporary folders, backups, local artifacts, and academic material.

```text
pentawark/
├── app/                              # Next.js App Router frontend
│   ├── api/                          # Auxiliary frontend API routes
│   ├── code-scan/                    # Code analysis interface
│   ├── dashboard/                    # Dashboard
│   ├── docs/                         # Documentation viewer
│   ├── footprint/                    # Digital Footprint
│   ├── history/                      # History and related views
│   ├── lab/                          # Labs
│   ├── osint/                        # OSINT
│   ├── scanner/                      # Pentesting
│   ├── schedules/                    # Scan scheduling
│   └── settings/                     # Settings and notifications
│
├── components/                       # React components
│   ├── code-scan/
│   ├── cyber/
│   ├── footprint/
│   ├── results/intel/
│   └── ui/
│
├── i18n/                             # next-intl configuration
├── lib/                              # Shared frontend logic and state
│   ├── api-client.ts
│   ├── footprint-context.tsx
│   ├── nav-config.tsx
│   ├── scan-context.tsx
│   ├── scan-extractors.ts
│   ├── skills.ts
│   ├── tool-docs.ts
│   ├── validators.ts
│   └── utils.ts
│
├── messages/                         # ES/EN translations
├── public/
│   └── docs/                         # Published Markdown documentation
├── scripts/
│   └── check-skills.mjs
│
├── server/                           # Flask/Python backend
│   ├── modules/
│   │   ├── pentesting/
│   │   ├── huella_digital/
│   │   ├── osint/
│   │   ├── code_security/
│   │   └── common/
│   ├── tests/
│   ├── utils/
│   ├── app.py
│   ├── celery_app.py
│   ├── comparison.py
│   ├── findings.py
│   ├── job_executor.py
│   ├── notifications.py
│   ├── openapi.yaml
│   ├── remediation.py
│   ├── remediation_store.py
│   ├── scheduler.py
│   ├── skill_execution_registry.py
│   ├── skill_executor.py
│   ├── tasks.py
│   └── requirements.txt
│
├── .env.example
├── docker-compose.yml
├── Dockerfile.frontend
├── package.json
├── pnpm-lock.yaml
├── next.config.mjs
├── start.sh
└── verify.sh
```

> This tree was checked against the ZIP and the changes confirmed by the user: the root-level `openapi.yaml`, the `Documentacion/` folder, and the PNG files removed during cleanup are excluded. The only retained OpenAPI specification is `server/openapi.yaml`.

### 3.1 Backend separation

| Directory | Responsibility |
|---|---|
| `server/modules/pentesting/` | Tools and orchestration for web security testing. |
| `server/modules/huella_digital/` | Reputation, certificate, exposure, and digital-surface sources. |
| `server/modules/osint/` | Public searches for users, email addresses, and domains. |
| `server/modules/code_security/` | Secrets, SAST, dependencies, backdoors, images, and cryptographic material. |
| `server/modules/common/` | Shared components, such as the circuit breaker. |
| `server/utils/` | Scoring, reports, and backend internationalization. |
| `server/tests/` | Automated backend tests. |

### 3.2 Independent frontend state

- `lib/scan-context.tsx` manages the state of the Pentesting workflow.
- `lib/footprint-context.tsx` manages the Digital Footprint state.
- `lib/scan-extractors.ts` adapts backend responses to the data displayed by the modules.

Do not assume that adding a Skill to the catalog automatically connects it to an endpoint or the pipeline. The catalog, extractors, and executors are different layers.

---

## 4. Functional modules

### 4.1 Pentesting

The Pentesting module runs an analysis workflow against an authorized target. Its orchestrator is located at `server/modules/pentesting/orchestrator.py` and coordinates specialized tools.

Capabilities present in the code:

- Web technology identification with Wappalyzer.
- Port and service reconnaissance with Nmap.
- Authentication testing with Patator.
- Metasploit auxiliary modules.
- Fuzzing and enumeration with ffuf and Gobuster.
- Dynamic analysis with OWASP ZAP, including spider and active scan.
- Template-based detection with Nuclei.
- Injection testing with Injection Scanner and fallback to SQLMap when the custom scanner is unavailable.
- Correlation of technologies, ports, and vulnerabilities with Searchsploit.
- Optional OAST through Interactsh.

### 4.2 Digital Footprint

Digital Footprint is independent from the Pentesting state. Its main entry point is `POST /api/footprint`; the backend runs the enabled sources and returns a synchronous response.

The `HuellaDigitalOrchestrator` coordinates seven sources in parallel:

1. VirusTotal.
2. AbuseIPDB.
3. Shodan.
4. crt.sh.
5. testssl.sh.
6. dnstwist.
7. Google Safe Browsing.

Each source may have availability constraints based on API keys, connectivity, provider limits, or the nature of the target. A missing API key must not be interpreted as a vulnerability or a successful check: the result may indicate that the source is unavailable or ran with limitations.

### 4.3 OSINT

The OSINT module contains four Skills in the catalog:

- **XposedOrNot / breach check:** a lookup associated with an email address.
- **Username Search:** searches for usernames on public platforms; the code documents concurrent execution and caching.
- **Sherlock:** performs an in-depth username search; it runs as a job with status polling.
- **theHarvester:** collects emails, hosts, and addresses associated with a domain.

The main routes are under `/api/osint/`. Some analyses return immediately; Sherlock and theHarvester use asynchronous jobs.

### 4.4 Code Security

The Code Security module accepts three source types:

- A `.zip` file uploaded through `multipart/form-data` in the `file` field.
- A Git repository specified through `repo_url`.
- A container image reference through `image_ref`.

The ZIP limit is controlled by `CODE_SCAN_MAX_ZIP_MB` (50 MB in the reviewed configuration). For ZIP files and repositories, the files are prepared and seven analyzers run, with a maximum of three in parallel:

1. Gitleaks — secret detection.
2. TruffleHog — secret detection and verification.
3. Backdoor Scanner — heuristic search for backdoors/webshells.
4. Semgrep — static application security testing (SAST).
5. Trivy — dependency and component vulnerabilities.
6. OWASP Dependency-Check — dependency analysis.
7. CryptoKeyScanner — inspection of cryptographic material found in code.

When the source is a container image, the workflow runs Trivy against the image; it does not run all seven source-code analyzers.

Cryptographic-material inspection uses a temporary encrypted vault that requires `CODE_SCAN_VAULT_KEY`, shared by the API and worker. Its TTL is configured through `CODE_SCAN_VAULT_TTL`. Private inspection has an additional security gate in the backend.

### 4.5 Labs

The `docker-compose.yml` file defines three deliberately vulnerable practice applications:

| Lab | Docker service | Host port |
|---|---|---:|
| OWASP Juice Shop | `juice-shop` | 3001 |
| DVWA | `dvwa` | 3002 |
| WebGoat | `webgoat` | 3003 |

The labs are training targets. Their existence does not authorize testing other systems and does not turn every target into a lab environment.

---

## 5. Skills catalog and integration

### 5.1 Frontend catalog

In the reviewed snapshot, `lib/skills.ts` contains **33 records**, all with `status: "available"`, classified as follows:

| Category | Count | Registered Skills |
|---|---:|---|
| Pentesting | 16 | Wappalyzer, Nmap, Gobuster, ffuf, OWASP ZAP, ZAP Spider, testssl.sh, Nuclei, graphql-cop, Injection Scanner, Interactsh, Patator, jwt_tool, SQLMap, Metasploit, Searchsploit. |
| OSINT | 4 | Username Search, Sherlock, theHarvester, XposedOrNot. |
| Digital Footprint | 7 | crt.sh, dnstwist, Shodan, VirusTotal, AbuseIPDB, Google Safe Browsing, testssl.sh. |
| Code Security | 6 | Gitleaks, TruffleHog, Semgrep, Backdoor Scanner, Dependency-Check, Trivy. |
| **Total** | **33** | All appear as `available` in the audited catalog. The total counts catalog records, not 33 generic executors. |

The header comment in `lib/skills.ts` still says “29 current” in the analyzed snapshot. The array contains 33 records; that code comment should be corrected to avoid further inconsistencies.

### 5.2 Catalog versus individual execution

The visual catalog `lib/skills.ts` is different from `server/skill_execution_registry.py`.

The individual-execution registry contains 15 entries: `nmap`, `wappalyzer`, `patator`, `ffuf`, `nuclei`, `gobuster`, `metasploit`, `searchsploit`, `zap`, `sqlmap`, `injection_scanner`, `zap-spider`, `testssl`, `jwt-tool`, and `graphql-cop`.

This does not mean that the other Skills are unimplemented: Digital Footprint, OSINT, and Code Security have their own workflows or endpoints. It means that not all Skills run through the generic `POST /api/skills/<skill_id>/run` route.

### 5.3 Source of truth for each layer

| File | Responsibility |
|---|---|
| `lib/skills.ts` | Metadata: ID, name, category, subgroup, status, icon, documentation, and target types. |
| `lib/nav-config.tsx` | Categories, subgroups, routes, and navigation organization. |
| `messages/es.json` and `messages/en.json` | Translated text keyed by Skill ID. |
| `lib/scan-extractors.ts` | Mapping between actual backend results and the visual model. |
| `lib/tool-docs.ts` | Documentation used by the interface. |
| `components/tool-icons.tsx` | Optional custom SVG logos. |
| `server/skill_execution_registry.py` | Schemas and mapping between Skill ID and individual execution method. |
| `server/skill_executor.py` | Validation and execution of Skills registered for individual execution. |

---

## 6. Pentesting workflow

### 6.1 Main sequence

The comment and implementation of `run_scan()` describe eleven main phases. ZAP exposes two progress steps (Spider and active scan), and OAST is optional; therefore, the interface may show more progress labels than numbered phases.

| Order | Phase | Function |
|---:|---|---|
| 1 | Wappalyzer | Identifies web technologies. |
| 2 | Nmap | Discovers ports and services. |
| 3 | Patator | Runs configured authentication tests. |
| 4 | Metasploit | Runs scanner auxiliary modules according to its implementation. |
| 5 | ffuf | Fuzzes paths and endpoints. |
| 6 | Gobuster | Enumerates directories/resources. |
| 7 | ZAP Full Scan | Includes Spider and active scan. |
| 8 | Nuclei | Runs detection templates. |
| 9 | Injection Scanner / SQLMap | Runs injection tests; SQLMap is the fallback when the custom scanner is unavailable. |
| 10 | Searchsploit | Correlates technologies, ports, and findings with Exploit-DB references. |
| 11 | Scoring | Normalizes and calculates the security result. |

**OAST/Interactsh** is optional and must not be counted as a mandatory phase of every scan. The code associates it with blind-injection tests and it may generate interactions with an external service. It must be enabled deliberately and with authorization.

### 6.2 Lab sessions

The workflow attempts to obtain cookies or session tokens for known labs and may pass session information to tools that need it. Behavior depends on the target and lab type; do not assume automatic login works with every application.

### 6.3 Results and statuses

The backend persists step updates and result fields while a job is running. Individual statuses distinguish at least execution, completion, and error. The frontend consumer interprets this data through `lib/scan-extractors.ts`.

---

## 7. Digital Footprint

Digital Footprint is an independent functional module. The interface uses `FootprintProvider`/`footprint-context.tsx` and its own API instead of reusing the Pentesting context.

### 7.1 Workflow

1. The frontend sends the target and validation/source options.
2. `POST /api/footprint` validates the input and, where applicable, DNS resolution and connectivity.
3. `HuellaDigitalOrchestrator` runs the selected sources in parallel.
4. The backend returns the consolidated result in the same request.
5. The frontend transforms the data to display each source's status and the detected exposure.

### 7.2 Sources and dependencies

| Source | Observed external configuration |
|---|---|
| VirusTotal | `VIRUSTOTAL_API_KEY` |
| AbuseIPDB | `ABUSEIPDB_API_KEY` |
| Shodan | The reviewed wrapper does not require an API-key variable in the observed constructor. |
| crt.sh | Public certificate lookup. |
| testssl.sh | TLS/SSL assessment tool. |
| dnstwist | Domain-variant generation and checking. |
| Google Safe Browsing | `GOOGLE_SAFE_BROWSING_API_KEY` |

External providers may receive data about the queried target. Review their terms, privacy policies, and limits before using the module with sensitive information.

---

## 8. OSINT

### 8.1 Available operations

| Operation | Route | Observed execution type |
|---|---|---|
| Email breach lookup | `POST /api/osint/email-breach` | Immediate response with cache. |
| Username search | `POST /api/osint/username-search` | Immediate response with cache. |
| Deep search (Sherlock) | `POST /api/osint/username-deep` | Asynchronous job; status is queried under `/status/<scan_id>`. |
| Domain harvesting (theHarvester) | `POST /api/osint/domain-harvest` | Asynchronous job; status is queried under `/status/<scan_id>`. |
| OSINT history | `GET /api/osint/history` | Authenticated lookup. |

### 8.2 Cache

Cache time-to-live is controlled by `OSINT_CACHE_TTL_SECONDS`. The example file sets it to 3600 seconds. Caching reduces repeated queries but does not replace retention, privacy, or authorization controls.

### 8.3 Limitations

OSINT results may be incomplete, outdated, or associated with namesakes. The presence of an account, email address, or data point in a public source does not by itself establish a person's identity or authorize action against them.

---

## 9. Code security analysis

### 9.1 Supported sources

- Source-code ZIP file.
- Git repository URL validated by the backend.
- Container image reference.

The ZIP upload limit is configured through `CODE_SCAN_MAX_ZIP_MB`; the observed default is 50 MB. The application also sets a request-size limit with additional allowance for multipart overhead.

### 9.2 Analyzers

The `CodeScanOrchestrator` runs seven analyzers with parallelism limited to three workers. Each tool reports its own status, duration, and error. A tool failure should not automatically cancel the others.

| Analyzer | Review type |
|---|---|
| Gitleaks | Exposed secrets and credentials. |
| TruffleHog | Secrets and associated verification. |
| Backdoor Scanner | Heuristic patterns for backdoors/webshells. |
| Semgrep | Static application security testing (SAST). |
| Trivy | Components, dependencies, and images. |
| Dependency-Check | Dependencies and known vulnerabilities. |
| CryptoKeyScanner | Cryptographic material detected in code. |

For `image_ref`, the endpoint indicates that Trivy runs against the image; the full source-file analyzer set is not executed.

### 9.3 Cryptographic-material inspection

Key inspection uses `CODE_SCAN_VAULT_KEY` and `CODE_SCAN_VAULT_TTL`. The API and worker must share the same key for the distributed workflow to work. This functionality is separate from general detection; if the required configuration is missing, inspection may be disabled even when other analyzers work.

Secrets found in reports, tickets, or screenshots must not be published without an authorized reason and a secure handling channel. The `CODE_SCAN_REVEAL_SECRETS` variable controls whether full secrets are exposed; the audited snapshot's `.env.example` contains `true`, so it must be reviewed before starting the environment.

---

## 10. Findings, remediation, scoring, and reports

### 10.1 Normalization

`server/findings.py` centralizes normalization and deduplication of findings from different modules. This allows results to be consolidated into a common representation for display, prioritization, and reporting.

### 10.2 Remediation lifecycle

The backend includes operations to change finding statuses and register verification checks. The code uses statuses such as:

- `pending`
- `in_remediation`
- `fixed_pending_verification`
- `verified`
- `reopened`

Verification must be evidence-based; changing a label is not proof that a vulnerability is gone. The corresponding operations are in `server/remediation.py`, `server/remediation_store.py`, and the findings routes.

### 10.3 Scoring

`server/utils/scoring.py` calculates a score and classification based on normalized findings and weighting rules. The score is an internal prioritization mechanism: it is not a certification, formal audit, guarantee that no vulnerabilities exist, or universal risk measure.

### 10.4 Reports

`server/utils/reporter.py` supports the following formats:

- HTML
- JSON
- PDF
- CSV

A report may include target data, technologies, ports, findings, and a summary. Files are generated in the configured reports directory and are persisted in the `scan-reports` volume in the observed Docker deployment.

---

## 11. API and component communication

### 11.1 Frontend/backend communication

`next.config.mjs` declares a rewrite from `/api/:path*` to `BACKEND_URL`, whose default value is `http://localhost:5000`. In Docker Compose, the frontend uses `http://api:5000` for the internal backend.

### 11.2 Authentication

The `require_token` decorator reads `API_TOKEN`. If the variable has a value, it accepts the token through the `X-API-Token` header or the `api_token` parameter. If `API_TOKEN` is empty, the decorator does not require authentication and allows the request through. This behavior is explicit in the code and is a risk for any exposed service.

A `NEXT_PUBLIC_*` value must not be used as a secret: variables with this prefix are embedded in code accessible to the browser. The backend token must not be considered secret from a user who loads the frontend.

### 11.3 OpenAPI specification

The retained specification is at `server/openapi.yaml` and is published through `GET /api/openapi.yaml`. The file uses OpenAPI 3.0.3, but the backend route inventory is broader than the resources documented in that specification. `api.en.md` provides the observed operational inventory; the YAML should be completed and aligned as a separate task.

---

## 12. Docker infrastructure

### 12.1 Services

The reviewed `docker-compose.yml` defines twelve services:

| Service | Function | Published host port |
|---|---|---:|
| `frontend` | Next.js application | 3000 |
| `api` | Flask/Gunicorn backend | 5000 |
| `celery-worker` | Asynchronous processing | Not published |
| `celery-beat` | Task scheduling | Not published |
| `redis` | Broker, cache, and data | 127.0.0.1:6379 |
| `zap` | OWASP ZAP daemon | 8080 |
| `sqlmapapi` | SQLMap API | 127.0.0.1:8775 |
| `juice-shop` | OWASP Juice Shop lab | 3001 |
| `dvwa` | DVWA lab | 3002 |
| `dvwa-db` | DVWA database | Not published |
| `webgoat` | WebGoat lab | 3003 |
| `msfrpcd` | Metasploit RPC service | Not published |

Ports published as `3000:3000`, `5000:5000`, `8080:8080`, and the lab ports are normally bound to host interfaces according to Docker behavior. Redis and SQLMap API are explicitly restricted to `127.0.0.1` in their port mappings.

### 12.2 Networks

- `pentawark-net`: bridge network for the frontend, API, Redis, and related internal services.
- `lab-net`: separate bridge network for labs and components that need to reach them.

The subnets defined in the reviewed Compose file are `172.20.0.0/16` and `172.21.0.0/16`, respectively. Network segmentation helps separate traffic but does not replace host firewalls, authentication, or published-port review.

### 12.3 Volumes

The Compose file declares `redis-data`, `scan-reports`, `dvwa-db-data`, `msf-data`, `nuclei-templates`, `dependency-check-data`, `juice-shop-data`, and `webgoat-data`.

`docker compose down` stops and removes the project's containers/networks without requesting volume deletion. `docker compose down -v` also removes declared volumes and may delete persistent data; use it only after an explicit decision and a backup.

### 12.4 Exposure warning

In the observed Compose file, API, ZAP, and lab ports are published without an explicit `127.0.0.1` binding. Before using the stack on a shared network, restrict exposure through a firewall, binding changes, or an authenticated proxy. Do not assume that Docker makes services inaccessible from other computers.

---

## 13. Configuration and environment variables

The reference template is `.env.example`. Copy it to `.env` in the project root and keep it out of version control.

| Variable | Purpose |
|---|---|
| `SECRET_KEY` | Flask key for cryptographic/session functions. It must be random and private. |
| `API_TOKEN` | Token required by routes using `require_token`; an empty value means the decorator does not authenticate. |
| `REDIS_PASSWORD` | Redis password. |
| `ZAP_API_KEY` | ZAP API key. |
| `SQLMAP_API_PASSWORD` | SQLMap API password. |
| `MSF_PASSWORD` | Metasploit RPC password. |
| `VIRUSTOTAL_API_KEY` | VirusTotal access. |
| `ABUSEIPDB_API_KEY` | AbuseIPDB access. |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Google Safe Browsing access. |
| `NVD_API_KEY` | Speeds up NVD queries/synchronization for Dependency-Check. |
| `JOB_BACKEND` | `auto`, `celery`, or `thread`. |
| `CELERY_WORKER_CONCURRENCY` | Worker concurrency. |
| `SCHEDULER_POLL_SECONDS` | Scheduler polling interval. |
| `OSINT_CACHE_TTL_SECONDS` | OSINT cache TTL. |
| `CODE_SCAN_MAX_ZIP_MB` | Maximum ZIP size. |
| `CODE_SCAN_VAULT_KEY` | API/worker shared key for encrypted cryptographic-material custody. |
| `CODE_SCAN_VAULT_TTL` | Custody lifetime. |
| `CODE_SCAN_ALLOW_PRIVATE_WITHOUT_TOKEN` | Access exception for private key inspection; it should remain `false` except in an isolated, controlled lab. |
| `CODE_SCAN_REVEAL_SECRETS` | Controls whether full secrets are revealed in results/reports. The audited `.env.example` sets it to `true`; review and change it to `false` before using real data. |
| `RESTRICT_TO_LAB_TARGETS` | Restricts targets to labs when set to `true`; the audited Compose file sets it to `false`. |
| `ALLOWED_LAB_TARGETS` | Lab targets recognized by the backend. |
| `SMTP_*`, `NOTIFY_EMAIL_TO` | Optional email configuration. |
| `WEBHOOK_URL` and related variables | Optional webhook notifications. |

Tool-specific timeout variables also exist. Their values are defined in `.env.example`, `docker-compose.yml`, and the backend; consult the current configuration files before assuming a uniform timeout.

---

## 14. Security, known limitations, and pending decisions

This section is deliberately explicit: documenting a risk is preferable to hiding it behind a general claim that the system is “secure.”

### 14.1 Observed controls

- The backend uses a `require_token` decorator on many routes.
- Rate limits are implemented on analysis endpoints.
- Redis and SQLMap API are published on `127.0.0.1` on the host.
- The Docker backend adds security options, specific network capabilities, and `no-new-privileges`.
- The frontend declares headers such as `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `Permissions-Policy`.
- The report generator sanitizes HTML for inserted data.
- Circuit breakers exist for certain integrations and tools.

### 14.2 Risks and discrepancies that must not be hidden

1. **Conditional authentication:** `.env.example` leaves `API_TOKEN` empty. In that case, `require_token` does not require a token. In addition, `/api/health`, `/api/openapi.yaml`, `/api/config`, lab control routes, and `/api/metrics` do not apply `require_token` in the reviewed snapshot.
2. **Public frontend token:** Compose passes `API_TOKEN` to `NEXT_PUBLIC_API_TOKEN`. `NEXT_PUBLIC_*` values are accessible on the client and cannot be the only security barrier for an exposed API.
3. **Targets are not restricted by default:** Compose sets `RESTRICT_TO_LAB_TARGETS=false`. The reviewed validation accepts external targets and private addresses; it blocks loopback and specific patterns. The default deployment must not be described as “lab-only.”
4. **Published ports:** API, ZAP, and lab ports are published without an explicit loopback binding in the reviewed Compose file.
5. **Example values:** `.env.example` includes development passwords and keys. Replace them with random secrets before sharing the network or hosting the service.
6. **Secret exposure:** `CODE_SCAN_REVEAL_SECRETS=true` appears in the snapshot's `.env.example`. `false` is recommended as the operational policy, except for controlled inspection with a justified need.
7. **CSP:** the content security policy includes `unsafe-inline` and `unsafe-eval` in `script-src`, and `unsafe-inline` in `style-src`. It must not be described as a strict CSP without nonces/hashes.
8. **Fallback persistence:** if Redis is unavailable, some storage may fall back to process memory; that memory does not provide durable persistence across restarts.
9. **Incomplete/version-mismatched OpenAPI:** the YAML does not reflect all backend routes and shows a version different from `package.json` and `/api/health`.
10. **Frontend public version:** `NEXT_PUBLIC_APP_VERSION` is set to `3.0.0` although the package/backend report `5.0.0`.

### 14.3 Recommended condition for non-local deployments

PentaWark must not be published to the Internet or a shared network while relying only on example values. A deployment security review is required first and must at least address server-side authentication, secret exposure, target scope, lab access, and published ports. The recommendations in this paragraph are hardening tasks, not controls claimed to be already implemented.

---

## 15. Tests, development commands, and maintenance

### 15.1 Frontend

Declared requirements:

- Node.js `>=20`.
- pnpm `>=8`.
- Declared `packageManager`: `pnpm@8.15.0`.

Commands available in `package.json`:

```bash
pnpm install
pnpm dev
pnpm type-check
pnpm check:skills
pnpm build
pnpm start
pnpm format:check
```

`lint` is defined as `next lint` in the snapshot's `package.json`. Since the declared Next.js version is 16, verify that command with the actual installation before treating it as a guaranteed validation step.

### 15.2 Backend

Python dependencies are declared in `server/requirements.txt`. The repository includes tests under `server/tests/`. The way to run them may depend on the environment and container dependencies; verify the exact command available in the current configuration before using it as a release criterion.

### 15.3 Root scripts

- `start.sh`: checks Docker and Compose, creates `.env` from `.env.example` if missing, builds the API/SQLMap API and frontend, and starts Redis, ZAP, labs, Metasploit, API, and frontend. **It does not explicitly start `celery-worker` or `celery-beat`.**
- `verify.sh`: Bash script to check containers, endpoints, labs, selected tools, and Redis. It requires a Bash-compatible environment and Docker Compose.
- To start all services defined in Compose, use `docker compose up -d --build` and verify with `docker compose ps`.

---

## 16. Project evolution conventions

1. Keep Pentesting, Digital Footprint, OSINT, and Code Security responsibilities independent.
2. Do not merge the Pentesting and Digital Footprint state contexts.
3. Separate the visual catalog, result contract, and execution capability.
4. Do not mark a Skill as available without a real integration in its module.
5. Document endpoints according to implemented routes, not only according to the frontend design.
6. Update this documentation when `docker-compose.yml`, `server/app.py`, orchestrators, or `lib/skills.ts` change.
7. Clearly record what is implemented, what is configurable, and what remains pending.

---

**End of document.** For installation and operations, see `GUIA_DESPLIEGUE_PentaWark.en.md`. For endpoints, see `api.en.md`.
