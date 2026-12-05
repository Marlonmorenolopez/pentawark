# PentaWark — REST API Reference

**API base:** `/api`  
**Backend:** Flask  
**Reference local port:** `5000`  
**Version reported by `/api/health` in the audited snapshot:** `5.0.0`  
**Review date:** December 4, 2026

> This reference was built by checking the routes declared in `server/app.py`. It does not replace each handler's validation schema or the OpenAPI specification. To determine accepted fields, also consult the endpoint code and `server/openapi.yaml`, which did not yet include every existing route in the audited snapshot.

---

## 1. Base URL and proxy

In a Docker deployment, the Flask API listens on the `api` service at port `5000`. The Next.js frontend defines a rewrite from `/api/:path*` to `BACKEND_URL`.

- Local frontend: `http://localhost:3000`
- Direct local API: `http://localhost:5000/api`
- Health URL: `http://localhost:5000/api/health`
- Published OpenAPI specification: `http://localhost:5000/api/openapi.yaml`

The external route can be accessed through the frontend proxy at `http://localhost:3000/api/...`.

---

## 2. Authentication

Routes using `require_token` accept the token through:

```http
X-API-Token: <API_TOKEN>
```

The code also allows the `api_token` query parameter, but this is not recommended because URL parameters may be recorded in browser history, proxies, logs, and analytics systems. Prefer the header.

**Important behavior:** the decorator requires the token only when the `API_TOKEN` environment variable has a value. If it is empty, the decorator allows the request without authentication. Do not assume that every route is protected merely because some functions use the decorator.

In the frontend, `NEXT_PUBLIC_API_TOKEN` cannot be considered secret: any `NEXT_PUBLIC_*` variable exposed to the browser can be inspected by the user. The security of an API accessible from untrusted networks must be enforced on the server and at the deployment layer.

---

## 3. Health and configuration endpoints

| Method | Route | Authentication in reviewed code | Description |
|---|---|---|---|
| GET | `/api/health` | No `require_token` | General status, version, storage backend, and ZAP configuration indicator. |
| GET | `/api/openapi.yaml` | No `require_token` | Returns `server/openapi.yaml`. |
| GET | `/api/config` | No `require_token` | Public configuration used by the frontend. |
| GET | `/api/metrics` | No `require_token` in the reviewed route | Metrics in Prometheus format. |

These routes must be assessed individually before exposing the backend. `health` and OpenAPI may intentionally be public in certain environments, but configuration and metrics require a review of the information they return.

---

## 4. Pentesting

| Method | Route | Authentication | Route-level limit | Description |
|---|---|---|---:|---|
| POST | `/api/scan` | `require_token` | 20/hour | Starts a scan and returns a job identifier. |
| GET | `/api/scan/<scan_id>/status` | `require_token` | Exempt from route-level limiter | Checks status and progress. |
| GET | `/api/scan/<scan_id>/findings` | `require_token` | 60/hour | Returns scan findings. |
| GET | `/api/scan/<scan_id>/report` | `require_token` | Exempt from route-level limiter | Downloads/generates the report. |
| DELETE | `/api/scan/<scan_id>` | `require_token` | No route-level limit declared | Deletes a scan. |
| GET | `/api/history` | `require_token` | No route-level limit declared | Retrieves general history. |
| GET | `/api/scan/<scan_id>/compare/<other_scan_id>` | `require_token` | No route-level limit declared | Compares two scans. |
| GET | `/api/timeline` | `require_token` | No route-level limit declared | Retrieves the timeline. |

### 4.1 Start a scan

`POST /api/scan` requires a JSON body containing `target`. The code also accepts `options` as an object. For compatibility, if `tools` or `intensity` is provided at the root level and is not present in `options`, the handler copies it into `options`.

Minimal structure example:

```json
{
  "target": "https://authorized-target.example",
  "options": {
    "tools": {},
    "intensity": "normal"
  }
}
```

The example shows the general payload structure; the names and values accepted inside `options` depend on the validators and the frontend of the installed version. Do not use a real target without authorization.

Acceptance response: the endpoint returns a `jobId`/identifier used to query progress. The job may run through Celery or threads depending on `JOB_BACKEND` and broker availability.

### 4.2 Check status and report

- `GET /api/scan/<scan_id>/status`: returns the job status.
- `GET /api/scan/<scan_id>/findings`: returns normalized findings.
- `GET /api/scan/<scan_id>/report?format=html`: the report generator supports `html`, `json`, `pdf`, and `csv` formats.
- `DELETE /api/scan/<scan_id>`: deletes the scan record according to the implemented workflow.

---

## 5. Findings and remediation

| Method | Route | Authentication | Limit | Description |
|---|---|---|---:|---|
| POST | `/api/findings/<finding_id>/status` | `require_token` | 60/hour | Updates a finding's status. |
| POST | `/api/findings/<finding_id>/verify` | `require_token` | 30/hour | Records a verification with evidence and result. |

The backend uses statuses such as `pending`, `in_remediation`, `fixed_pending_verification`, `verified`, and `reopened`. Transition validation and request-body fields should be checked in `server/remediation.py`, `server/remediation_store.py`, and the corresponding handler. Do not mark a finding as verified without a new check and evidence.

---

## 6. Digital Footprint

| Method | Route | Authentication | Limit | Description |
|---|---|---|---:|---|
| POST | `/api/footprint` | `require_token` | 20/hour | Runs Digital Footprint sources and returns a synchronous response. |

General body:

```json
{
  "target": "example.com",
  "options": {
    "tools": ["virustotal", "crtsh"],
    "target_validation": {
      "check_dns": true,
      "check_reachability": true
    }
  }
}
```

The handler accepts a list or an object for tool selection. If no selection is sent, the orchestrator may run all seven sources. The consolidated response includes each source's results; some sources may be limited because of a missing API key or the provider itself.

---

## 7. Individual Skill execution

| Method | Route | Authentication | Limit | Description |
|---|---|---|---:|---|
| POST | `/api/skills/<skill_id>/run` | `require_token` | 20/hour | Starts individual execution if the Skill has a registered runner. |
| GET | `/api/skills/<skill_id>/status/<job_id>` | `require_token` | Exempt from route-level limiter | Checks the individual execution status. |

The `POST` body accepts:

```json
{
  "subject": "authorized-target-or-input",
  "options": {},
  "dependencies": {}
}
```

The backend validates `subject`, `options`, and `dependencies` against the Skill schema. If the Skill is not listed as available in `server/skill_execution_registry.py`, the endpoint returns `404`.

The individual-execution registry in the audited snapshot contains these 15 Skills:

`nmap`, `wappalyzer`, `patator`, `ffuf`, `nuclei`, `gobuster`, `metasploit`, `searchsploit`, `zap`, `sqlmap`, `injection_scanner`, `zap-spider`, `testssl`, `jwt-tool`, and `graphql-cop`.

The frontend catalog contains 33 records, but not all of them run through this generic route: Digital Footprint, OSINT, and Code Security have their own workflows/endpoints.

---

## 8. Code Security

| Method | Route | Authentication | Limit | Description |
|---|---|---|---:|---|
| POST | `/api/code-scan` | `require_token` | 10/hour | Starts code, repository, or image analysis. |
| GET | `/api/code-scan/<scan_id>/status` | `require_token` | Exempt from route-level limiter | Checks job status and results. |
| GET | `/api/code-scan/history` | `require_token` | No route-level limit declared | Retrieves Code Security history. |
| POST | `/api/code-scan/<scan_id>/crypto/<item_id>/inspect` | `require_token` + additional private-access gate | 60/hour | Inspects vaulted cryptographic material. |
| POST | `/api/code-scan/<scan_id>/crypto/export` | `require_token` + additional private-access gate | 20/hour | Exports the permitted inspection report. |

### 8.1 Accepted sources

The endpoint accepts one of the following alternatives:

- `multipart/form-data` with a `file` field whose filename ends in `.zip`.
- JSON with `repo_url`.
- JSON with `image_ref`.

The observed default for `CODE_SCAN_MAX_ZIP_MB` is 50 MB. The effective limit can be changed through environment configuration.

Repository example:

```json
{
  "repo_url": "https://github.com/organization/authorized-repository"
}
```

Image example:

```json
{
  "image_ref": "registry/image:tag"
}
```

Image analysis runs Trivy; the ZIP/repository workflow runs the seven analyzers documented in the technical guide.

---

## 9. OSINT

| Method | Route | Authentication | Limit | Required field |
|---|---|---|---:|---|
| POST | `/api/osint/email-breach` | `require_token` | 20/hour | `email` |
| POST | `/api/osint/username-search` | `require_token` | 20/hour | `username` |
| POST | `/api/osint/username-deep` | `require_token` | 5/hour | `username` |
| GET | `/api/osint/username-deep/<scan_id>/status` | `require_token` | Exempt from route-level limiter | — |
| POST | `/api/osint/domain-harvest` | `require_token` | 10/hour | `domain` |
| GET | `/api/osint/domain-harvest/<scan_id>/status` | `require_token` | Exempt from route-level limiter | — |
| GET | `/api/osint/history` | `require_token` | No route-level limit declared | — |

The email and simple username-search handlers return immediate results and may indicate `cache: hit` or `cache: miss`. Deep search and theHarvester return a `jobId` for status lookup.

---

## 10. Scheduling, dashboard, and notifications

| Method | Route | Authentication | Description |
|---|---|---|---|
| POST | `/api/schedules` | `require_token` | Creates a schedule. |
| GET | `/api/schedules` | `require_token` | Lists schedules. |
| GET | `/api/schedules/<schedule_id>` | `require_token` | Retrieves a schedule. |
| POST | `/api/schedules/<schedule_id>/pause` | `require_token` | Pauses a schedule. |
| POST | `/api/schedules/<schedule_id>/resume` | `require_token` | Resumes a schedule. |
| DELETE | `/api/schedules/<schedule_id>` | `require_token` | Deletes a schedule. |
| GET | `/api/dashboard/stats` | `require_token` | Dashboard statistics. |
| GET | `/api/settings/notifications` | `require_token` | Retrieves notification settings. |
| POST | `/api/settings/notifications` | `require_token` | Updates notification settings. |

Scheduled tasks depend on Celery Beat and Celery Worker when the Celery backend is used. Exact schedule and notification schemas should be checked in their handlers and against the running version.

---

## 11. Lab control

| Method | Route | Authentication in reviewed code | Description |
|---|---|---|---|
| GET | `/api/lab/status` | No `require_token` | Checks lab status. |
| POST | `/api/lab/<lab_id>/start` | No `require_token` | Requests lab startup. |
| POST | `/api/lab/<lab_id>/stop` | No `require_token` | Requests lab shutdown. |

These routes were marked as not using `require_token` in the analyzed snapshot. Before allowing access from untrusted networks, add appropriate authorization controls and review the impact of allowing a user to start/stop containers.

---

## 12. Authentication and rate-limit summary

The following summary reflects decorators found directly on the routes. A global Flask-Limiter limit may also exist; “no route-level limit declared” must not be interpreted as unlimited in every context.

| Observed route-level limit | Main routes |
|---|---|
| 20/hour | `/api/scan`, `/api/footprint`, `/api/skills/<id>/run`, `/api/osint/email-breach`, `/api/osint/username-search` |
| 10/hour | `/api/code-scan`, `/api/osint/domain-harvest` |
| 5/hour | `/api/osint/username-deep` |
| 60/hour | Findings, cryptographic-material inspection |
| 30/hour | Finding verification |
| 20/hour | Cryptographic inspection report export |
| Exempt from route-level limiter | Some status, report, health, OpenAPI, and lab endpoints |

**Security finding:** health, OpenAPI, config, lab status/control, and metrics routes do not show `require_token` in the snapshot. The default configuration also leaves `API_TOKEN` empty. Review the security section in `ETICA_Y_LEGALIDAD.en.md` before exposing the API.

---

## 13. Responses and errors

Endpoints return JSON for API operations, except report downloads and the OpenAPI specification. Backend-used status codes include:

| Code | Typical meaning |
|---:|---|
| 200 | Lookup or action completed. |
| 400 | Invalid JSON, format, or input fields. |
| 401 | Missing/incorrect token when the route requires one. |
| 403 | Target not allowed by current validation. |
| 404 | Job, resource, or Skill not found/not available. |
| 413 | ZIP upload exceeds the maximum size. |
| 500 | Unhandled internal error. |

The exact error structure may vary by endpoint and language; the backend uses localized messages in selected handlers.

---

## 14. OpenAPI and contract maintenance

The source specification is in `server/openapi.yaml` and is published through `GET /api/openapi.yaml`. In the reviewed snapshot:

- It declares OpenAPI `3.0.3`.
- Its `info.version` is `5.1.0`.
- The package and `/api/health` report `5.0.0`.
- `next.config.mjs` exposes `NEXT_PUBLIC_APP_VERSION=3.0.0`.
- The YAML does not document the full set of routes found in Flask.

Therefore, `server/openapi.yaml` must be retained, completed, and aligned with the official version selected by the team. Do not delete the backend specification or recreate another copy in the repository root.

---

## 15. Internal references

- `server/app.py`: routes and request validation.
- `server/openapi.yaml`: published OpenAPI schema.
- `server/skill_execution_registry.py`: Skills with individual execution.
- `server/skill_executor.py`: individual execution validation and dispatch.
- `server/modules/`: module logic.
- `server/utils/reporter.py`: report generation.
- `lib/api-client.ts`: HTTP client used by the frontend.

**End of API reference.** Update this guide whenever routes, authentication, limits, input fields, or responses change.
