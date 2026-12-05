# PentaWark — Guide to Adding and Integrating a Skill

**Registration, translations, navigation, backend integration, and validation**  
**Review date:** December 4, 2026  
**Primary sources:** `lib/skills.ts`, `lib/nav-config.tsx`, `lib/scan-extractors.ts`, `lib/tool-docs.ts`, `server/skill_execution_registry.py`, and `server/skill_executor.py`.

---

## 1. Objective and fundamental distinction

In PentaWark, two activities must be distinguished:

- **Cataloging a Skill:** registering its identity and metadata so the interface can describe and organize it.
- **Integrating a Skill:** implementing real execution, making it callable by the backend, defining its result contract, and presenting the result correctly in the frontend.

Adding an entry to the catalog does not implement a tool, create an endpoint, or guarantee that the backend can execute it.

### 1.1 Catalog statuses

The `SkillStatus` type in `lib/skills.ts` includes:

- `available`: the capability is integrated into the corresponding functional workflow.
- `planned`: it is cataloged as a future capability and must not be presented as executable.

A Skill must not be marked `available` until it has a real implementation and reasonable tests. In the code, the catalog helpers filter planned Skills so they do not appear as available functionality.

---

## 2. Current catalog status

In the reviewed snapshot, `lib/skills.ts` contains 33 entries, all with `status: "available"`:

| Category | Count | Skills |
|---|---:|---|
| Pentesting | 16 | Wappalyzer, Nmap, Gobuster, ffuf, ZAP, ZAP Spider, testssl.sh, Nuclei, graphql-cop, Injection Scanner, Interactsh, Patator, jwt_tool, SQLMap, Metasploit, Searchsploit. |
| OSINT | 4 | Username Search, Sherlock, theHarvester, XposedOrNot. |
| Digital Footprint | 7 | crt.sh, dnstwist, Shodan, VirusTotal, AbuseIPDB, Google Safe Browsing, testssl.sh. |
| Code Security | 6 | Gitleaks, TruffleHog, Semgrep, Backdoor Scanner, Dependency-Check, Trivy. |
| **Total** | **33** | Frontend catalog records. |

The file's top comment says “29 current,” but the Skills array contains 33 entries. Update that comment when modifying the catalog so the code does not retain an incorrect historical count.

### 2.1 Catalog and individual execution are not the same

`lib/skills.ts` is the frontend catalog. `server/skill_execution_registry.py` is the registry that enables the generic individual-execution route.

In the reviewed snapshot, the backend registry contains 15 Skills that can be executed individually:

`nmap`, `wappalyzer`, `patator`, `ffuf`, `nuclei`, `gobuster`, `metasploit`, `searchsploit`, `zap`, `sqlmap`, `injection_scanner`, `zap-spider`, `testssl`, `jwt-tool`, and `graphql-cop`.

The other capabilities must not be marked “unimplemented” merely because they do not appear there: Digital Footprint, OSINT, and Code Security have their own orchestrators or endpoints. Classification must reflect the actual workflow used by each module.

---

## 3. Registration architecture

```text
lib/skills.ts
  Catalog: ID, name, category, subgroup, status, icon, and metadata.
       │
       ├── lib/nav-config.tsx
       │     Categories, subgroups, routes, and navigation order.
       │
       ├── messages/es.json + messages/en.json
       │     Text translated by ID.
       │
       ├── lib/tool-docs.ts
       │     Documentation model for Skills.
       │
       ├── lib/scan-extractors.ts
       │     Adapts actual backend results for the UI.
       │
       └── components/tool-icons.tsx
             Optional SVG logos.

server/skill_execution_registry.py
  Independent backend registry for individual execution.
       │
       └── server/skill_executor.py
             Validates input and resolves runner_attr in the orchestrator.
```

The main relationship between the catalog and execution is the Skill `id`. The frontend and backend do not directly import each other's registries; they coordinate through the identifier and HTTP/result contracts.

---

## 4. Entry structure

Illustrative example of a planned Skill:

```ts
{
  id: "amass",
  name: "Amass",
  category: "osint",
  subgroup: "dominios",
  status: "planned",
  icon: Globe2,
}
```

Rules:

- `id`: unique, kebab-case, and stable. Use it for i18n keys, extractors, and internal links.
- `name`: the product/tool's proper name; do not translate it.
- `category`: one of `pentesting`, `osint`, `huella-digital`, or `code-security`.
- `subgroup`: must match an actual group defined in `lib/nav-config.tsx`.
- `status`: use `planned` while no functional integration exists; use `available` only after integration.
- `icon`: fallback Lucide icon.
- `svgIconKey`: optional; it must exist in `components/tool-icons.tsx`.
- `docs`: optional; include it only when usage and external documentation have been verified.
- `targetSupport`: declare only input types supported by the actual form.

Do not invent usage commands, official documentation, target types, or capabilities to fill fields.

---

## 5. Translations (i18n)

Text is stored in `messages/es.json` and `messages/en.json`, under `skills.<id>`.

Example:

```json
{
  "skills": {
    "amass": {
      "short": "Short tool description.",
      "description": "Functional description in the corresponding language.",
      "features": [
        "Confirmed capability 1",
        "Confirmed capability 2"
      ]
    }
  }
}
```

Observed convention:

- `short`: short text required for available Skills.
- `description`: longer description when the Skill has a documentation block.
- `features`: list of features associated with actual documentation.
- Maintain key parity and the same number of features in Spanish and English.
- The ID is the shared key; do not create alternative numeric namespaces.

---

## 6. Files to modify by integration type

| Skill type | Required changes |
|---|---|
| Planned, without backend | Entry in `lib/skills.ts` with `status: "planned"`; no documentation or executable button. |
| Pentesting integrated into Web Scan | Catalog, translations, pipeline contract, `lib/scan-extractors.ts`, selectors/form, and pipeline states; backend/orchestrator and tests. |
| Individually executable Pentesting Skill | The applicable changes above, plus an entry in `server/skill_execution_registry.py`, a real orchestrator method, input schema, and `skill_executor` tests. |
| Digital Footprint source | Catalog, translations, `FOOTPRINT_KEYS`/model in `lib/scan-extractors.ts`, backend module, `threat_intel` result key, and the corresponding results panel. |
| OSINT function | Catalog, translations, actual backend endpoint/workflow, module page or component, state/cache where applicable, and tests. |
| Code Security | Catalog, translations, Code Security orchestrator, output contract, results component, and tests. |
| Optional custom logo | Component and entry in `components/tool-icons.tsx`, plus `svgIconKey` in the registry. |
| New subgroup | Entry in `lib/nav-config.tsx` and its ES/EN labels in `messages`. |

---

## 7. Recommended procedure

### Step 1 — Determine whether it is a new tool or an existing capability

Before coding, check whether the functionality already exists under another name or module. Avoid duplicating scanners, endpoints, results, or dependencies.

### Step 2 — Define the functional contract

Specify:

- Category and purpose.
- Input type: domain, IP, URL, username, email, repository, ZIP, image, or another actually supported type.
- Required and optional parameters.
- External dependencies, API keys, and limits.
- Execution time and timeout behavior.
- Result and error structure.
- Whether execution is synchronous, asynchronous, or individual through Skill Executor.
- How the target and authorization will be validated.

### Step 3 — Implement the backend

Implement the wrapper/scanner and connect it to the responsible orchestrator. Handle errors and timeouts in isolation so that results from other tools are not lost. Do not mark a result as clean if the scanner could not run.

If it is a Skill for the generic runner:

1. Define its `SkillInputSchema` in `server/skill_execution_registry.py`.
2. Map `skill_id` to the orchestrator's actual method through `runner_attr`.
3. Verify that the method is available on the orchestrator instance passed to the executor.
4. Do not add tool-specific conditionals inside the executor if a declarative schema can resolve the difference.
5. Validate `subject`, `options`, and `dependencies`.

The `subject_kwarg` field maps the primary input to the method's actual parameter name, avoiding the assumption that every runner receives the target as its first positional argument.

### Step 4 — Adapt the results

Update `lib/scan-extractors.ts` or the module's own adapter. Field names must match the backend's actual response. Do not generate sample findings as if they were real results.

### Step 5 — Register the Skill

Add the entry to `lib/skills.ts`. Use `status: "available"` only when the integration works through the application's actual workflow. If it is only approved for future development, use `planned`.

### Step 6 — Add translations

Include the required keys in `messages/es.json` and `messages/en.json`. Keep the same structure in both languages.

### Step 7 — Document usage and provenance

Include `docs` in the registry only when a usage command and official URL have been confirmed. Document limits, permissions, side effects, and API keys.

### Step 8 — Integrate the UI

Verify navigation, search, counts, forms, statuses, results, errors, accessibility, and behavior on small screens.

### Step 9 — Add tests

At a minimum:

- Input schema validation.
- Successful path with a controlled fixture or mock.
- Scanner timeout/error.
- Response when a dependency or API key is unavailable.
- Result contract consumed by the frontend.
- Target authorization/validation when the Skill contacts external systems.
- Isolation: one tool's failure must not bring down the rest of the module.

### Step 10 — Validate the repository

From the root directory:

```bash
pnpm check:skills
pnpm type-check
pnpm build
```

Backend tests must run with the environment/dependencies from `server/requirements.txt` and the services required by each test. Do not declare a Skill available only because the frontend compiles.

---

## 8. What `scripts/check-skills.mjs` validates

The catalog script checks aspects such as:

- Unique IDs and kebab-case format.
- `planned` status without executable-use documentation.
- Subgroup existence in navigation.
- Navigation labels in ES and EN.
- Existence of `svgIconKey` when declared.
- Required translations in both languages.
- Structure parity and equal number of `features` elements.
- Mapping between Pentesting/Digital Footprint Skills and their extractors.

Run:

```bash
pnpm check:skills
```

The catalog check does not replace backend tests, HTTP tests, dynamic analysis, or manual workflow validation.

---

## 9. Integration mistakes to avoid

- Marking a Skill `available` without real execution.
- Assuming that all available Skills have a runner at `/api/skills/<id>/run`.
- Duplicating the same tool under different IDs without functional justification.
- Inventing commands, official documentation, or result fields.
- Changing a backend result without updating the extractor and tests.
- Leaving translations different or incomplete between Spanish and English.
- Adding a Pentesting tool without reflecting its step and selector in the actual workflow when applicable.
- Adding a Digital Footprint source without updating the result model and panel.
- Hiding `error`, `timeout`, or `skipped` statuses as if they were clean results.
- Sending external targets without validating authorization and scope.

---

## 10. Example: registering a future Skill

The following example only catalogs Amass for future evaluation; it does not implement execution:

```ts
{
  id: "amass",
  name: "Amass",
  category: "osint",
  subgroup: "dominios",
  status: "planned",
  icon: Globe2,
}
```

Do not add a button that appears to execute Amass or present simulated results as real. Once backend integration exists, define input, output, errors, tests, translations, and UI workflow; only then change its status to `available`.

---

**End of guide.** For the general architecture, see `DOCUMENTACION_TECNICA_COMPLETA.en.md`; for HTTP contracts, see `api.en.md`.
