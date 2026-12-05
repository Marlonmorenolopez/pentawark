# PentaWark — Ethics, Legal Compliance, and Responsible Use

**Authorization framework, data protection, and operational boundaries**  
**Primary reference jurisdiction:** Colombia  
**Documentation review date:** December 4, 2026  
**Technical basis:** source code and configuration from the PentaWark ZIP reviewed for this audit.

> **Important notice:** This document provides general guidance for the responsible use of a technical tool. It is not legal advice, a legal opinion, authorization to assess a system, or a substitute for review by a lawyer or data protection officer. Legality depends on the facts, scope, authorization, information processed, and applicable jurisdiction.

---

## 1. Purpose and principles

PentaWark integrates penetration testing, OSINT, Digital Footprint, and code security capabilities. These capabilities may generate traffic to external systems, query third-party providers, collect public information, or process sensitive data. Therefore, their use requires ethical, technical, and organizational controls.

The minimum principles are:

1. **Prior authorization:** do not assess an asset without valid permission from its owner or an authorized representative.
2. **Defined scope:** document the domains, IP addresses, applications, repositories, test accounts, time windows, and permitted techniques.
3. **Proportionality:** use the least intrusive level that can answer the security question.
4. **Least privilege:** use test accounts and limited permissions; avoid real credentials whenever possible.
5. **Non-disruption:** suspend the assessment if degradation, interruption, data loss, or unexpected impact occurs.
6. **Confidentiality:** protect findings, credentials, personal data, and reports.
7. **Traceability:** retain authorization, parameters, dates, operator, results, and remediation actions.
8. **Responsible disclosure:** notify the responsible party through an agreed channel and allow reasonable time for correction.
9. **Legitimate purpose:** use the platform for defense, training, authorized research, and security improvement.

---

## 2. Authorization and scope rules

Before starting any analysis, there must be an authorization that identifies at least:

- The organization or person granting authorization and their authority to do so.
- The responsible operator and contact information.
- The systems, domains, IP addresses, applications, repositories, or accounts included.
- Assets expressly excluded.
- Permitted and prohibited techniques.
- Dates and time windows.
- Concurrency, volume, and request-rate limits.
- Conditions for authentication tests, injection tests, fuzzing, and active analysis.
- Handling of data, evidence, reports, and credentials.
- Stop procedure and emergency contact.
- Information retention and deletion conditions.

Authorization for a domain does not automatically authorize testing of providers, CDNs, SaaS services, shared infrastructure, third-party networks, or connected systems. Confirm that the authorizing party has the right to permit testing of each asset.

### 2.1 Activities requiring additional express approval

- Brute-force testing or password validation.
- Active scanning and exploitation tests, even when auxiliary modules are used.
- Tests that may modify records or data.
- Queries to external services that transmit identifiers, domains, IP addresses, email addresses, or hashes.
- Analysis of private repositories, private images, or files containing secrets.
- Tests against production or third-party services.

---

## 3. Colombian legal references

The following laws are relevant references when assessing the Colombian context. Their specific application depends on the facts, the role of each party, the type of data, and the regulations in force.

### 3.1 Law 1273 of 2009 — computer crimes

Law 1273 of 2009 added provisions to the Colombian Criminal Code concerning the protection of information and data and conduct affecting information systems. Matters regulated include abusive access to a computer system, unlawful obstruction of a computer system or network, data interception, and other defined offenses.

The existence of an auditing tool does not remove the need for authorization or make access to another party's system legitimate.

Official text: [Law 1273 of 2009 — Functional Public Service Normative Repository](https://www1.funcionpublica.gov.co/eva/gestornormativo/norma.php?i=34492).

### 3.2 Law 1581 of 2012 — personal data protection

Law 1581 of 2012 establishes the general framework for personal data protection in Colombia. When PentaWark or its operator processes personal data, the purpose, lawful basis for processing, information communicated to the data subject, and obligations applicable to controllers and processors must be determined, as appropriate.

Data that can directly or indirectly identify a person requires careful handling. The fact that data is publicly accessible does not mean that all data-protection obligations cease to apply.

Official text: [Law 1581 of 2012 — Functional Public Service Normative Repository](https://www1.funcionpublica.gov.co/eva/gestornormativo/norma.php?i=49981).

### 3.3 Decree 1074 of 2015 and data-protection regulations

Decree 1074 of 2015 compiles regulatory provisions for the Commerce, Industry and Tourism sector, including rules related to personal data protection. Consult its current text and the amendments applicable to the specific case; this guide does not attempt to reproduce the entire regulatory framework.

### 3.4 Law 1266 of 2008 — financial habeas data

Law 1266 of 2008 regulates habeas data and the handling of financial, credit, commercial, and service information within the cases it covers. It may be relevant when an analysis involves that type of information. Consult it together with its amendments, including Law 2157 of 2021.

Reference official text: [Law 1266 of 2008 — Superintendence of Industry and Commerce](https://sedeelectronica.sic.gov.co/transparencia/normativa/ley-estatutaria-1266-de-2008).

### 3.5 Additional laws and contracts

Depending on the environment, labor, contractual, sector-specific, telecommunications, intellectual property, trade secret, confidentiality, consumer protection, or cloud-provider rules may apply. For international assessments, review the laws of the asset's country, the contract, and the provider's terms. Do not assume that an international reference replaces local law.

---

## 4. Responsible-use rules by module

### 4.1 Pentesting

- Limit scanning to the written scope.
- Confirm that active tests, fuzzing, and authentication tests are authorized.
- Define test windows and load limits.
- Do not use personal or production credentials unless expressly authorized and supported by additional controls.
- Do not attempt persistence, data extraction, or system modification unless included in the authorization.
- Do not treat an automated detection as conclusive proof without validation.

### 4.2 Digital Footprint

The module may query VirusTotal, AbuseIPDB, Shodan, crt.sh, testssl.sh, dnstwist, and Google Safe Browsing. Some sources require external keys and may receive the queried target. Before using it:

- Verify that the provider is allowed to receive the identifiers being sent.
- Review the provider's terms of service, retention, and limits.
- Do not send unnecessary names, email addresses, or personal data.
- Distinguish observed data, third-party reputation, and inference.

### 4.3 OSINT

- Perform searches only for a legitimate, documented purpose.
- Do not use information for harassment, doxxing, discrimination, impersonation, or unauthorized surveillance.
- Do not assume that two profiles with the same username belong to the same person.
- Treat email addresses associated with breaches as potentially sensitive information.
- Do not publish results or share reports with unauthorized people.

### 4.4 Code Security

- Obtain the right to analyze the repository, file, or image.
- Review the ZIP contents before uploading it.
- Avoid including `.env` files, private keys, real tokens, or personal data unless necessary.
- If secrets are detected, rotate/revoke them through the owner's process; deleting the text from a report is not sufficient.
- Protect Gitleaks, TruffleHog, and cryptographic-inspection results.
- Maintain a short, documented retention policy for source files and evidence.

---

## 5. Technical controls observed in the code and actual limitations

This section distinguishes implemented controls from detected limitations. It is based on the audited code snapshot; later local changes may alter the findings.

### 5.1 API authentication

The `require_token` decorator reads `API_TOKEN`. If the variable has a value, it verifies the token in `X-API-Token` or in the `api_token` parameter. If it is empty, the decorator allows the request to continue without authentication.

In addition, the following routes did not use `require_token` in the reviewed snapshot: `/api/health`, `/api/openapi.yaml`, `/api/config`, `/api/lab/status`, `/api/lab/<lab_id>/start`, `/api/lab/<lab_id>/stop`, and `/api/metrics`.

Therefore, **configuring `API_TOKEN` does not automatically protect every route**. Each endpoint must be reviewed, and access to lab controls must be protected before allowing access from other computers.

### 5.2 Frontend token

Compose passes the value to a `NEXT_PUBLIC_API_TOKEN` variable. `NEXT_PUBLIC_*` variables are embedded in the browser bundle and may be visible to anyone accessing the application. Do not use a `NEXT_PUBLIC_*` value as a trusted secret or as the sole authorization barrier for an exposed backend.

### 5.3 Target restrictions

The reviewed `docker-compose.yml` contains:

```dotenv
RESTRICT_TO_LAB_TARGETS=false
ALLOWED_LAB_TARGETS=juice-shop:3000,dvwa:80,webgoat:8080
```

With `RESTRICT_TO_LAB_TARGETS=false`, the validator does not limit all targets to the lab list. The reviewed code blocks loopback and certain patterns, but it does not block every private address; a comment also explains that this block was removed to allow home/local networks.

Do not claim that the installation is automatically confined to the three labs. For a lab-only environment, enable restricted mode and retest resolution and validation for each target.

### 5.4 Network and ports

- Redis and SQLMap API are published on `127.0.0.1` on the host.
- API (5000), ZAP (8080), and labs (3001–3003) are published without an explicit loopback binding in the reviewed Compose file.
- The backend and worker connect to internal networks and have access to the Docker socket in the observed Compose file. Access to `/var/run/docker.sock` grants significant capabilities over the host; it must be treated as high risk and reviewed in a hardened deployment.

The presence of separate networks is not enough to claim complete isolation, especially when ports are published and Docker socket access is available.

### 5.5 Secrets and reports

- `SECRET_KEY`, internal passwords, and third-party keys must be unique and must not retain development values.
- `.env` must not be committed to the repository or included in reports.
- The reviewed `.env.example` sets `CODE_SCAN_REVEAL_SECRETS=true`. It is recommended to change this to `false` for normal operation.
- Restrict access to `scan-reports`, Redis, backups, and volumes.
- Reports should be classified as confidential when they contain internal paths, hosts, vulnerabilities, personal data, or secrets.

### 5.6 Security headers

`next.config.mjs` declares `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, and a Content Security Policy. The reviewed CSP includes `unsafe-inline` and `unsafe-eval` in `script-src`, so it must not be described as strict. The headers help, but they do not replace authentication, authorization, input validation, or backend review.

### 5.7 Persistence

When Redis is available, job data is stored in Redis with different TTL values. When Redis fails, part of the system falls back to process memory. This fallback is not durable storage and may lose data on restart. File reports and lab databases rely on Docker volumes.

---

## 6. Operating protocol before, during, and after an activity

### 6.1 Before the activity

- [ ] Current written authorization is available.
- [ ] The approved target and exclusion list is recorded.
- [ ] The permitted time window and techniques are documented.
- [ ] An emergency contact and stop plan are established.
- [ ] Authorized and limited test credentials are available.
- [ ] External providers have been reviewed when OSINT/Threat Intel is used.
- [ ] File and report protection is configured.
- [ ] Target configuration matches the approved scope.

### 6.2 During the activity

- [ ] Monitor target availability and load.
- [ ] Respect rate limits and time windows.
- [ ] Record tool errors and limitations.
- [ ] Stop the activity if an unexpected impact occurs.
- [ ] Do not access, copy, or modify data outside the scope.

### 6.3 After the activity

- [ ] Manually validate critical findings where possible.
- [ ] Prepare a report using only the minimum necessary evidence.
- [ ] Communicate results only to authorized recipients.
- [ ] Agree on a remediation plan and re-verification.
- [ ] Revoke temporary test credentials.
- [ ] Delete temporary files and data according to the retention agreement.

---

## 7. Responsible disclosure

When a vulnerability is identified outside a formal contract:

1. Do not continue exploring or extracting data.
2. Keep only the minimum evidence needed to describe the issue.
3. Identify the owner's official security or disclosure channel.
4. Send a clear, reproducible, non-destructive notification.
5. Agree on a reasonable response and remediation period.
6. Do not publish exploitable details before coordinating safe disclosure, unless a different legal obligation or framework applies.

Responsible disclosure does not retroactively authorize an intrusion or test performed without permission.

---

## 8. Data management and retention

Results may include IP addresses, domain names, technologies, ports, paths, email addresses, usernames, vulnerabilities, software versions, and secret fragments.

The operator must define:

- What data is collected and for what purpose.
- Who can view the results.
- Where data is stored and for how long.
- How it is backed up and encrypted.
- How it is deleted when the purpose ends.
- How data-subject requests or privacy incidents are handled, where applicable.

`docker compose down -v` removes the project's named volumes and may be destructive. Do not use it as an improvised deletion mechanism without first reviewing the data it contains and the required backups.

---

## 9. Responsible-use statement

Anyone operating PentaWark declares that the platform will be used only on assets for which valid authorization exists or in an owned lab environment; that scope, privacy, applicable terms, and stop instructions will be respected; that credentials and findings will be protected; and that results will not be used to cause harm, access systems without permission, harass people, or disclose confidential information.

This statement guides tool usage and does not replace a service contract, test authorization, data-processing agreement, or legal assessment.

---

## 10. Legal and technical sources

### Colombian legislation

- [Law 1273 of 2009 — Functional Public Service Normative Repository](https://www1.funcionpublica.gov.co/eva/gestornormativo/norma.php?i=34492).
- [Law 1581 of 2012 — Functional Public Service Normative Repository](https://www1.funcionpublica.gov.co/eva/gestornormativo/norma.php?i=49981).
- [Law 1266 of 2008 — Superintendence of Industry and Commerce](https://sedeelectronica.sic.gov.co/transparencia/normativa/ley-estatutaria-1266-de-2008).
- [Law 1266 of 2008 — compiled text in the Ministry of Foreign Affairs Normogram](https://www.cancilleria.gov.co/normograma/compilacion/docs/ley_1266_2008.htm).
- [Decree 255 of 2022 — Functional Public Service Normative Repository](https://www.funcionpublica.gov.co/eva/gestornormativo/norma.php?i=179087).

### Technical references

- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/).
- [OWASP Application Security Verification Standard](https://owasp.org/www-project-application-security-verification-standard/).
- [NIST SP 800-115 — Technical Guide to Information Security Testing and Assessment](https://csrc.nist.gov/pubs/sp/800/115/final).
- [PTES — Penetration Testing Execution Standard](http://www.pentest-standard.org/).
- [FIRST — CVSS](https://www.first.org/cvss/).

> Always verify the current legal text and the scope of each reference. Technical standards are guidance; by themselves, they are not authorization to conduct tests.

---

**End of document.** The technical guide describes the observed implementation; the deployment guide explains how to configure the installation. Both should be read together with this responsible-use framework.
