# har-secret-audit

**Zero-dependency CLI & GitHub Action to audit and sanitize W3C `.har` 1.2 network captures, `.env` files, and server logs offline before attaching them to Zendesk, Jira, or GitHub Issues.**

[![MIT License](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)
[![GitHub Action](https://img.shields.io/badge/GitHub%20Action-v1-2088FF?logo=github-actions&logoColor=white)](./action.yml)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](./package.json)
[![Node >=20](https://img.shields.io/badge/node-%3E%3D20-brightgreen.svg)](https://nodejs.org/)

---

## Why raw `.har` files are a credential time bomb

When support asks a customer or engineer to export a Chrome / Firefox DevTools `.har` capture to debug a 401/402/502 failure, the resulting JSON quietly records live credentials across a dozen easy-to-miss places:

1. **Auth headers & session cookies** — `Authorization: Bearer <JWT>`, `Basic`, `Cookie`, `Set-Cookie`, `X-API-Key`, `X-CSRF-Token`, `X-Amz-Security-Token`, and `X-Hub-Signature-256`.
2. **Query strings, redirects, fragments & HTTP/2 `:path`** — AWS presigned `X-Amz-Signature` / `X-Amz-Credential`, OAuth `code` / `state`, `Location` redirect tokens, `#access_token=...` fragments, `log.pages[].title`, and Chrome DevTools `_initiator` stack URLs.
3. **Request `postData` & response bodies** — JSON passwords, MFA codes, `client_secret` in `application/x-www-form-urlencoded` forms, cloud API keys (Stripe, GitHub, AWS, Slack, PEM private keys), embedded `postgres://user:pass@host` connection strings, and base64-encoded JSON responses.

`har-secret-audit` runs **100% offline with zero runtime dependencies**:

- **Validates W3C HAR 1.2 JSON integrity** (`log.version`, `log.entries`, headers/cookies/queryString arrays) and exits `2` on malformed captures.
- **Never prints raw secret values to stdout** — every finding is safely masked (`eyJh…W8`, `sid_…9a`, `***` for short secrets).
- **Deterministic placeholder substitution (`--sanitize --out <file>`)** — repeated credentials keep the same stable tag across requests (`[REDACTED_JWT_01]`, `[REDACTED_COOKIE_01]`), while rotated credentials get `[REDACTED_JWT_02]`, `[REDACTED_COOKIE_02]`, preserving session correlation, HTTP status codes, timings, and non-secret error payloads for support debugging.
- **Automatic 2nd-pass zero-leak self-audit** — re-parses the exact serialized output, independently verifies every HAR header, cookie, and sensitive query parameter, checks verbatim / URL-encoded / JSON-escaped / base64 survival of every discovered secret, and computes Before/After SHA-256 fingerprints before writing.

---

## Use in GitHub Actions (`uses: CHInatsuShita/har-secret-audit@v1`)

Block accidental commits of raw `.har` network captures or `.env` files on every pull request and push. The composite action requires **zero external npm dependencies**, runs completely offline on the runner (Node.js >=20), emits file annotations, exposes structured outputs, and writes a **masked Markdown summary table** to `$GITHUB_STEP_SUMMARY` without ever printing raw secret values.

Create `.github/workflows/har-secret-audit.yml`:

```yaml
name: HAR & Env Secret Audit

on:
  push:
    branches: [main]
  pull_request:

jobs:
  har-secret-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Audit HAR captures and .env files
        id: har_audit
        uses: CHInatsuShita/har-secret-audit@v1
        with:
          path: '.'
          fail-on-secrets: 'true'
          redact-ips: 'false'
          write-summary: 'true'

      - name: Check audit outputs
        if: always()
        run: |
          echo "Status: ${{ steps.har_audit.outputs.status }}"
          echo "Files scanned: ${{ steps.har_audit.outputs.files-scanned }}"
          echo "Secrets found: ${{ steps.har_audit.outputs.secrets-found }}"
```

### Action Inputs

| Input | Description | Required | Default |
| :--- | :--- | :---: | :--- |
| `path` | File or directory path to audit. When pointed at a directory (default `.`), recursively scans `.har` and `.env` / `.env.*` files while skipping `.git`, `node_modules`, build outputs, and `.env.example`/`.env.sample`/`.env.template` templates. Pass a specific file path to audit any `.har`, `.env`, `.log`, or `.json` file directly. | No | `.` |
| `fail-on-secrets` | Exit non-zero (`1`) and fail the workflow step when one or more secrets or PII leaks are detected (`true` / `false`). Set to `false` for warn-only / reporting pipelines. | No | `'true'` |
| `redact-ips` | Also flag IPv4 addresses and HAR `serverIPAddress` fields as findings (`true` / `false`). | No | `'false'` |
| `write-summary` | Append a masked Markdown audit report table to `$GITHUB_STEP_SUMMARY` (`true` / `false`). Raw secret values are never printed. | No | `'true'` |

### Action Outputs

| Output | Description | Example |
| :--- | :--- | :--- |
| `secrets-found` | Total number of secret/PII findings detected across all audited files | `0` or `58` |
| `files-scanned` | Total number of files audited | `1` |
| `status` | Overall audit verdict (`pass` when zero secrets and zero validation errors; otherwise `fail`) | `pass` / `fail` |

> **Caught a leaky capture in CI?** Scrub it locally with `node bin/har-secret-audit.mjs <file> --sanitize --out clean.har`, or inspect interactive entry-by-entry diffs and generate a SHA-256 Audit Certificate 100% offline in the **[HarScrub Web App](https://harscrub.pages.dev)** — part of **[ZeroUpload Studio](https://zeroupload-hub.pages.dev)**.

---

## Quickstart (CLI)

Requires **Node.js 20+** (no `npm install` needed — zero dependencies!).

```bash
git clone https://github.com/CHInatsuShita/har-secret-audit.git
cd har-secret-audit
```

### 1. Run the built-in W3C HAR 1.2 incident demo

```bash
node bin/har-secret-audit.mjs --demo
```

Sample output (raw secret values are always masked):

```text
har-secret-audit (built-in W3C HAR 1.2 incident demo)
File: demo-saas-billing-incident.har | HAR 1.2 | Entries: 10 | Headers: 60 | Cookies: 12 | Query Params: 22
SHA-256: 16749d97877e8e8aa80a870f1f00a8f3b204ed12b6ec67955d60335a4d3530a9
Verdict: FAIL — 58 SECRET(S) DETECTED (31 UNIQUE) — DO NOT SHARE RAW

Findings by Category:
  - auth-header    9
  - cookie         10
  - jwt            5
  - cloud-key      3
  - query-param    18
  - password       7
  - pii            6

Deterministic Placeholders (31 unique):
  [REDACTED_COOKIE_01]  [cookie]  (8 occurrences)
  [REDACTED_QUERY_TOKEN_02]  [query-param]  (5 occurrences)
  [REDACTED_CSRF_01]  [auth-header]  (4 occurrences)
  [REDACTED_JWT_01]  [jwt]  (4 occurrences)
  ...

Detected Secrets (raw values masked — never printed):
  ✗ Entry #1 | request.postData.text.password | Secret Field · password
    Masked: Tr0u…6! (19 chars) -> [REDACTED_PASSWORD_01]
  ✗ Entry #1 | response.headers[Set-Cookie][__Host-sid] | Set-Cookie · __Host-sid
    Masked: sid_…9a (36 chars) -> [REDACTED_COOKIE_01]
  ✗ Entry #1 | response.content.text.access_token | Token Field · access_token
    Masked: eyJh…W8 (149 chars) -> [REDACTED_JWT_01]
```

### 2. Sanitize a `.har`, `.env`, or `.log` file with 2nd-pass self-audit

```bash
# Audit a capture in CI (exits 1 if secrets exist, 0 if clean)
node bin/har-secret-audit.mjs ./incident-capture.har --json

# Sanitize with deterministic placeholders + automatic 2nd-pass zero-leak verification
node bin/har-secret-audit.mjs ./incident-capture.har \
  --sanitize \
  --out ./incident-capture.sanitized.har

# Re-audit the sanitized artifact (exits 0 — CLEAN)
node bin/har-secret-audit.mjs ./incident-capture.sanitized.har

# Scrub a .env or crash log with custom domain + regex masking
node bin/har-secret-audit.mjs ./prod-crash.env.log \
  --mask-domain internal.corp.example \
  --pattern '/TENANT-[0-9]{6}/' \
  --redact-ips \
  --sanitize \
  --out ./prod-crash.sanitized.log
```

### Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | **PASS** — Clean (audit mode) or sanitized + 2nd-pass zero-leak self-audit verified (`--sanitize`) |
| `1` | **FAIL** — Secrets detected (audit mode) or surviving leak found by 2nd-pass audit (`--sanitize`) |
| `2` | **ERROR** — Invalid CLI flags, malformed W3C HAR 1.2 JSON, invalid regex, or unreadable file |

---

## Programmatic API

```js
import fs from 'node:fs/promises';
import { auditCapture, sanitizeCapture } from './src/auditor.mjs';

const rawHar = await fs.readFile('./incident-capture.har', 'utf8');

// 1. Read-only audit (never includes raw secrets in report)
const audit = auditCapture(rawHar, { fileName: 'incident-capture.har' });
console.log(audit.clean, audit.stats.totalFindings, audit.categoryCounts);

// 2. Deterministic sanitization + 2nd-pass zero-leak self-audit
const { sanitizedText, secondPassAudit } = sanitizeCapture(rawHar, {
  fileName: 'incident-capture.har',
  customDomains: ['internal.corp.example'],
});

if (secondPassAudit.passed) {
  await fs.writeFile('./incident-capture.sanitized.har', sanitizedText, 'utf8');
}
```

---

## Need a visual Diff Inspector & Audit Certificate in the browser?

`har-secret-audit` is the lightweight open-source CLI companion to **[HarScrub](https://harscrub.pages.dev)** — part of **[ZeroUpload Studio](https://zeroupload-hub.pages.dev)**, a suite of offline-first developer, finance, and legal privacy tools that run 100% locally in your browser with zero server uploads:

- **Interactive before/after diff inspector** per HAR entry or `.env`/`.log` line with live rule toggles and custom regex/domain masks.
- **Independent 2nd-pass zero-secret verification** with downloadable HTML & JSON SHA-256 Audit Certificates for security/compliance tickets.
- **100% local execution** — unplug Wi-Fi after load to verify zero bytes leave your machine. Free for up to 15 HAR entries plus full `.env`/`.log` scrubbing; optional one-time Pro unlock for unlimited entries and multi-file batches.

---

## Running Tests

```bash
npm test
```

## License

MIT © 2026 CHInatsuShita
