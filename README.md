# ARGUS · NimbusSOC

A single Node 24 service serves a Vite / React console and authenticated REST API. The browser contacts only ARGUS for data. n8n owns triage and enrichment. ARGUS reads their results through OpenSearch. No database, public signup or initial password.

Only variables prefixed with `VITE_` are eligible for exposure in the browser bundle. Never put credentials or other server configuration in `VITE_` variables; keep them server-side.

## Run locally

Use Node.js 24.12 or newer in the 24.x series with npm. Extract the archive, enter the argus directory and run the following in a terminal.

```sh
npm ci
node -e "require('node:fs').copyFileSync('.env.example','.env',1)"
npm run admin -- operator
npm run build
npm test
npm start
```

Choose a unique password of 15–256 characters when prompted. Enter it again at [http://127.0.0.1:3000](http://127.0.0.1:3000). Use this exact hostname so the origin check matches. The copy command refuses to overwrite an existing file. The initial setup uses only fixtures. The server binds loopback. Keep mock mode local. Rebuild after frontend edits and restart for backend edits.

For a zero-install tour run `npm run preview` after dependency installation and open `preview/ARGUS-preview.html`. The separately supplied HTML is the same offline tour. It bypasses login and uses bundled sample data. Never serve the preview as the live app. Only frontend/dist is served by Express.

## Implementation map

| Milestone | Files and checks |
|---|---|
| 1 | frontend/index.html, Vite and TypeScript config, backend/server.ts, .env.example. Build and health smoke test. |
| 2 | backend/indexer.ts, fixtures.ts, api.ts and scripts/inspect.ts. Field normalization, time windows, aggregations, paging and filters. |
| 3 | frontend/src/main.tsx and style.css. Overview, list, 6W drawer, evidence, AI plan and raw alert. Browser walkthrough and search. |
| 4 | backend/services.ts and scripts/manager.ts, timeline, MITRE, intelligence, agents and health views. Schema validation and error classification tests. |
| 5 | backend/auth.ts, response.ts, scripts/admin.ts. Session and CSRF checks, approval journal, IP policy and webhook result validation. |
| 6 | backend/*.test.ts, scripts/preview.ts, docs. Build, API tests, simulated HTTPS contracts, local browser checks and deployment instructions. |

## Scope and limits

- [Deployment](docs/deployment.md) includes server configuration, TLS, backups and rollback. [Data contracts](docs/contracts.md) describes inspection and mapping. [API](docs/api.md) covers requests and limits.
- No private system was reached during development. Validate field names, installed Manager endpoints, certificates, DNS and the n8n contract in your environment before enabling live operation. No changes to existing workflows, Wazuh or AWS are included.
- One administrator, one process. Sessions and rate limits are in memory. The audit journal is local. Approval and execution are separate confirmations by the same administrator. This is not two-person authorization.
- Only the predefined source IP block workflow is implemented. Host isolation, arbitrary commands and account changes are unavailable. The AI plan is displayed when provided by the pipeline. No new AI calls are made.
- Data coverage depends on upstream fields. Timeline groups observations on the current page. A cycle can span pages. Intelligence displays the most recent visible observation per address. The agent view requires a single complete Manager page. Sheets and VirusTotal have no direct connectivity probes.
- On Linux, tests require OpenSSL for the temporary loopback HTTPS stub. This contract test is skipped on Windows. All test state is temporary. A live deployment acceptance check remains necessary.
