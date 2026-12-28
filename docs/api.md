# REST reference

Same-origin JSON under /api. Success wraps the result in data. Failure returns error with a safe message. Requests are limited to 300 per minute per source and eight failed login attempts per 15 minutes. JSON request limit is 8 KiB. Login requires the configured Origin and application/json. Subsequent requests require the administrator session cookie. All authenticated POST requests also require the X-CSRF-Token header from login or session. The cookie is HttpOnly, SameSite Strict and Secure in live mode. Sessions expire after eight hours or server restart.

| Method and path | Result |
|---|---|
| GET /health | Public process status and mock flag |
| POST /login | JSON user and password. Returns user, mock, expires and csrf. |
| GET /session | Current session metadata |
| POST /logout | Send an empty JSON object. Invalidates session. |
| GET /health/dependencies | Backend, Indexer, Manager, n8n and optional direct checks. Frontend adds its own status. |
| GET /dashboard/summary | total, trend, severity, name, source and app buckets |
| GET /incidents | total and items |
| GET /incidents/:id | One normalized incident with optional raw alert |
| GET /incidents/:id/related | Same cycle, including the original incident. Empty if no cycle. The drawer omits the original. |
| GET /cycles/:cycleId | Paged events for an exact cycle |
| GET /agents | Validated Manager agent list |
| GET /mitre/summary | Technique buckets, counts and sample metadata |
| GET /threat-intelligence/:indicator | Paged observations for a source IP |
| GET /response/actions | Proposed source blocks in the latest 100 observations within 24 hours |
| POST /response/:actionId/approve | JSON incident and confirm set to true. Approval lasts ten minutes. |
| POST /response/:actionId/execute | Same body, separate confirmation. Read returned outcome before treating as complete. |
| GET /response/history | Latest 100 audit events, newest first |

## Query parameters

Incident and cycle lists support page (1-based), size (1–100, default 15), q (search), severity, source (IP), app, cycle, technique, from and to (ISO timestamps), hours (1, 6, 24, 72, 168 or 720), sort (time, severity, name, app) and dir (asc or desc). The maximum result window is 10,000. Narrow the time range for deeper searches. Lists default to all available times. The UI sends a time range unless custom dates are selected. Summaries default to 24 hours and use hours instead of absolute dates. URL-encode parameters. Example request after login:

```http
GET /api/incidents?hours=24&severity=High&size=10&page=1
```

400 indicates invalid input, 401 invalid credentials or expired session, 403 origin, CSRF or policy rejection, 404 unknown resource, 409 unavailable approval, 429 throttling, and 503 unavailable upstream or missing configuration. A 200 from execute can include Failed or Unknown. Only Succeeded indicates confirmed workflow success.
