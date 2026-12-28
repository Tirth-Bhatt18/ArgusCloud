# Live data contracts

## OpenSearch

On the application EC2, use a dedicated read-only account scoped to nimbus-triage with search, document get and mapping read permissions. Never use the Wazuh admin account. Set INDEX_URL, INDEX_NAME, INDEX_CA, INDEX_USER and INDEX_PASSWORD in the server environment. TLS verification is always on. Use a certificate with a matching IP SAN for 100.112.112.92 or set the verified private DNS name. TIMEOUT_MS defaults to 6000.

1. Before enabling live queries, run the inspection command from the deployment guide. It reads the mapping and up to five example documents. Output may contain sensitive data. Review it privately on the host. Do not copy it to Git, browser code or public logs.
2. Identify each field's location, type, units and meaning. Check samples from multiple alert types. Restrict access to sanitized fields. Supply FIELD_MAP as an absolute path to a JSON object that maps the logical keys below to actual dot-separated property paths. A minimal illustrative file for a hypothetical date field is `{"time":"event.observed_at"}`. Replace that value after inspection. No production paths are assumed.
3. The live adapter validates the paths against mappings and requires a readable timestamp in a sample. The health check also runs this inspection. Empty or incompatible indexes cannot pass initial validation. Restart after changing configuration. Compare a known incident, timestamp and counts against the source before accepting results.

| Logical keys | Expected values |
|---|---|
| time | Required indexed date. ISO 8601 with offset or epoch milliseconds in source. |
| severity, source, app, name, technique, cycle | Single-valued keyword fields or IP field for source. A .keyword suffix is stripped for source reads. Severity uses Critical, High, Medium or Low. Map cycle to the actual cycle_id field if present. |
| destination, rule, techniqueName, tactic, status, confidence | Display fields. Confidence is a percentage from 0 to 100. |
| identity, attribution, duration, host, endpoint, service, method, indicators | Optional observed context. Include units in duration. |
| summary, evidence, weakness, containment, fix, prevention, verify | AI output and supporting observations. Weakness is presented as inference. |
| reputation, malicious, suspicious, asn, organization, country, enriched | Stored enrichment. Counts are integers. Enriched is an ISO timestamp. |
| stage | Observed lifecycle label, e.g. Initial activity, Reconnaissance, Exploitation, Detection, AI triage, Enrichment, Response or Resolution. Each observation needs its own timestamped document. |
| raw | Sanitized Wazuh alert object. Never map the entire triage document or a field containing credentials. |

Document ID is OpenSearch _id. Use route-safe IDs of 1–200 letters, digits, underscores, hyphens, periods or colons. Missing optional fields remain unknown. Only map paths whose data is approved for the administrator. The adapter masks common secret keys as defense in depth. Free text cannot be reliably scrubbed by pattern matching. Exclude sensitive fields upstream or omit the mapping. Nested object paths are supported. Nested query types, arrays of techniques and numeric severity scales need a deployment-specific transformation. Keyword search uses indexed semantics and can require an exact match. Summary terms are top ten buckets, techniques up to 1000, with one example tactic per technique. The dashboard uses a fixed interval histogram and includes empty intervals.

## Wazuh Manager

Use a separate least-privileged Manager account and CA. Identify the installed version and confirm the exact authentication and agent routes from that installation. Set MANAGER_URL, MANAGER_CA, MANAGER_USER, MANAGER_PASSWORD, MANAGER_AUTH_PATH and MANAGER_AGENTS_PATH. Paths must begin with a slash and stay on the same HTTPS origin. Include a supported limit query parameter if needed.

Run the private inspection command before setting MANAGER_VERIFIED_VERSION. The candidate contract uses HTTP POST with Basic authentication, receiving a token as plain text or data.token. It then performs GET with a bearer token. The adapter requires error equal to zero and data.affected_items containing string id, name and status. It reads ip, os.name, lastKeepAlive and version when present. A truncated result reported by total_affected_items is rejected. Compare the results with your installed system. If the contract differs, adjust backend/services.ts and its tests before enabling it. Record the confirmed version in MANAGER_VERIFIED_VERSION to enable the route. Revalidate after upgrades. This is an operator gate, not automatic version discovery.

## n8n

The existing workflow remains untouched. Keep N8N_RESPONSE_PATH empty unless an approved workflow implements the exact contract below. N8N_URL is the n8n origin. If n8n runs on the same EC2 instance, HTTP is allowed only at `http://127.0.0.1`; all non-loopback upstreams require HTTPS with certificate verification. Bind n8n's published port to loopback and keep port 5678 inaccessible externally. Configure N8N_HEALTH_PATH only for an existing unauthenticated read-only endpoint where HTTP 2xx means healthy. The probe does not verify execution. There is no default webhook path. N8N_TOKEN is a server-only bearer secret.

Only unresolved Critical or High observations from the last 24 hours with a valid source are candidates. ALLOW_IPS and DENY_IPS are comma-separated exact IPv4 addresses. A deny takes priority. Only public unicast addresses pass. Empty allowlist disables dispatch. Exclude administrative, service, shared and trusted addresses. The server re-reads the incident and derives the target and action ID at approval and execution. Never send shell fragments. The operator must review evidence before each confirmation.

The outgoing JSON has actionId, type (always block_source_ip), incident, target and approvedBy. The workflow must validate the bearer token, enforce its own policy, deduplicate by actionId and return a matching actionId with status succeeded or failed after completion. A generic acknowledgement, timeout, transport error or mismatched response is Unknown. Investigate Unknown or Dispatched in n8n before manual reconciliation. There is no automatic retry. A consumed action cannot be reapproved. AUTH and response audits are separate. Responses are journaled synchronously before dispatch and after the result.

Google Sheets remains secondary reporting through n8n. No Sheets or VirusTotal keys belong in ARGUS. Neither has a direct health probe. Stored enrichment can still appear while the direct health status is Not configured.
