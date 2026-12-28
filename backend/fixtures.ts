export const levels = ["Critical", "High", "Medium", "Low"];
export const fields =
  "time severity name source destination app rule technique techniqueName tactic confidence status cycle identity attribution duration host endpoint service summary evidence weakness method indicators containment fix prevention verify reputation malicious suspicious asn organization country enriched stage raw".split(
    " ",
  );
export type Row = Record<string, string>;
const examples = [
  [
    "SQL injection attempt",
    "T1190",
    "Exploit Public-Facing Application",
    "Initial Access",
    "DVWA",
    "/products",
    "SQL parser alert on product lookup",
    "Unsafe query construction",
    "Use bound SQL parameters and restrict database privileges",
  ],
  [
    "SSH brute force",
    "T1110",
    "Brute Force",
    "Credential Access",
    "SSH",
    "sshd",
    "Repeated failed logins from one address",
    "Password authentication may be exposed",
    "Require keys and restrict SSH access",
  ],
  [
    "Cross-site scripting",
    "T1059.007",
    "JavaScript",
    "Execution",
    "Juice Shop",
    "/search",
    "Script marker flagged in search input",
    "Missing output encoding",
    "Encode untrusted values for the rendering context",
  ],
  [
    "Directory traversal",
    "T1083",
    "File and Directory Discovery",
    "Discovery",
    "DVWA",
    "/files",
    "Path traversal signature in file request",
    "Unchecked path resolution",
    "Restrict file access to canonical paths under the approved root",
  ],
  [
    "Web directory scan",
    "T1595",
    "Active Scanning",
    "Reconnaissance",
    "Juice Shop",
    "/",
    "Burst of requests to missing routes",
    "Publicly exposed routes may disclose metadata",
    "Remove unused routes and directory listings",
  ],
  [
    "Suspicious login",
    "T1078",
    "Valid Accounts",
    "Defense Evasion",
    "Juice Shop",
    "/login",
    "New device for account login",
    "Potential credential exposure",
    "Review sessions and rotate confirmed exposed credentials",
  ],
];
export const agents = [
  {
    id: "001",
    name: "lab-web-01",
    ip: "10.10.0.28",
    os: "Ubuntu 24.04",
    status: "active",
    lastKeepAlive: new Date(Date.now() - 16000).toISOString(),
    version: "v4.12.0",
  },
];
const now = Date.now();
const weights = [
  14, 10, 19, 7, 11, 27, 15, 17, 26, 14, 8, 11, 21, 32, 22, 13, 16, 26, 38, 20,
  14, 25, 18, 4,
];
function age(i: number) {
  let slot = (i * 7919) % 428;
  const sum = weights.reduce((a, b) => a + b);
  let pos = (slot * sum) / 428;
  for (let j = 0; j < 24; j++) {
    if (pos < weights[j]) return Math.floor((j + pos / weights[j]) * 3600000);
    pos -= weights[j];
  }
  return 86300000;
}
export const rows: Row[] = Array.from({ length: 1284 }, (_, i) => {
  const n = i < 6 ? i : ((i * 37) % 101) % 6;
  const [
    name,
    technique,
    techniqueName,
    tactic,
    app,
    endpoint,
    evidence,
    weakness,
    fix,
  ] = examples[n];
  const source = [
    "203.0.113.42",
    "198.51.100.23",
    "192.0.2.86",
    "203.0.113.17",
    "198.51.100.8",
    "192.0.2.15",
  ][n];
  const time = new Date(
    now -
      120000 -
      (i < 12 ? i * 185000 : Math.floor(i / 428) * 86400000 + age(i)),
  ).toISOString();
  const rule = String(31103 + n);
  return {
    id: "INC-" + (6842 - i),
    time,
    name,
    technique,
    techniqueName,
    tactic,
    source,
    app,
    endpoint,
    evidence,
    weakness,
    fix,
    rule,
    severity:
      levels[
        i < 6
          ? [0, 1, 2, 1, 3, 2][i]
          : i % 25 === 0
            ? 0
            : i % 5 === 0
              ? 1
              : i % 7 < 3
                ? 2
                : 3
      ],
    confidence: String(98 - ((i * 7) % 22)),
    status: ["Triaged", "Investigating", "Triaged", "Open", "Resolved"][i % 5],
    cycle: "CYC-" + Math.floor(i / 24) + "-" + n,
    stage: i % 2 ? "Detection" : "AI triage",
    destination: "10.10.0.28",
    host: "lab-web-01",
    service: app === "SSH" ? "SSH" : "HTTP",
    summary: evidence + ". Review the target logs to determine impact.",
    method: name,
    indicators: source,
    containment:
      "Preserve logs and temporarily restrict access to the affected service.",
    prevention: "Add a regression check and monitor for repeat alerts.",
    verify:
      "Repeat the flagged operation in staging and confirm normal requests still succeed.",
    reputation: n % 2 ? "Suspicious" : "Malicious",
    malicious: String(12 - n * 2),
    suspicious: "3",
    asn: "AS64496",
    organization: "Example Network",
    country: "Unknown",
    enriched: time,
    raw: JSON.stringify(
      {
        timestamp: time,
        rule: { id: rule, description: name },
        data: { srcip: source, url: endpoint },
      },
      null,
      2,
    ),
  };
});
export function fixtures(p: string, q: Row) {
  const hours = Number(q.hours || 24);
  const filtered = rows.filter(
    (r) =>
      (!q.hours || Date.parse(r.time) >= Date.now() - hours * 3600000) &&
      ["severity", "app", "source", "cycle", "technique"].every(
        (k) => !q[k] || r[k] === q[k],
      ) &&
      (!q.q ||
        Object.values(r).join(" ").toLowerCase().includes(q.q.toLowerCase())) &&
      (!q.from || r.time >= q.from) &&
      (!q.to || r.time <= q.to),
  );
  const count = (k: string) =>
    Object.entries(
      filtered.reduce(
        (a, r) => {
          a[r[k]] = (a[r[k]] || 0) + 1;
          return a;
        },
        {} as Record<string, number>,
      ),
    )
      .sort((a, b) => b[1] - a[1])
      .map(([key, value]) => ({
        key,
        value,
        ...(k === "technique"
          ? { sample: filtered.find((x) => x[k] === key) }
          : {}),
      }));
  if (p === "dashboard/summary" || p === "mitre/summary")
    return {
      total: filtered.length,
      severity: count("severity"),
      app: count("app"),
      source: count("source"),
      name: count("name"),
      technique: count("technique"),
      trend: Array.from({ length: 24 }, (_, i) => ({
        key: now - (24 - i) * hours * 150000,
        value: filtered.filter(
          (r) =>
            Math.floor((now - Date.parse(r.time)) / (hours * 150000)) ===
            23 - i,
        ).length,
      })),
    };
  if (p === "response/actions")
    return rows
      .slice(0, 100)
      .filter((x) => levels.indexOf(x.severity) < 2 && x.status !== "Resolved")
      .map((x) => ({
        incident: x.id,
        actionId: x.id,
        target: x.source,
        status: "Unavailable",
        guide: x.containment,
      }));
  if (p === "agents") return agents;
  if (p === "health/dependencies")
    return {
      Backend: "Not configured",
      Indexer: "Not configured",
      "Wazuh Manager": "Not configured",
      n8n: "Not configured",
      "Google Sheets": "Not configured",
      "Threat intelligence": "Not configured",
    };
  if (p.startsWith("response/")) return [];
  if (p.endsWith("/related")) {
    const cycle = rows.find((x) => x.id === p.split("/")[1])?.cycle;
    return { items: rows.filter((x) => x.cycle === cycle) };
  }
  if (p.startsWith("incidents/"))
    return rows.find((x) => x.id === p.split("/")[1]);
  const k = q.sort || "time",
    offset = (Number(q.page || 1) - 1) * Number(q.size || 15);
  return {
    total: filtered.length,
    items: filtered
      .sort(
        (a, b) =>
          (q.dir === "asc" ? 1 : -1) *
          (k === "severity"
            ? levels.indexOf(b[k]) - levels.indexOf(a[k])
            : a[k].localeCompare(b[k])),
      )
      .slice(offset, offset + Number(q.size || 15)),
  };
}
