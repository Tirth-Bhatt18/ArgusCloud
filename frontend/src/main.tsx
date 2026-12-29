import { createRoot } from "react-dom/client";
import "./style.css";
export const pages = [
  "Overview",
  "Incidents",
  "Attack Timeline",
  "Threat Intelligence",
  "MITRE ATT&CK",
  "Agents",
  "Response Center",
  "System Health",
  "Settings",
];
import { useState, useEffect } from "react";
import {
  LayoutDashboard,
  ShieldAlert,
  Waypoints,
  Globe2,
  Grid2x2,
  Monitor,
  ShieldCheck,
  Activity,
  Settings,
  ChevronRight,
  ChevronLeft,
  RefreshCw,
  Clock3,
  Layers,
  OctagonAlert,
  TriangleAlert,
  CircleAlert,
  Info,
  ArrowRight,
  Menu,
  X,
  Search,
  LogOut,
  FlaskConical,
  PanelLeft,
  Radio,
  ExternalLink,
  Server,
  Check,
  CalendarDays,
  Shield,
} from "lucide-react";
import {
  AreaChart,
  Area,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  XAxis,
  YAxis,
  PieChart,
  Pie,
  Cell,
} from "recharts";
import type { Row } from "../../backend/fixtures";
const preview = import.meta.env.MODE === "preview";
const accent = "#1875b9";
const icons = [
  LayoutDashboard,
  ShieldAlert,
  Waypoints,
  Globe2,
  Grid2x2,
  Monitor,
  ShieldCheck,
  Activity,
  Settings,
];
const levels = ["Critical", "High", "Medium", "Low"],
  colors = ["#c62828", "#f0a000", "#4b91cb", "#008577", "#8a929c"];
const color = (s: string) => colors[levels.indexOf(s)] || "#94a3b8";
let csrf = "",
  utc = false;
const stamp = (s: string, short = false) =>
  s && Number.isFinite(Date.parse(s))
    ? new Date(s).toLocaleString("en-GB", {
        timeZone: utc ? "UTC" : undefined,
        ...(short ? {} : { month: "short", day: "2-digit", year: "numeric" }),
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      })
    : s || "Unknown";
async function api(
  p: string,
  q: Record<string, any> = {},
  post = false,
): Promise<any> {
  if (preview) {
    const { fixtures } = await import("../../backend/fixtures");
    if (p === "session") return { user: "Analyst", mock: true };
    return fixtures(p, q);
  }
  const resp = await fetch(
    "/api/" + p + (post ? "" : "?" + new URLSearchParams(q)),
    post
      ? {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
          body: JSON.stringify(q),
        }
      : {},
  );
  if (resp.status === 401 && p !== "session" && p !== "login")
    location.reload();
  const r = await resp.json();
  if (!resp.ok) throw Error(r.error || "Request failed");
  return r.data;
}
let tick = 0;
function useData(p: string, q: Row = {}) {
  const key = p + JSON.stringify(q);
  const [r, set] = useState<any>({});
  useEffect(() => {
    let active = true;
    api(p, q)
      .then((data) => {
        if (active) set({ key, data });
      })
      .catch((e) => {
        if (active) set({ key, error: e.message });
      });
    return () => {
      active = false;
    };
  }, [key, tick]);
  return r.key === key ? r : {};
}
function Wait({ r }: { r: any }) {
  return (
    <div className="blank">
      {r.error || "Loading…"}
      {r.error && <button onClick={() => location.reload()}>Retry</button>}
    </div>
  );
}
function Brand() {
  return (
    <div className="brand">
      <svg width="39" height="42" viewBox="0 0 40 42" fill="none">
        <path d="M20 2 38 9 35 25 20 40 5 25 2 9Z" fill={accent} />
        <path d="M20 7 33 12 31 23 20 34 9 23 7 12Z" fill="#e8f0f7" />
        <path d="M5 19Q20 2 35 19Q20 36 5 19" fill="#159587" />
        <circle cx="20" cy="19" r="7" fill="#ffffff" />
        <circle cx="20" cy="19" r="3.8" fill={accent} />
      </svg>
      <div>
        ARGUS<small>NimbusSOC</small>
      </div>
    </div>
  );
}
function Badge({ s }: { s: string }) {
  const c = color(s);
  return (
    <span className="badge" style={{ color: c, background: c + "15" }}>
      <i />
      {s || "Unknown"}
    </span>
  );
}
function Status({ s }: { s: string }) {
  return (
    <span
      className="status"
      style={{
        color: [
          "active",
          "Resolved",
          "Connected",
          "Triaged",
          "Succeeded",
        ].includes(s)
          ? colors[3]
          : [
                "Failed",
                "Disconnected",
                "Authentication failure",
                "Certificate verification failure",
              ].includes(s)
            ? colors[0]
            : s === "Investigating"
              ? colors[2]
              : s === "Open"
                ? accent
                : "#687587",
      }}
    >
      <i />
      {s || "Unknown"}
    </span>
  );
}
type Open = (r: Row) => void;
function Table({
  items,
  open,
  full = false,
}: {
  items: Row[];
  open: Open;
  full?: boolean;
}) {
  return !items.length ? (
    <div className="blank">No incidents match this selection.</div>
  ) : (
    <div className="scroll">
      <table>
        <thead>
          <tr>
            {[
              "Incident ID",
              "Severity",
              "Attack type",
              "Source IP",
              "Application",
              ...(full
                ? ["Destination", "Rule", "Technique", "AI confidence"]
                : []),
              "Status",
              "Detected",
              "",
            ].map((x) => (
              <th key={x}>{x}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {items.map((r) => (
            <tr
              key={r.id}
              tabIndex={0}
              onKeyDown={(e) => e.key === "Enter" && open(r)}
              onClick={() => open(r)}
            >
              <td className="link mono">{r.id}</td>
              <td>
                <Badge s={r.severity} />
              </td>
              <td className="white">{r.name || "Unknown"}</td>
              <td className="mono">{r.source || "Unknown"}</td>
              <td>{r.app || "Unknown"}</td>
              {full &&
                ["destination", "rule", "technique", "confidence"].map((k) => (
                  <td key={k}>
                    {r[k] ? r[k] + (k === "confidence" ? "%" : "") : "Unknown"}
                  </td>
                ))}
              <td>
                <Status s={r.status} />
              </td>
              <td>{stamp(r.time, !full)}</td>
              <td>
                <ChevronRight size={15} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
type Props = {
  hours: string;
  open: Open;
  go: (n: number, q?: Row) => void;
  filter: Row;
};
function Overview({ hours, open, go }: Props) {
  const summary = useData("dashboard/summary", { hours }),
    recent = useData("incidents", { hours, size: "6" }),
    agents = useData("agents"),
    health = useData("health/dependencies");
  if (!summary.data) return <Wait r={summary} />;
  const d = summary.data;
  const counts = [
    ...levels,
    ...d.severity
      .map((v: any) => v.key)
      .filter((x: string) => !levels.includes(x)),
  ].map((key) => ({
    key,
    value: d.severity.find((v: any) => v.key === key)?.value || 0,
  }));
  const missing = d.total - counts.reduce((a, b) => a + b.value, 0);
  if (missing > 0) counts.push({ key: "Unclassified", value: missing });
  const pct = (v: number) =>
    d.total ? ((100 * v) / d.total).toFixed(1) + "%" : "—";
  return (
    <>
      <div className="metrics">
        {["Total incidents", ...levels].map((s, i) => {
          const Icon = [Layers, OctagonAlert, TriangleAlert, CircleAlert, Info][
              i
            ],
            c = i ? color(s) : accent,
            v = i ? counts[i - 1].value : d.total;
          return (
            <button
              className="panel metric"
              key={s}
              onClick={() => go(1, i ? { severity: s } : {})}
            >
              <div>
                <Icon size={18} color={c} />
                {s}
              </div>
              <strong>{v.toLocaleString()}</strong>
              {i > 0 && <small>{pct(v)}</small>}
              <svg
                className="bars"
                width="68"
                height="34"
                viewBox="0 0 68 34"
                aria-hidden
              >
                {!i &&
                  d.trend.slice(-14).map((b: any, j: number) => {
                    let h =
                      (b.value /
                        Math.max(...d.trend.map((x: any) => x.value), 1)) *
                      32;
                    return (
                      <rect
                        key={j}
                        x={j * 5}
                        y={34 - h}
                        width="3"
                        height={h}
                        rx="1"
                        fill={c}
                        opacity={0.45 + j * 0.04}
                      />
                    );
                  })}
              </svg>
            </button>
          );
        })}
      </div>
      <div className="charts">
        <section className="panel">
          <h2>
            Incident trend
            <span className="legend">
              <i />
              Incidents
            </span>
          </h2>
          <div className="area">
            <ResponsiveContainer>
              <AreaChart
                data={d.trend}
                margin={{ right: 20, left: -17, top: 10, bottom: 0 }}
              >
                <defs>
                  <linearGradient id="trend-fill" x1="0" y1="0" x2="0" y2="1">
                    <stop stopColor="#1875b9" stopOpacity=".22" />
                    <stop offset="1" stopColor="#1875b9" stopOpacity=".01" />
                  </linearGradient>
                </defs>
                <CartesianGrid
                  vertical={false}
                  stroke="#d8e0e9"
                  strokeDasharray="4 4"
                />
                <XAxis
                  dataKey="key"
                  tickFormatter={(k) =>
                    Number(hours) > 24
                      ? stamp(new Date(k).toISOString()).slice(0, 6)
                      : stamp(new Date(k).toISOString(), true).slice(0, 5)
                  }
                  minTickGap={26}
                  tickMargin={10}
                  axisLine={false}
                  tickLine={false}
                />
                <YAxis
                  allowDecimals={false}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  contentStyle={{
                    background: "#ffffff",
                    border: "1px solid #cbd5e1",
                    borderRadius: 4,
                    color: "#202b38",
                  }}
                  labelFormatter={(k) =>
                    stamp(new Date(Number(k)).toISOString())
                  }
                />
                <Area
                  type="monotone"
                  name="Incidents"
                  dataKey="value"
                  stroke={accent}
                  strokeWidth={2.6}
                  fill="url(#trend-fill)"
                  isAnimationActive={false}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </section>
        <section className="panel">
          <h2>Severity distribution</h2>
          <div className="distribution">
            <div className="donut">
              <ResponsiveContainer>
                <PieChart>
                  <Pie
                    data={counts.filter((x) => x.value)}
                    dataKey="value"
                    nameKey="key"
                    innerRadius="73%"
                    outerRadius="96%"
                    paddingAngle={2}
                    stroke="none"
                    startAngle={90}
                    endAngle={-270}
                    isAnimationActive={false}
                  >
                    {counts
                      .filter((x) => x.value)
                      .map((x) => (
                        <Cell key={x.key} fill={color(x.key)} />
                      ))}
                  </Pie>
                </PieChart>
              </ResponsiveContainer>
              <div>
                <b>{d.total}</b>Total
              </div>
            </div>
            <div className="grow">
              {counts.map((x) => (
                <div className="key" key={x.key}>
                  <i style={{ color: color(x.key) }} />
                  {x.key}
                  <b>{x.value}</b>
                  <small>{pct(x.value)}</small>
                </div>
              ))}
            </div>
          </div>
        </section>
      </div>
      <section className="panel">
        <h2>
          Recent incidents
          <button className="link" onClick={() => go(1)}>
            View all <ArrowRight size={15} />
          </button>
        </h2>
        {recent.data ? (
          <Table items={recent.data.items} open={open} />
        ) : (
          <Wait r={recent} />
        )}
      </section>
      <div className="triplet">
        {["app", "source", "name"].map((k, i) => (
          <section className="panel" key={k}>
            <h2>
              {
                [
                  "Targeted applications",
                  "Top source IPs",
                  "Attack categories",
                ][i]
              }
            </h2>
            {d[k].slice(0, 5).map((x: any) => (
              <button
                className="rank"
                key={x.key}
                onClick={() => go(1, { [i === 2 ? "q" : k]: x.key })}
              >
                {x.key}
                <b>{x.value}</b>
                <span
                  style={{ width: (100 * x.value) / d[k][0].value + "%" }}
                />
              </button>
            ))}
            {!d[k].length && <p>Not available</p>}
          </section>
        ))}
      </div>
      <section className="panel">
        <h2>
          System health
          <button className="link" onClick={() => go(7)}>
            Details <ArrowRight size={15} />
          </button>
        </h2>
        <p>
          Agents active　
          {agents.data
            ? agents.data.filter((a: Row) => a.status === "active").length +
              " / " +
              agents.data.length
            : "Unavailable"}
        </p>
        {health.data ? (
          Object.keys(health.data)
            .slice(0, 4)
            .map((k) => (
              <p key={k}>
                {k}　<Status s={health.data[k]} />
              </p>
            ))
        ) : (
          <Wait r={health} />
        )}
      </section>
    </>
  );
}
function Incidents({ hours, open, filter }: Props) {
  const [q, set] = useState<Row>(filter),
    [search, change] = useState(filter.q || "");
  useEffect(() => {
    const t = setTimeout(() => update("q", search), 300);
    return () => clearTimeout(t);
  }, [search]);
  function update(k: string, v: string) {
    set((old) => ({ ...old, [k]: v, page: "1" }));
  }
  const params: Row = Object.fromEntries(
    Object.entries(q).filter(([, v]) => v),
  );
  for (const k of ["from", "to"])
    if (params[k])
      params[k] = new Date(params[k] + (utc ? "Z" : "")).toISOString();
  if (!params.from && !params.to) params.hours = hours;
  const r = useData("incidents", params),
    p = Number(q.page || 1);
  return (
    <section className="panel">
      <div className="filters">
        <input
          aria-label="Search"
          placeholder="Search incidents…"
          value={search}
          onChange={(e) => change(e.target.value)}
        />
        {Object.entries({
          severity: ["All severities", ...levels],
          sort: ["Sort by time", "name", "severity", "app"],
          dir: ["Descending", "asc"],
        }).map(([k, opts]) => (
          <select
            aria-label={k}
            key={k}
            value={q[k] || ""}
            onChange={(e) => update(k, e.target.value)}
          >
            {opts.map((o, i) => (
              <option key={o} value={i ? o : ""}>
                {o}
              </option>
            ))}
          </select>
        ))}
        {[
          "source",
          "app",
          "from",
          "to",
          ...(q.technique ? ["technique"] : []),
        ].map((k, i) => (
          <label key={k}>
            {i === 2 || i === 3 ? k + " " : ""}
            <input
              type={i === 2 || i === 3 ? "datetime-local" : "text"}
              placeholder={["Source IP", "Application", "", "", "Technique"][i]}
              value={q[k] || ""}
              onChange={(e) => update(k, e.target.value)}
            />
          </label>
        ))}
        <button
          onClick={() => {
            set({});
            change("");
          }}
        >
          Reset
        </button>
      </div>
      {r.data ? (
        <>
          <Table items={r.data.items} open={open} full />
          <div className="filters">
            {r.data.total} incidents · Page {p}
            <button
              disabled={p === 1}
              onClick={() => set({ ...q, page: String(p - 1) })}
            >
              <ChevronLeft />
            </button>
            <button
              disabled={p * 15 >= r.data.total || p >= 666}
              onClick={() => set({ ...q, page: String(p + 1) })}
            >
              <ChevronRight />
            </button>
          </div>
        </>
      ) : (
        <Wait r={r} />
      )}
    </section>
  );
}
function Technique({ r }: { r: Row }) {
  return /^T\d{4}(\.\d{3})?$/.test(r.technique) ? (
    <a
      className="link"
      target="_blank"
      rel="noreferrer"
      href={
        "https://attack.mitre.org/techniques/" +
        r.technique.replace(".", "/") +
        "/"
      }
    >
      {r.technique} {r.techniqueName} ↗
    </a>
  ) : (
    r.technique || "Unknown"
  );
}
function Intel({ r }: { r: Row }) {
  return (
    <>
      <p>
        VirusTotal · {r.reputation || "Unknown"}　 Malicious{" "}
        {r.malicious || "—"}　 Suspicious {r.suspicious || "—"}
      </p>
      <p>
        {[r.asn, r.organization, r.country, r.indicators]
          .filter(Boolean)
          .join(" · ") || "Not available"}
      </p>
      <p>Enriched {stamp(r.enriched)}</p>
    </>
  );
}
function Detail({
  id,
  close,
  open,
}: {
  id: string;
  close: () => void;
  open: Open;
}) {
  const data = useData("incidents/" + encodeURIComponent(id)),
    related = useData("incidents/" + encodeURIComponent(id) + "/related"),
    timeline = useData("incidents/" + encodeURIComponent(id) + "/events");
  const r = data.data as Row;
  useEffect(() => {
    const f = (e: KeyboardEvent) => {
      if (e.key === "Escape") close();
    };
    window.addEventListener("keydown", f);
    return () => window.removeEventListener("keydown", f);
  }, []);
  return (
    <div className="overlay" onClick={close}>
      <article key={id} onClick={(e) => e.stopPropagation()}>
        <h2>
          {id}
          <button aria-label="Close" onClick={close}>
            <X />
          </button>
        </h2>
        {!r ? (
          <Wait r={data} />
        ) : (
          <>
            <h1>{r.name || "Unknown"}</h1>
            <p>
              <Badge s={r.severity} />　<Status s={r.status} />
              　Rule {r.rule || "Unknown"}
            </p>
            {Object.entries({
              "6W analysis": {
                Who: [r.source, r.identity, r.attribution],
                What: [r.name, r.evidence],
                When: [stamp(r.time), r.duration],
                Where: [r.destination, r.host, r.app, r.endpoint, r.service],
                "Why (inference)": [r.weakness],
                How: [r.method, r.indicators],
              },
              "AI triage & response plan": {
                "What happened": [r.summary],
                "AI confidence": [r.confidence && r.confidence + "%"],
                Evidence: [r.evidence],
                "Possible weakness": [r.weakness],
                "Immediate containment": [r.containment],
                "Root-cause remediation": [r.fix],
                "Long-term prevention": [r.prevention],
                Verification: [r.verify],
              },
            }).map(([title, items]) => (
              <section key={title}>
                <h2>{title}</h2>
                {Object.entries(items).map(([label, arr]) => (
                  <p key={label}>
                    <b>{label}</b>
                    {arr.filter(Boolean).join(" · ") || "Not available"}
                  </p>
                ))}
              </section>
            ))}
            <h2>Attack timeline</h2>
            {timeline.data ? (
              timeline.data.items.map((x: Row) => (
                <p key={x.id}>
                  <b>{stamp(x.timestamp)}</b>
                  Rule {x.rule_id} (level {x.rule_level}) · {x.rule_description}
                  {x.source_ip ? " · " + x.source_ip : ""}
                </p>
              ))
            ) : (
              <Wait r={timeline} />
            )}
            <h2>MITRE ATT&CK & intelligence</h2>
            <p>
              {r.tactic || "Unknown"} · <Technique r={r} />
            </p>
            <Intel r={r} />
            <h2>Related alerts · {r.cycle || "Unknown cycle"}</h2>
            {related.data ? (
              <Table
                open={open}
                items={related.data.items.filter((x: Row) => x.id !== id)}
              />
            ) : (
              <Wait r={related} />
            )}
            <details>
              <summary>Raw Wazuh alert</summary>
              <pre>{r.raw || "Not available"}</pre>
            </details>
          </>
        )}
      </article>
    </div>
  );
}
function Login() {
  const [user, set] = useState<any>(),
    [error, E] = useState(""),
    [loading, L] = useState(true);
  useEffect(() => {
    api("session")
      .then(set)
      .catch(() => {})
      .finally(() => L(false));
  }, []);
  if (loading) return <div className="blank">Loading ARGUS…</div>;
  if (user) {
    csrf = user.csrf;
    return <App user={user} />;
  }
  return (
    <div className="login">
      <form
        className="panel"
        onSubmit={async (e) => {
          e.preventDefault();
          E("Signing in…");
          try {
            set(
              await api(
                "login",
                Object.fromEntries(new FormData(e.currentTarget)) as Row,
                true,
              ),
            );
          } catch (err: any) {
            E(err.message);
          }
        }}
      >
        <Brand />
        <h1>Sign in</h1>
        <label>
          Username
          <input required name="user" autoComplete="username" />
        </label>
        <label>
          Password
          <input
            required
            name="password"
            type="password"
            autoComplete="current-password"
          />
        </label>
        <button className="primary">
          Sign in <ArrowRight size={16} />
        </button>
        {error}
      </form>
    </div>
  );
}
function ResponseCenter() {
  const [rev, R] = useState(0),
    [msg, M] = useState("");
  const actions = useData("response/actions", { rev: String(rev) }),
    history = useData("response/history", { rev: String(rev) });
  async function act(x: Row) {
    const step = x.status === "Approved" ? "execute" : "approve";
    if (
      !confirm(
        "Confirm " + step + " — block " + x.target + " for " + x.incident + "?",
      )
    )
      return;
    try {
      M(
        await api(
          "response/" + x.actionId + "/" + step,
          { incident: x.incident, confirm: true },
          true,
        ),
      );
    } catch (err: any) {
      M(err.message);
    } finally {
      R(rev + 1);
    }
  }
  return (
    <>
      <section className="panel">
        <h2>Recommended responses</h2>
        <p>
          Review containment guidance before blocking a source. Approvals expire
          after 10 minutes. Showing eligible incidents among the latest 100
          events in 24 hours.
        </p>
        {msg && <p>{msg}</p>}
        {!actions.data ? (
          <Wait r={actions} />
        ) : !actions.data.length ? (
          <p>
            {preview
              ? "Response integration unavailable in preview."
              : "No eligible incidents."}
          </p>
        ) : (
          actions.data.map((x: Row) => (
            <div className="rank" key={x.actionId}>
              <strong>{x.incident}</strong> Block {x.target} ·{" "}
              {x.guide || "Review evidence"}
              <Status s={x.status} />
              {["Approved", "Pending", "Expired"].includes(x.status) && (
                <button className="primary" onClick={() => act(x)}>
                  {x.status === "Approved" ? "Execute" : "Approve"}
                </button>
              )}
            </div>
          ))
        )}
      </section>
      <section className="panel">
        <h2>Response history</h2>
        {history.data?.length ? (
          history.data.map((x: Row, i: number) => (
            <p key={i}>
              {stamp(x.time)} · {x.user} · {x.type} · {x.target} · {x.incident}{" "}
              · {x.status}
            </p>
          ))
        ) : history.data ? (
          <p>No recorded actions.</p>
        ) : (
          <Wait r={history} />
        )}
      </section>
    </>
  );
}
function More({ page, hours, open, go }: Props & { page: number }) {
  const [p, P] = useState(1),
    [search, S] = useState(""),
    [ip, V] = useState("");
  const path =
    page === 2 || page === 3
      ? "incidents"
      : page === 4
        ? "mitre/summary"
        : page === 5
          ? "agents"
          : "health/dependencies";
  const args: Row =
    page === 4
      ? { hours }
      : page < 4
        ? { hours, page: String(p), size: "30" }
        : {};
  if (ip) args.source = ip;
  const r = useData(path, args);
  const d = r.data;
  if (page === 7)
    return (
      <section className="panel">
        <h2>Service connectivity</h2>
        <div className="rank">
          Frontend
          <Status s="Connected" />
        </div>
        {d ? (
          Object.keys(d).map((k) => (
            <div key={k} className="rank">
              {k}
              <Status s={d[k]} />
            </div>
          ))
        ) : (
          <Wait r={r} />
        )}
        <p>
          Enrichment and Sheets reports come through n8n. Direct health checks
          for these services are unavailable.
        </p>
      </section>
    );
  if (page === 5)
    return (
      <section className="panel">
        <h2>Wazuh agents</h2>
        {!d ? (
          <Wait r={r} />
        ) : !d.length ? (
          <p>No agents found</p>
        ) : (
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  {[
                    "ID",
                    "Host",
                    "IP address",
                    "Operating system",
                    "Status",
                    "Last keepalive",
                    "Version",
                  ].map((s) => (
                    <th key={s}>{s}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {d.map((a: Row) => (
                  <tr key={a.id}>
                    <td>{a.id}</td>
                    <td>{a.name}</td>
                    <td>{a.ip || "Unknown"}</td>
                    <td>{a.os || "Unknown"}</td>
                    <td>
                      <Status s={a.status} />
                    </td>
                    <td>{stamp(a.lastKeepAlive)}</td>
                    <td>{a.version || "Unknown"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    );
  if (page === 4)
    return (
      <section className="panel">
        <h2>Observed techniques</h2>
        {!d ? (
          <Wait r={r} />
        ) : !d.technique.length ? (
          <p>No mapped techniques</p>
        ) : (
          d.technique.map((t: any) => (
            <div className="rank" key={t.key}>
              <Technique r={{ ...t.sample, technique: t.key }} />
              {t.sample?.tactic || "Unknown"}
              <button
                className="link"
                onClick={() => go(1, { technique: t.key })}
              >
                {t.value} incidents <ArrowRight size={15} />
              </button>
            </div>
          ))
        )}
      </section>
    );
  const groups = new Map<string, Row[]>();
  for (const x of d?.items || []) {
    const key = page === 2 ? x.cycle || x.id : x.source || x.id;
    groups.set(key, [...(groups.get(key) || []), x]);
  }
  return (
    <>
      {page === 3 && (
        <form
          className="filters panel"
          onSubmit={(e) => {
            e.preventDefault();
            P(1);
            V(search);
          }}
        >
          <input
            value={search}
            onChange={(e) => S(e.target.value)}
            placeholder="Filter by source IP"
          />
          <button>Apply</button>
        </form>
      )}
      {!d ? (
        <Wait r={r} />
      ) : (
        <>
          <div className="filters panel">
            {d.total} events · Grouped within page {p}
            <button disabled={p === 1} onClick={() => P(p - 1)}>
              Previous
            </button>
            <button
              disabled={p * 30 >= d.total || p >= 333}
              onClick={() => P(p + 1)}
            >
              Next
            </button>
          </div>
          {[...groups].map(([key, items]) => (
            <section key={key} className="panel">
              <h2>
                {key}
                <small>{items.length} events</small>
              </h2>
              {page === 2 ? (
                [...items].reverse().map((x) => (
                  <button
                    className="rank event"
                    key={x.id}
                    onClick={() => open(x)}
                  >
                    <i style={{ color: color(x.severity) }} />
                    {stamp(x.time)}
                    <strong>{x.stage || "Event"}</strong>
                    {x.name || "Unknown"}
                    <b className="link">{x.id}</b>
                  </button>
                ))
              ) : (
                <>
                  <Intel r={items[0]} />
                  <div className="filters">
                    {items.map((x) => (
                      <button key={x.id} onClick={() => open(x)}>
                        {x.id}
                      </button>
                    ))}
                  </div>
                </>
              )}
            </section>
          ))}
        </>
      )}
    </>
  );
}
function App({ user }: { user: any }) {
  const [page, set] = useState(0),
    [hours, H] = useState("24"),
    [filter, F] = useState<Row>({}),
    [id, I] = useState(""),
    [menu, M] = useState(false),
    [time, T] = useState(Date.now()),
    [zone, Z] = useState(false),
    [interval, A] = useState(120);
  tick = time;
  utc = zone;
  useEffect(() => {
    if (!interval) return;
    const t = setInterval(() => {
      if (!document.hidden) T(Date.now());
    }, interval * 1000);
    return () => clearInterval(t);
  }, [interval]);
  function go(n: number, q: Row = {}) {
    set(n);
    F(q);
    M(false);
    window.scrollTo(0, 0);
  }
  const open = (r: Row) => I(r.id),
    props = { open, go, hours, filter };
  return (
    <div className={menu ? "menu" : ""}>
      <aside>
        <Brand />
        {pages.map((s, i) => {
          const Icon = icons[i];
          return (
            <div key={s}>
              {[0, 5, 7].includes(i) && (
                <h4>
                  {i === 0 ? "Workspace" : i === 5 ? "Operations" : "System"}
                </h4>
              )}
              <button
                className={i === page ? "selected" : ""}
                onClick={() => go(i)}
              >
                <Icon size={18} />
                {s}
              </button>
            </div>
          );
        })}
        <footer>
          <div className="avatar">{user.user.slice(0, 2).toUpperCase()}</div>
          <div>
            {user.user}
            <small>Administrator</small>
          </div>
          {!preview && (
            <button
              aria-label="Log out"
              onClick={async () => {
                await api("logout", {}, true);
                location.reload();
              }}
            >
              <LogOut size={17} />
            </button>
          )}
        </footer>
      </aside>
      {menu && <div className="shade" onClick={() => M(false)} />}
      <main>
        <header>
          <button aria-label="Navigation" onClick={() => M(!menu)}>
            <PanelLeft size={18} />
          </button>
          <span>NimbusSOC</span>
          <ChevronRight size={14} />
          {pages[page]}
          <div className="grow" />
          {user.mock && (
            <span className="mock">
              <FlaskConical size={14} />
              Mock mode
            </span>
          )}
          <div className="clock" title="Last refresh">
            <RefreshCw size={14} />
            {stamp(new Date(time).toISOString(), true)} {zone ? "UTC" : "local"}
          </div>
        </header>
        <div className="content">
          <div className="title">
            <h1>{pages[page]}</h1>
            <div className="grow" />
            {page < 5 && (
              <label className="range">
                <CalendarDays size={16} />
                <select
                  aria-label="Time range"
                  value={hours}
                  onChange={(e) => H(e.target.value)}
                >
                  {["1", "6", "24", "72", "168", "720"].map((h) => (
                    <option key={h} value={h}>
                      Last{" "}
                      {Number(h) >= 72
                        ? Number(h) / 24 + " days"
                        : h + (h === "1" ? " hour" : " hours")}
                    </option>
                  ))}
                </select>
              </label>
            )}
            <button className="refresh" onClick={() => T(Date.now())}>
              <RefreshCw size={15} />
              Refresh
            </button>
          </div>
          {page === 0 ? (
            <Overview {...props} />
          ) : page === 1 ? (
            <Incidents {...props} />
          ) : page === 8 ? (
            <section className="panel">
              <h2>Display preferences</h2>
              <div className="filters">
                Time zone
                <select value={+zone} onChange={(e) => Z(!!+e.target.value)}>
                  <option value="0">Local</option>
                  <option value="1">UTC</option>
                </select>
                Auto-refresh
                <select value={interval} onChange={(e) => A(+e.target.value)}>
                  {[0, 60, 120, 300].map((v) => (
                    <option key={v} value={v}>
                      {v ? v + " seconds" : "Off"}
                    </option>
                  ))}
                </select>
              </div>
              <p>
                Changes apply to this tab. Integration settings are managed on
                the server.
              </p>
            </section>
          ) : page === 6 ? (
            <ResponseCenter />
          ) : (
            <More key={page + hours} {...props} page={page} />
          )}
        </div>
      </main>
      {id && <Detail id={id} close={() => I("")} open={open} />}
    </div>
  );
}
createRoot(document.getElementById("root")!).render(<Login />);
