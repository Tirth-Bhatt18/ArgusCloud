import { Client } from "@opensearch-project/opensearch";
import { readFileSync } from "node:fs";
import { fields, type Row } from "./fixtures.ts";
const e = process.env,
  index = e.INDEX_NAME || "nimbus-triage";
export const configured = !!(
  e.INDEX_URL &&
  e.INDEX_CA &&
  e.INDEX_USER &&
  e.INDEX_PASSWORD
);
let client: Client;
function db() {
  if (
    !configured ||
    !/^https:\/\//.test(e.INDEX_URL!) ||
    e.INDEX_USER?.toLowerCase() === "admin" ||
    !/^[a-z0-9][a-z0-9_-]*$/.test(index)
  )
    throw Error("Configuration required");
  return (client ??= new Client({
    node: e.INDEX_URL!,
    auth: { username: e.INDEX_USER!, password: e.INDEX_PASSWORD! },
    ssl: { ca: readFileSync(e.INDEX_CA!), rejectUnauthorized: true },
    requestTimeout: Number(e.TIMEOUT_MS || 6000),
    maxRetries: 0,
  }));
}
export async function inspect() {
  const mapping = (await db().indices.getMapping({ index })).body;
  const samples = (
    await db().search({ index, body: { size: 5, track_total_hits: false } })
  ).body.hits.hits;
  return { mapping, samples };
}
let map: Row = {};
let ready = false;
export async function check() {
  if (!e.FIELD_MAP) throw Error("Mapping required");
  const { mapping, samples } = await inspect();
  const next: Row = JSON.parse(readFileSync(e.FIELD_MAP, "utf8"));
  for (const key of ["time"]) if (!next[key]) throw Error("Missing " + key);
  for (const [k, path] of Object.entries(next)) {
    if (!fields.includes(k) || !/^[@\w-]+(\.[@\w-]+)*$/.test(path))
      throw Error("Invalid field " + k);
    for (const m of Object.values(mapping) as any[]) {
      const node = path
        .split(".")
        .reduce((n, f) => n?.properties?.[f] || n?.fields?.[f], m.mappings);
      if (
        !node ||
        (k === "time"
          ? node.type !== "date"
          : [
              "severity",
              "source",
              "app",
              "name",
              "technique",
              "cycle",
            ].includes(k) && !["keyword", "ip"].includes(node.type))
      )
        throw Error("Check mapping for " + k);
    }
  }
  if (
    !samples.some((h: any) =>
      Number.isFinite(Date.parse(normalize(h, next).time)),
    )
  )
    throw Error("Check sample timestamps");
  map = next;
  ready = true;
}
export function normalize(h: any, m: Row) {
  const row: Row = { id: h._id };
  for (const [k, path] of Object.entries(m)) {
    const v = path
      .replace(/\.keyword$/, "")
      .split(".")
      .reduce((a, b) => a?.[b], h._source);
    if (v != null)
      row[k] =
        k === "time" && typeof v === "number"
          ? new Date(v).toISOString()
          : clean(v);
  }
  return row;
}
export async function query(path: string, q: Row) {
  if (!ready) await check();
  if (path.startsWith("incidents/")) {
    const hit = await db().get({
      index,
      id: path.slice(10),
      _source_includes: Object.values(map).map((s) =>
        s.replace(/\.keyword$/, ""),
      ),
    });
    return normalize(hit.body, map);
  }
  const summary = path === "dashboard/summary" || path === "mitre/summary";
  const hours = Number(q.hours || 24),
    end = Date.now(),
    start = end - hours * 3600000;
  const filter: any[] = [];
  for (const k of ["source", "severity", "app", "cycle", "technique"])
    if (q[k] && !map[k]) filter.push({ match_none: {} });
    else if (q[k]) filter.push({ term: { [map[k]]: q[k] } });
  if (q.hours || q.from || q.to)
    filter.push({
      range: {
        [map.time]: {
          gte: q.from || (q.hours ? start : undefined),
          lte: q.to || end,
        },
      },
    });
  if (
    q.q &&
    !map.name &&
    !map.source &&
    !map.app &&
    !map.technique &&
    !map.rule &&
    !map.summary
  )
    filter.push({ ids: { values: [q.q] } });
  else if (q.q)
    filter.push({
      bool: {
        should: [
          { ids: { values: [q.q] } },
          {
            multi_match: {
              query: q.q,
              fields: ["name", "source", "app", "technique", "rule", "summary"]
                .map((k) => map[k])
                .filter(Boolean),
              lenient: true,
            },
          },
        ],
      },
    });
  const size = Number(q.size || 15),
    aggs: any = {};
  if (path === "mitre/summary" && map.technique) {
    const include = [map.techniqueName, map.tactic]
      .filter(Boolean)
      .map((x) => x.replace(/\.keyword$/, ""));
    aggs.technique = {
      terms: { field: map.technique, size: 1000 },
      aggs: {
        example: {
          top_hits: { size: 1, _source: include.length ? include : false },
        },
      },
    };
  } else if (path === "dashboard/summary") {
    for (const k of ["name", "severity", "source", "app"])
      if (map[k]) aggs[k] = { terms: { field: map[k], size: 10 } };
    aggs.trend = {
      date_histogram: {
        field: map.time,
        fixed_interval: hours * 150 + "s",
        min_doc_count: 0,
        extended_bounds: { min: start, max: end },
      },
    };
  }
  const body: any = {
    query: { bool: { filter } },
    track_total_hits: true,
    size: summary ? 0 : size,
    from: summary ? 0 : (Number(q.page || 1) - 1) * size,
    sort: [{ [map[q.sort || "time"] || map.time]: q.dir || "desc" }],
    _source: Object.entries(map)
      .filter(([k]) => k !== "raw")
      .map(([, v]) => v.replace(/\.keyword$/, "")),
    aggs,
  };
  const data: any = (await db().search({ index, body })).body;
  if (data.timed_out || data._shards.failed) throw Error("Incomplete result");
  const total = data.hits.total.value;
  if (!summary)
    return { total, items: data.hits.hits.map((h: any) => normalize(h, map)) };
  return {
    total,
    app: [],
    source: [],
    name: [],
    technique: [],
    severity: [],
    ...Object.fromEntries(
      Object.keys(aggs).map((k) => [
        k,
        data.aggregations[k].buckets.map((b: any) => ({
          key: b.key,
          value: b.doc_count,
          sample: b.example
            ? normalize(b.example.hits.hits[0], map)
            : undefined,
        })),
      ]),
    ),
  };
}
export async function events(id: string) {
  const data: any = (
    await db().search({
      index: e.INDEX_EVENTS_NAME || "nimbus-events",
      body: {
        size: 200,
        query: { term: { incident_id: id } },
        sort: [{ timestamp: "asc" }],
        _source: ["timestamp", "rule_id", "rule_description", "rule_level", "source_ip", "full_log"],
      },
    })
  ).body;
  return data.hits.hits.map((h: any) => ({
    id: h._id,
    ...Object.fromEntries(
      Object.entries(h._source).map(([k, v]) => [k, clean(v)]),
    ),
  }));
}
function clean(value: unknown): string {
  const text =
    typeof value === "object"
      ? JSON.stringify(
          value,
          (key, v) =>
            /password|passwd|secret|authorization|token|cookie|api.?key|private.?key|credential/i.test(
              key,
            )
              ? "[redacted]"
              : v,
          2,
        )
      : String(value);
  return text
    .replace(/(?:bearer|basic)\s+\S+/gi, "[redacted]")
    .replace(
      /((?:password|secret|token|api.?key|cookie)\s*[=:]\s*)[^&\s]+/gi,
      "$1[redacted]",
    );
}
