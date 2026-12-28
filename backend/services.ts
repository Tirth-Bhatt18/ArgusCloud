import http, { type IncomingMessage } from "node:http";
import https from "node:https";
import { readFileSync } from "node:fs";
import { check, configured } from "./indexer.ts";
import { agents } from "./fixtures.ts";
const e = process.env;
export function remote(
  base: string,
  path: string,
  auth: string,
  method = "GET",
  payload?: object,
  ca?: string,
) {
  const origin = new URL(base),
    url = new URL(path, origin);
  const loopbackHttp = url.protocol === "http:" && url.hostname === "127.0.0.1";
  if (
    !path.startsWith("/") ||
    url.origin !== origin.origin ||
    (url.protocol !== "https:" && !loopbackHttp) ||
    url.username ||
    url.password
  )
    throw Error("Invalid endpoint");
  return new Promise<any>((resolve, reject) => {
    const options = {
        method,
        signal: AbortSignal.timeout(Number(e.TIMEOUT_MS || 6000)),
        headers: {
          ...(auth ? { Authorization: auth } : {}),
          "Content-Type": "application/json",
        },
      },
      receive = (res: IncomingMessage) => {
        let body = "";
        res.setEncoding("utf8");
        res.on("error", reject);
        res.on("data", (chunk) => {
          body += chunk;
          if (body.length > 4000000) res.destroy(Error("Response too large"));
        });
        res.on("end", () => {
          const status = res.statusCode || 0;
          if (status < 200 || status >= 300)
            return reject({ statusCode: status });
          try {
            resolve(JSON.parse(body));
          } catch {
            resolve(body);
          }
        });
      },
      req =
        origin.protocol === "https:"
          ? https.request(
              url,
              {
                ...options,
                ca: ca ? readFileSync(ca) : undefined,
                rejectUnauthorized: true,
              },
              receive,
            )
          : http.request(url, options, receive);
    req.on("error", reject);
    req.end(payload ? JSON.stringify(payload) : undefined);
  });
}
export const managerConfigured = !!(
  e.MANAGER_URL &&
  e.MANAGER_CA &&
  e.MANAGER_AUTH_PATH &&
  e.MANAGER_AGENTS_PATH &&
  e.MANAGER_USER &&
  e.MANAGER_PASSWORD
);
export function parseAgents(body: any) {
  const items = body?.data?.affected_items;
  if (
    body.error !== 0 ||
    !Array.isArray(items) ||
    items.some(
      (a: any) =>
        typeof a.id !== "string" ||
        typeof a.status !== "string" ||
        typeof a.name !== "string",
    )
  )
    throw Error("Unexpected Manager schema");
  return items.map((a: any) => ({
    id: a.id,
    name: a.name,
    ip: a.ip,
    os: a.os?.name,
    status: a.status,
    lastKeepAlive: a.lastKeepAlive,
    version: a.version,
  }));
}
export async function inspectManager() {
  if (!managerConfigured) throw Error("Manager configuration required");
  const call = (path: string, auth: string, m = "GET") =>
    remote(e.MANAGER_URL!, path, auth, m, undefined, e.MANAGER_CA);
  const data = await call(
    e.MANAGER_AUTH_PATH!,
    "Basic " +
      Buffer.from(e.MANAGER_USER + ":" + e.MANAGER_PASSWORD).toString("base64"),
    "POST",
  );
  const token = data?.data?.token || data;
  if (typeof token !== "string" || !token.trim()) throw Error("No token");
  const result = await call(e.MANAGER_AGENTS_PATH!, "Bearer " + token.trim());
  const rows = parseAgents(result);
  if (result.data.total_affected_items > rows.length)
    throw Error("Agent response truncated. Adjust agent endpoint limit.");
  return rows;
}
export async function getAgents() {
  if (e.MODE === "mock") return agents;
  if (!e.MANAGER_VERIFIED_VERSION || !managerConfigured)
    throw Error("Not configured");
  return inspectManager();
}
export async function status(fn: () => Promise<unknown>) {
  try {
    await fn();
    return "Connected";
  } catch (err: any) {
    const code = err.statusCode || err.meta?.statusCode;
    if ([401, 403].includes(code)) return "Authentication failure";
    if (
      /CERT|TLS|SELF_SIGNED|ISSUER|verify|certificate/i.test(
        [err.code, err.message, err.meta?.body?.message].join(" "),
      )
    )
      return "Certificate verification failure";
    return "Disconnected";
  }
}
export async function health() {
  const live = e.MODE !== "mock",
    off = "Not configured";
  const [idx, manager, n8n] = await Promise.all([
    live && configured && e.FIELD_MAP ? status(check) : off,
    live && managerConfigured && e.MANAGER_VERIFIED_VERSION
      ? status(getAgents)
      : off,
    live && e.N8N_URL && e.N8N_HEALTH_PATH
      ? status(() => remote(e.N8N_URL!, e.N8N_HEALTH_PATH!, ""))
      : off,
  ]);
  return {
    Backend: "Connected",
    Indexer: idx,
    "Wazuh Manager": manager,
    n8n,
    "Google Sheets": off,
    "Threat intelligence": off,
  };
}
