import { Router } from "express";
import { createHash } from "node:crypto";
import { isIPv4 } from "node:net";
import ipaddr from "ipaddr.js";
import { appendFileSync, existsSync, readFileSync } from "node:fs";
import { directory, mock } from "./auth.ts";
import { remote } from "./services.ts";
import { read } from "./api.ts";
import type { Row } from "./fixtures.ts";
const e = process.env,
  file = directory + (mock ? "/mock.jsonl" : "/responses.jsonl");
export function allowed(
  ip: string,
  allow = e.ALLOW_IPS || "",
  deny = e.DENY_IPS || "",
) {
  return (
    isIPv4(ip) &&
    ipaddr.parse(ip).range() === "unicast" &&
    allow
      .split(",")
      .map((x) => x.trim())
      .includes(ip) &&
    !deny
      .split(",")
      .map((x) => x.trim())
      .includes(ip)
  );
}
export function result(body: any, id: string) {
  if (body?.actionId !== id) return "Unknown";
  return body.status === "succeeded"
    ? "Succeeded"
    : body.status === "failed"
      ? "Failed"
      : "Unknown";
}
const history: Row[] = existsSync(file)
  ? readFileSync(file, "utf8")
      .trim()
      .split("\n")
      .filter(Boolean)
      .map((s) => JSON.parse(s))
  : [];
const latest = (id: string) => history.findLast((x) => x.actionId === id);
function record(action: Row, user: string, status: string) {
  const event = { ...action, user, status, time: new Date().toISOString() };
  appendFileSync(file, JSON.stringify(event) + "\n", {
    mode: 0o600,
    flush: true,
  });
  history.push(event);
}
function action(r: Row) {
  const type = "block_source_ip",
    incident = r.id,
    target = r.source,
    actionId = createHash("sha256")
      .update(JSON.stringify([type, incident, target, r.time]))
      .digest("hex");
  return { actionId, type, incident, target };
}
const enabled = !!(
  !mock &&
  e.N8N_URL &&
  e.N8N_TOKEN &&
  e.N8N_RESPONSE_PATH &&
  e.ALLOW_IPS
);
const valid = (r: Row) =>
  !!r.time &&
  Date.parse(r.time) >= Date.now() - 86400000 &&
  Date.parse(r.time) <= Date.now() &&
  !!r.source &&
  ["Critical", "High"].includes(r.severity) &&
  r.status !== "Resolved";
export const response = Router();
response.get("/history", (_, res) =>
  res.json({ data: history.slice(-100).reverse() }),
);
response.get("/actions", async (_, res) => {
  const page: any = await read("incidents", { hours: "24", size: "100" });
  res.json({
    data: page.items.filter(valid).map((r: Row) => {
      const a = action(r),
        last = latest(a.actionId);
      return {
        ...a,
        guide: r.containment,
        status: !enabled
          ? "Unavailable"
          : !allowed(a.target)
            ? "Outside policy"
            : last?.status === "Approved" &&
                Date.now() - Date.parse(last.time) > 600000
              ? "Expired"
              : last?.status || "Pending",
      };
    }),
  });
});
response.post("/:actionId/:step", async (req, res) => {
  const { step, actionId } = req.params;
  const { incident, confirm } = req.body || {};
  if (!enabled) return res.status(503).json({ error: "Response unavailable" });
  if (
    !["approve", "execute"].includes(step) ||
    typeof incident !== "string" ||
    !/^[-\w.:]{1,200}$/.test(incident) ||
    confirm !== true
  )
    return res
      .status(400)
      .json({ error: "Confirmation and incident required" });
  const r: any = await read("incidents/" + incident);
  if (!r || !valid(r) || !allowed(r.source) || action(r).actionId !== actionId)
    return res.status(403).json({ error: "Outside response policy" });
  const a = action(r),
    last = latest(actionId),
    user = res.locals.user;
  const approved =
    last?.status === "Approved" &&
    Date.now() - Date.parse(last.time) <= 600000 &&
    last.user === user;
  if (
    step === "approve" &&
    (!last || (last.status === "Approved" && !approved))
  ) {
    record(a, user, "Approved");
    return res.json({ data: "Approved" });
  }
  if (step !== "execute" || !approved)
    return res
      .status(409)
      .json({ error: "Missing, expired or consumed approval" });
  record(a, user, "Dispatched");
  let status = "Unknown";
  try {
    status = result(
      await remote(
        e.N8N_URL!,
        e.N8N_RESPONSE_PATH!,
        "Bearer " + e.N8N_TOKEN,
        "POST",
        { ...a, approvedBy: user },
      ),
      actionId,
    );
  } catch {}
  record(a, user, status);
  res.json({ data: status });
});
