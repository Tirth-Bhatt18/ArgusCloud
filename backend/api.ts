import express from "express";
import { isIP } from "node:net";
import { fixtures, type Row, levels } from "./fixtures.ts";
import { query, events } from "./indexer.ts";
export const router = express.Router();
export const read = async (p: string, q: Row = {}) =>
  process.env.MODE === "mock" ? fixtures(p, q) : query(p, q);
router.get("/incidents/:id/events", async (req, res) => {
  const id = String(req.params.id);
  if (!/^[\w.:-]{1,200}$/.test(id))
    return res.status(400).json({ error: "Invalid incident id" });
  res.json({
    data: { items: process.env.MODE === "mock" ? [] : await events(id) },
  });
});
router.get(
  [
    "/dashboard/summary",
    "/mitre/summary",
    "/incidents",
    "/incidents/:id",
    "/incidents/:id/related",
    "/cycles/:cycle",
    "/threat-intelligence/:ip",
  ],
  async (req, res) => {
    const q = { ...req.query } as Row;
    const { cycle, ip, id } = req.params as Row;
    let path = req.path.slice(1);
    if (ip) {
      q.source = ip;
      path = "incidents";
    }
    if (cycle) {
      q.cycle = cycle;
      path = "incidents";
    }
    if (
      Object.entries(q).some(
        ([k, v]) =>
          ![
            "hours",
            "page",
            "size",
            "sort",
            "dir",
            "q",
            "severity",
            "source",
            "cycle",
            "technique",
            "app",
            "from",
            "to",
          ].includes(k) ||
          typeof v !== "string" ||
          v.length > 200,
      ) ||
      (q.hours && !["1", "6", "24", "72", "168", "720"].includes(q.hours)) ||
      (q.size && !/^(?:[1-9]|[1-9]\d|100)$/.test(q.size)) ||
      (q.page && !/^[1-9]\d{0,3}$/.test(q.page)) ||
      Number(q.page || 1) * Number(q.size || 15) > 10000 ||
      (q.source && !isIP(q.source)) ||
      (q.severity && !levels.includes(q.severity)) ||
      (q.sort && !["time", "severity", "name", "app"].includes(q.sort)) ||
      (q.dir && !["asc", "desc"].includes(q.dir)) ||
      [q.from, q.to].some((x) => x && !Number.isFinite(Date.parse(x))) ||
      (id && !/^[\w.:-]{1,200}$/.test(id))
    )
      return res
        .status(400)
        .json({ error: "Check filter values or narrow the date range" });
    if (path.endsWith("/related")) {
      const hit: any = await read("incidents/" + id);
      if (!hit) return res.status(404).json({ error: "Not found" });
      if (!hit.cycle) return res.json({ data: { items: [], total: 0 } });
      q.cycle = hit.cycle;
      path = "incidents";
    }
    if (path.endsWith("summary")) {
      q.hours = q.hours || "24";
      delete q.from;
      delete q.to;
    }
    const data = await read(path, q);
    if (!data) return res.status(404).json({ error: "Not found" });
    res.json({ data });
  },
);
