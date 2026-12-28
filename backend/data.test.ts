import test from "node:test";
import assert from "node:assert/strict";
import { normalize } from "./indexer.ts";
import { fixtures } from "./fixtures.ts";
test("nested fields and missing properties", () =>
  assert.deepEqual(
    normalize(
      { _id: "a", _source: { a: { b: "value" } } },
      { name: "a.b.keyword", source: "missing" },
    ),
    { id: "a", name: "value" },
  ));
test("filters, paging, counts", () => {
  const data: any = fixtures("incidents", {
    hours: "24",
    severity: "High",
    page: "2",
    size: "5",
  });
  assert.equal(data.items.length, 5);
  assert.ok(data.items.every((r: any) => r.severity === "High"));
  const s: any = fixtures("dashboard/summary", { hours: "24" });
  assert.equal(s.severity.find((x: any) => x.key === "High").value, data.total);
});
import { parseAgents, status } from "./services.ts";
test("manager schema fails closed", () => {
  assert.throws(() => parseAgents({ data: {} }));
  assert.equal(
    "secret" in
      parseAgents({
        error: 0,
        data: {
          affected_items: [
            { id: "001", name: "test", status: "active", secret: "never" },
          ],
        },
      })[0],
    false,
  );
});
test("health distinguishes TLS and access errors", async () => {
  assert.equal(
    await status(() =>
      Promise.reject({ code: "ERR_TLS_CERT_ALTNAME_INVALID" }),
    ),
    "Certificate verification failure",
  );
  assert.equal(
    await status(() => Promise.reject({ statusCode: 403 })),
    "Authentication failure",
  );
});
test("Wazuh timestamp and nested raw redaction", () => {
  const row = normalize(
    {
      _id: "1",
      _source: {
        "@timestamp": 1704067200000,
        event: { api_key: "sensitive", rule: "safe" },
      },
    },
    { time: "@timestamp", raw: "event" },
  );
  assert.equal(row.time, "2024-01-01T00:00:00.000Z");
  assert.ok(!row.raw.includes("sensitive") && row.raw.includes("safe"));
});
