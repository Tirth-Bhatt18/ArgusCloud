import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { once } from "node:events";
import { remote } from "./services.ts";

test("HTTP upstream requests are restricted to IPv4 loopback", async (t) => {
  const stub = createServer((_, res) =>
    res.end(JSON.stringify({ status: "ok" })),
  );
  stub.listen(0, "127.0.0.1");
  await once(stub, "listening");
  t.after(() => {
    stub.close();
    stub.closeAllConnections();
  });
  const base = "http://127.0.0.1:" + (stub.address() as any).port;
  assert.deepEqual(await remote(base, "/health", ""), { status: "ok" });
  assert.throws(
    () => remote("http://192.0.2.1:5678", "/health", ""),
    /Invalid endpoint/,
  );
});
