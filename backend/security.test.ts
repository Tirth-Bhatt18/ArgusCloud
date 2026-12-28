import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
process.env.STATE_DIR = mkdtempSync(tmpdir() + "/argus-");
process.env.MODE = "mock";
process.env.ORIGIN = "http://127.0.0.1:3000";
const { app } = await import("./server.ts");
const { createAdmin } = await import("./auth.ts");
const { allowed, result } = await import("./response.ts");
test("policy rejects private, malformed, denied and unlisted addresses", () => {
  for (const ip of ["10.0.0.1", "127.0.0.1", "::1", "bad", "169.254.169.254"])
    assert.equal(allowed(ip, ip), false);
  assert.equal(allowed("8.8.8.8", "8.8.8.8", "8.8.8.8"), false);
  assert.equal(allowed("8.8.8.8", "", ""), false);
  assert.equal(allowed("8.8.8.8", "8.8.8.8", ""), true);
});
test("only explicit matching n8n result is accepted", () => {
  assert.equal(result({ status: "succeeded" }, "abc"), "Unknown");
  assert.equal(result({ status: "failed", actionId: "abc" }, "abc"), "Failed");
  assert.equal(
    result({ status: "succeeded", actionId: "abc" }, "abc"),
    "Succeeded",
  );
});
test("login, headers, CSRF, authorization, filters and session revocation", async (t) => {
  const server = app.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => {
    server.close();
    rmSync(process.env.STATE_DIR!, { recursive: true });
  });
  const url = "http://127.0.0.1:" + (server.address() as any).port + "/api/";
  let cookie = "",
    csrf = "";
  function request(path: string, body?: object) {
    return fetch(url + path, {
      method: body ? "POST" : "GET",
      headers: {
        cookie,
        origin: process.env.ORIGIN!,
        "Content-Type": "application/json",
        "X-CSRF-Token": csrf,
      },
      body: JSON.stringify(body),
    });
  }
  const password = randomUUID();
  await createAdmin("test", password);
  assert.equal((await request("health")).status, 200);
  assert.equal((await request("incidents")).status, 401);
  assert.equal(
    (await request("login", { user: "test", password: "wrong" })).status,
    401,
  );
  const login = await request("login", { user: "test", password });
  assert.match(login.headers.get("set-cookie")!, /HttpOnly; SameSite=Strict/);
  assert.ok(login.headers.has("content-security-policy"));
  cookie = login.headers.get("set-cookie")!.split(";")[0];
  assert.equal((await request("incidents?source=bad")).status, 400);
  assert.equal((await request("incidents?page=0")).status, 400);
  for (const p of [
    "session",
    "health/dependencies",
    "dashboard/summary?hours=24",
    "agents",
    "incidents",
    "incidents/INC-6842",
    "incidents/INC-6842/related",
    "cycles/CYC-0-0",
    "mitre/summary",
    "threat-intelligence/203.0.113.42",
    "response/actions",
    "response/history",
  ])
    assert.equal((await request(p)).status, 200, p);
  assert.equal((await request("logout", {})).status, 403);
  csrf = (await login.json()).data.csrf;
  assert.equal((await request("response/abc/execute", {})).status, 503);
  assert.equal((await request("logout", {})).status, 200);
  assert.equal((await request("session")).status, 401);
});
