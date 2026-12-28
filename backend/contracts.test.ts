import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { createServer } from "node:https";
import { setDefaultCACertificates } from "node:tls";
import { once } from "node:events";
import { tmpdir } from "node:os";
import { randomUUID } from "node:crypto";
test(
  "loopback TLS contracts, live gate, approval, webhook and replay prevention",
  { skip: process.platform === "win32" },
  async (t) => {
    const dir = mkdtempSync(tmpdir() + "/contracts-");
    t.after(() => rmSync(dir, { recursive: true }));
    const ca = dir + "/test.crt",
      key = dir + "/test.key";
    execFileSync(
      "openssl",
      [
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-subj",
        "/CN=localhost",
        "-addext",
        "subjectAltName=IP:127.0.0.1",
        "-keyout",
        key,
        "-out",
        ca,
        "-days",
        "1",
      ],
      { stdio: "ignore" },
    );
    setDefaultCACertificates([readFileSync(ca, "utf8")]);
    const fields = [
      "time",
      "app",
      "severity",
      "source",
      "name",
      "technique",
      "cycle",
    ];
    const map = Object.fromEntries(fields.map((k) => [k, k]));
    writeFileSync(dir + "/map.json", JSON.stringify(map));
    const hit = {
      _id: "case1",
      _source: {
        time: new Date().toISOString(),
        source: "8.8.8.8",
        severity: "Critical",
        name: "Test",
      },
    };
    let calls = 0;
    const stub = createServer(
      { key: readFileSync(key), cert: readFileSync(ca) },
      async (req, res) => {
        res.setHeader("Content-Type", "application/json");
        let body = "";
        for await (const chunk of req) body += chunk;
        const send = (o: unknown) => res.end(JSON.stringify(o));
        const path = req.url!.split("?")[0];
        if (path === "/auth") return send({ data: { token: "testtoken" } });
        if (
          path === "/agents" &&
          req.headers.authorization === "Bearer testtoken"
        )
          return send({
            error: 0,
            data: {
              affected_items: [{ id: "1", name: "host", status: "active" }],
            },
          });
        if (path === "/hook" && req.headers.authorization === "Bearer local") {
          calls++;
          return send({
            actionId: JSON.parse(body).actionId,
            status: "succeeded",
          });
        }
        if (path.endsWith("_mapping"))
          return send({
            test: {
              mappings: {
                properties: Object.fromEntries(
                  fields.map((k) => [
                    k,
                    { type: k === "time" ? "date" : "keyword" },
                  ]),
                ),
              },
            },
          });
        if (path.endsWith("_search"))
          return send({
            _shards: { failed: 0 },
            hits: { total: { value: 1 }, hits: [hit] },
          });
        if (path.endsWith("case1")) return send(hit);
        res.statusCode = 404;
        send({});
      },
    );
    stub.listen(0, "127.0.0.1");
    await once(stub, "listening");
    t.after(() => {
      stub.close();
      stub.closeAllConnections();
    });
    const base = "https://127.0.0.1:" + (stub.address() as any).port;
    Object.assign(process.env, {
      STATE_DIR: dir,
      MODE: "live",
      ORIGIN: base,
      INDEX_URL: base,
      INDEX_CA: ca,
      INDEX_USER: "tester",
      INDEX_PASSWORD: "test",
      INDEX_NAME: "test",
      FIELD_MAP: dir + "/map.json",
      MANAGER_URL: base,
      MANAGER_AUTH_PATH: "/auth",
      MANAGER_AGENTS_PATH: "/agents",
      MANAGER_CA: ca,
      MANAGER_USER: "tester",
      MANAGER_PASSWORD: "test",
      MANAGER_VERIFIED_VERSION: "test",
      N8N_URL: base,
      N8N_TOKEN: "local",
      N8N_RESPONSE_PATH: "/hook",
      ALLOW_IPS: "8.8.8.8",
      DENY_IPS: "",
    });
    const { app } = await import("./server.ts");
    const { createAdmin } = await import("./auth.ts");
    const password = randomUUID();
    await createAdmin("operator", password);
    const server = app.listen(0, "127.0.0.1");
    await once(server, "listening");
    t.after(() => {
      server.close();
    });
    const url = "http://127.0.0.1:" + (server.address() as any).port + "/api/";
    const headers: Record<string, string> = {
      origin: base,
      "Content-Type": "application/json",
    };
    const call = (p: string, data?: object) =>
      fetch(url + p, {
        headers,
        method: data ? "POST" : "GET",
        body: JSON.stringify(data),
      });
    const login = await call("login", { user: "operator", password });
    assert.match(login.headers.get("set-cookie")!, /Secure/);
    headers.cookie = login.headers.get("set-cookie")!.split(";")[0];
    headers["x-csrf-token"] = (await login.json()).data.csrf;
    assert.equal((await (await call("agents")).json()).data[0].name, "host");
    const actions = await (await call("response/actions")).json();
    assert.ok(actions.data);
    const prefix = "response/" + actions.data[0].actionId + "/";
    const params = { incident: "case1", confirm: true };
    assert.equal((await call(prefix + "execute", params)).status, 409);
    assert.equal(
      (await call(prefix + "approve", { ...params, confirm: false })).status,
      400,
    );
    assert.equal((await call(prefix + "approve", params)).status, 200);
    assert.equal(calls, 0);
    assert.equal(
      (await (await call(prefix + "execute", params)).json()).data,
      "Succeeded",
    );
    assert.equal((await call(prefix + "execute", params)).status, 409);
    assert.equal(calls, 1);
    assert.equal(
      (await (await call("response/history")).json()).data.length,
      3,
    );
  },
);
