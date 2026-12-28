import { scrypt, randomBytes, timingSafeEqual } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { Router } from "express";
import { rateLimit } from "express-rate-limit";
const e = process.env;
export const directory = e.STATE_DIR || "./state",
  mock = e.MODE === "mock";
const origin = e.ORIGIN || "http://127.0.0.1:3000";
const secure = !mock || origin.startsWith("https:");
const cookie = secure ? "__Host-argus" : "argus";
const ttl = 8 * 3600000;
const options = {
  secure,
  httpOnly: true,
  sameSite: "strict" as const,
  path: "/",
};
const token = () => randomBytes(32).toString("hex");
const hash = (password: string, salt: string) =>
  new Promise<Buffer>((resolve, reject) =>
    scrypt(
      password,
      salt,
      64,
      { N: 131072, r: 8, p: 1, maxmem: 192 * 1024 ** 2 },
      (err, v) => (err ? reject(err) : resolve(v)),
    ),
  );
export async function createAdmin(user: string, password: string) {
  if (
    !/^[\w.-]{2,48}$/.test(user) ||
    password.length < 15 ||
    password.length > 256
  )
    throw Error(
      "Use a 2–48 character username and a 15–256 character password",
    );
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  const salt = token();
  writeFileSync(
    directory + "/admin.json",
    JSON.stringify({
      user,
      salt,
      hash: (await hash(password, salt)).toString("hex"),
    }),
    { mode: 0o600, flag: "wx" },
  );
}
const sessions = new Map<
  string,
  { user: string; csrf: string; expires: number }
>();
export const auth = Router();
auth.use((req, res, next) => {
  if (
    req.method !== "GET" &&
    (req.get("origin") !== origin || !req.is("application/json"))
  )
    return res.status(403).json({ error: "Invalid origin or content type" });
  next();
});
let busy = false;
auth.post(
  "/login",
  rateLimit({
    limit: 8,
    windowMs: 900000,
    skipSuccessfulRequests: true,
    message: { error: "Too many attempts. Try later." },
  }),
  async (req, res) => {
    const { user, password } = req.body || {};
    if (
      typeof user !== "string" ||
      typeof password !== "string" ||
      password.length > 256
    )
      return res.status(400).json({ error: "Invalid credentials" });
    if (busy) return res.status(429).json({ error: "Login busy. Try again." });
    busy = true;
    try {
      const account = JSON.parse(
        readFileSync(directory + "/admin.json", "utf8"),
      );
      const ok =
        timingSafeEqual(
          await hash(password, account.salt),
          Buffer.from(account.hash, "hex"),
        ) && user === account.user;
      console.log(JSON.stringify({ event: "login", ok, time: new Date() }));
      if (!ok) return res.status(401).json({ error: "Invalid credentials" });
      const id = token(),
        session = { user, csrf: token(), expires: Date.now() + ttl };
      if (sessions.size >= 50) sessions.delete(sessions.keys().next().value!);
      sessions.set(id, session);
      res
        .cookie(cookie, id, { ...options, maxAge: ttl })
        .json({ data: { ...session, mock } });
    } finally {
      busy = false;
    }
  },
);
auth.use((req, res, next) => {
  const id =
    req.headers.cookie
      ?.split(/;\s*/)
      .find((s) => s.startsWith(cookie + "="))
      ?.split("=")[1] || "";
  const session = sessions.get(id);
  if (!session || session.expires < Date.now()) {
    sessions.delete(id);
    return res.status(401).json({ error: "Sign in required" });
  }
  if (req.method !== "GET" && session.csrf !== req.get("X-CSRF-Token"))
    return res.status(403).json({ error: "Invalid request token" });
  res.locals = { ...session, mock, id };
  next();
});
auth.get("/session", (_, res) => {
  const { user, csrf, expires } = res.locals;
  res.json({ data: { user, csrf, expires, mock } });
});
auth.post("/logout", (_, res) => {
  sessions.delete(res.locals.id);
  res.clearCookie(cookie, options).json({ data: true });
});
