import { auth } from "./auth.ts";
import { response } from "./response.ts";
import type { ErrorRequestHandler } from "express";
import { health, getAgents } from "./services.ts";
import { router } from "./api.ts";
import express from "express";
import helmet from "helmet";
import { rateLimit } from "express-rate-limit";
export const e = process.env,
  mock = e.MODE === "mock",
  port = Number(e.PORT || 3000);
export const app = express();
app.set("trust proxy", "loopback");
app.use(
  helmet({
    strictTransportSecurity: mock ? false : undefined,
    contentSecurityPolicy: {
      directives: { "upgrade-insecure-requests": mock ? null : [] },
    },
  }),
  express.json({ limit: "8kb" }),
);
app.use(
  "/api",
  rateLimit({ limit: 300, windowMs: 60000, message: { error: "Slow down" } }),
  (_, res, next) => {
    res.set("Cache-Control", "no-store");
    next();
  },
);
app.get("/api/health", (_, res) => res.json({ data: { status: "ok", mock } }));
app.use("/api", auth);
app.use("/api/response", response);
app.use("/api", router);
app.get("/api/health/dependencies", async (_, res) =>
  res.json({ data: await health() }),
);
app.get("/api/agents", async (_, res) => res.json({ data: await getAgents() }));
app.use("/api", (_, res) => res.status(404).json({ error: "Not found" }));
app.use(express.static("frontend/dist"));
if (
  import.meta.main &&
  !mock &&
  (!e.ORIGIN?.startsWith("https://") || e.MODE !== "live")
)
  throw Error(
    "Configure MODE and a live HTTPS origin, or use MODE=mock locally",
  );
if (import.meta.main)
  app.listen(port, "127.0.0.1", () =>
    console.log(JSON.stringify({ port, mock })),
  );
const errors: ErrorRequestHandler = (err, req, res, next) => {
  const status =
    err.status === 400 ? 400 : err.meta?.statusCode === 404 ? 404 : 503;
  console.error(
    JSON.stringify({
      event: "request_error",
      status,
      time: new Date(),
      code: err.code || err.name,
    }),
  );
  res
    .status(status)
    .json({
      error:
        status === 400
          ? "Invalid input"
          : status === 404
            ? "Not found"
            : err.message === "Not configured"
              ? "Not configured"
              : "Service unavailable. Check server configuration.",
    });
};
app.use(errors);
