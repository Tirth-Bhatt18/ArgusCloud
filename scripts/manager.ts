import { inspectManager } from "../backend/services.ts";
try {
  console.log(await inspectManager());
} catch {
  console.error(
    "Manager inspection failed. Verify configured endpoints, certificate, access, response shape and page size.",
  );
  process.exitCode = 1;
}
