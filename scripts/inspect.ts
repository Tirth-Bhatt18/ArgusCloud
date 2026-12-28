import { inspect } from "../backend/indexer.ts";
try {
  console.log(JSON.stringify(await inspect(), null, 2));
} catch {
  console.error(
    "Inspection failed. Check read permissions, URL, CA and credentials.",
  );
  process.exitCode = 1;
}
