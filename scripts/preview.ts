import { build } from "vite";
import { readFileSync, writeFileSync } from "node:fs";
await build({
  root: "frontend",
  mode: "preview",
  build: {
    outDir: "../preview",
    emptyOutDir: true,
    rolldownOptions: { output: { codeSplitting: false } },
  },
});
const html = readFileSync("preview/index.html", "utf8")
  .replace(
    /<script[^>]+src="([^"]+)"[^>]*><\/script>/,
    (_, p) =>
      '<script type="module">' +
      readFileSync("preview" + p, "utf8").replaceAll("</script", "<\\/script") +
      "</script>",
  )
  .replace(
    /<link[^>]+href="([^"]+\.css)"[^>]*>/,
    (_, p) => "<style>" + readFileSync("preview" + p, "utf8") + "</style>",
  );
writeFileSync("preview/ARGUS-preview.html", html);
