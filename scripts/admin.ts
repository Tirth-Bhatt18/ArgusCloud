import { createAdmin } from "../backend/auth.ts";
import { stdin, stdout } from "node:process";
if (!stdin.isTTY) throw Error("Use an interactive terminal");
stdout.write("New password (15–256 characters, hidden): ");
stdin.setRawMode(true);
stdin.setEncoding("utf8");
let password = "";
for await (const chunk of stdin) {
  if (chunk.includes("\x03")) {
    stdin.setRawMode(false);
    process.exit(1);
  }
  for (const c of String(chunk)) {
    if (c === "\r" || c === "\n") break;
    if (c === "\x7f" || c === "\b") password = password.slice(0, -1);
    else password += c;
  }
  if (/[\r\n]/.test(chunk)) break;
}
stdin.setRawMode(false);
console.log();
await createAdmin(process.argv[2] || "", password);
console.log("Administrator created");
