import { createRequire } from "node:module";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
const flags = new Map();
const args = process.argv.slice(2);
if (args.length % 2) throw new Error("invalid_build_arguments");
for (let at = 0; at < args.length; at += 2) {
  if (!["--compiler", "--type-roots"].includes(args[at]) || flags.has(args[at])) throw new Error("invalid_build_arguments");
  flags.set(args[at], args[at + 1]);
}
const require = createRequire(import.meta.url);
const compiler = flags.get("--compiler") ?? require.resolve("typescript/lib/tsc.js");
const types = flags.get("--type-roots");
const result = spawnSync(process.execPath, [compiler, "-p", "tsconfig.json", ...(types ? ["--typeRoots", types] : [])], { cwd: fileURLToPath(new URL(".", import.meta.url)), stdio: "inherit", windowsHide: true });
if (result.error || result.status !== 0) process.exit(1);
