// Builds everything that ships: engine, Java runtime, interface, executable, installer and portable ZIP.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const { version } = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
const target = process.env.CARGO_TARGET_DIR ?? join(root, "src-tauri", "target");
const out = join(root, "release");
const node = (...args) => execFileSync(process.execPath, args, { cwd: root, stdio: "inherit" });

node("scripts/build-engine.mjs");
node("scripts/notices.mjs");
// Compiler messages embed source paths, which would publish the builder's Windows user name.
// The last matching rule wins, so the general one comes first.
const remap = [[homedir(), "~"], [process.env.CARGO_HOME ?? join(homedir(), ".cargo"), "cargo"], [root, "unrat"]];
process.env.CARGO_ENCODED_RUSTFLAGS = remap.map(([from, to]) => `--remap-path-prefix=${from}=${to}`).join("\x1f");
node("node_modules/@tauri-apps/cli/tauri.js", "build");
if (readFileSync(join(target, "release", "unrat.exe")).includes(homedir())) throw new Error("The executable contains a personal path");

rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });
const setup = `UNRAT-${version}-x64-setup.exe`;
cpSync(join(target, "release", "bundle", "nsis", `UNRAT_${version}_x64-setup.exe`), join(out, setup));

const folder = `UNRAT-${version}-x64-portable`;
const portable = join(target, "portable", folder);
rmSync(portable, { recursive: true, force: true });
mkdirSync(portable, { recursive: true });
cpSync(join(target, "release", "unrat.exe"), join(portable, "UNRAT.exe"));
cpSync(join(root, "src-tauri", "resources"), join(portable, "resources"), { recursive: true });
// Windows ships bsdtar, which writes ZIP files.
execFileSync(join(process.env.SystemRoot ?? "C:\\Windows", "System32", "tar.exe"),
  ["-a", "-cf", join(out, `${folder}.zip`), "-C", join(target, "portable"), folder], { stdio: "inherit" });

const sums = [setup, `${folder}.zip`].map((name) => {
  const path = join(out, name);
  console.log(`${name}: ${(statSync(path).size / 1048576).toFixed(1)} MB`);
  return `${createHash("sha256").update(readFileSync(path)).digest("hex")}  ${name}`;
});
writeFileSync(join(out, "SHA256SUMS.txt"), sums.join("\n") + "\n");
