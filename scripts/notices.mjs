// Collects the licences of everything that ships inside UNRAT into one text file.
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const texts = new Map();
const missing = [];

function add(group, name, licence, folder) {
  const files = folder && existsSync(folder) ? readdirSync(folder).filter((f) => /^(licen[cs]e|copying|notice)/i.test(f)) : [];
  const body = files.map((f) => {
    try {
      return readFileSync(join(folder, f), "utf8").trim();
    } catch {
      return ""; // Some packages keep their licences in a folder of that name.
    }
  }).filter(Boolean).join("\n\n");
  if (!licence && !body) missing.push(name);
  const key = body || `Licensed under ${licence}.`;
  if (!texts.has(key)) texts.set(key, []);
  texts.get(key).push(`${group}: ${name} (${licence || "see text"})`);
}

// Java libraries of the analysis engine.
const java = [
  [/^asm(-\w+)?-\d/, "BSD-3-Clause, https://asm.ow2.io/license.html"],
  [/^vineflower-/, "Apache-2.0, https://github.com/Vineflower/vineflower (modified for UNRAT: decompiling can be stopped safely)"],
  [/^dex-/, "Apache-2.0, https://github.com/ThexXTURBOXx/dex2jar"],
  [/^iced-x86/, "MIT, https://github.com/icedland/iced"],
  [/^jackson-/, "Apache-2.0, https://github.com/FasterXML/jackson"],
];
for (const jar of readdirSync(join(root, "src-tauri", "resources", "engine"))) {
  const known = java.find(([p]) => p.test(jar));
  if (known) add("Java", jar.replace(/\.jar$/, ""), known[1]);
  else if (!/^(unrat|analysis)-engine/.test(jar)) missing.push(jar);
}
add("Java", "Eclipse Temurin 21 runtime", "GPL-2.0 with Classpath Exception. Full texts are in resources/runtime/legal. Source: https://adoptium.net/temurin/releases");

// JavaScript packages, following production dependencies only.
const lock = JSON.parse(readFileSync(join(root, "package-lock.json"), "utf8"));
for (const [path, p] of Object.entries(lock.packages)) {
  if (!path || p.dev || p.optional || !existsSync(join(root, path))) continue;
  add("npm", `${path.replace(/^.*node_modules\//, "")} ${p.version}`, p.license, join(root, path));
}

// Rust crates that are linked into the Windows executable.
const meta = JSON.parse(execFileSync("cargo", ["metadata", "--format-version", "1", "--locked", "--filter-platform", "x86_64-pc-windows-msvc"], {
  cwd: join(root, "src-tauri"), maxBuffer: 1 << 28, encoding: "utf8",
}));
const packages = new Map(meta.packages.map((p) => [p.id, p]));
const nodes = new Map(meta.resolve.nodes.map((n) => [n.id, n]));
const linked = new Set();
const walk = (id) => {
  if (linked.has(id)) return;
  linked.add(id);
  for (const d of nodes.get(id).deps) if (d.dep_kinds.some((k) => k.kind === null)) walk(d.pkg);
};
walk(meta.resolve.root);
for (const id of linked) {
  const p = packages.get(id);
  if (p.source) add("Rust", `${p.name} ${p.version}`, p.license, dirname(p.manifest_path));
}

if (missing.length) throw new Error(`No licence information for: ${missing.join(", ")}`);
const rule = "=".repeat(78);
const sections = [...texts].map(([body, names]) => `${rule}\n${names.sort().join("\n")}\n${rule}\n\n${body}\n`);
const out = join(root, "src-tauri", "resources", "THIRD-PARTY-NOTICES.txt");
writeFileSync(out, `UNRAT includes the following third-party software.\n\n${sections.join("\n")}`);
console.log(`notices: ${[...texts.values()].flat().length} components, ${texts.size} licence texts`);
