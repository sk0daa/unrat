// Builds the analysis engine and a trimmed Java 21 runtime into src-tauri/resources.
//
// The runtime must be Java 21: newer releases resolve their security configuration through every
// parent folder, which the worker's AppContainer is not allowed to list.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const engine = join(root, "analysis-engine");
const resources = join(root, "src-tauri", "resources");
const runtime = join(resources, "runtime");

execFileSync("cmd.exe", ["/d", "/c", ".\\gradlew.bat", "engineDist", "--console=plain", "-q"], { cwd: engine, stdio: "inherit" });
rmSync(join(resources, "engine"), { recursive: true, force: true });
mkdirSync(resources, { recursive: true });
cpSync(join(engine, "build", "engine"), join(resources, "engine"), { recursive: true });

if (!isJava21(runtime) || process.argv.includes("--runtime")) {
  const jdk = await findJdk();
  rmSync(runtime, { recursive: true, force: true });
  // jdk.unsupported is needed by library internals. No desktop, scripting or HTTP modules are included.
  const modules = "java.base,java.logging,java.xml,jdk.crypto.ec,jdk.unsupported,jdk.zipfs";
  execFileSync(join(jdk, "bin", "jlink.exe"),
    ["--add-modules", modules, "--strip-debug", "--no-header-files", "--no-man-pages", "--compress", "zip-6", "--output", runtime],
    { stdio: "inherit" });
}
console.log(`engine: ${readdirSync(join(resources, "engine")).length} jars, runtime: ${release(runtime)}`);

function release(home) {
  const file = join(home, "release");
  return existsSync(file) ? /JAVA_VERSION="([^"]+)"/.exec(readFileSync(file, "utf8"))?.[1] ?? "" : "";
}

function isJava21(home) {
  return release(home).startsWith("21.");
}

async function findJdk() {
  const cache = join(tmpdir(), "unrat-build", "jdk21");
  const installed = "C:\\Program Files\\Eclipse Adoptium";
  const candidates = [process.env.UNRAT_JDK, process.env.JAVA_HOME];
  for (const base of [installed, cache]) if (existsSync(base)) candidates.push(...readdirSync(base).map((n) => join(base, n)));
  const found = candidates.find((c) => c && isJava21(c) && existsSync(join(c, "bin", "jlink.exe")));
  if (found) return found;

  console.log("Downloading the Temurin 21 JDK from Adoptium");
  const query = "https://api.adoptium.net/v3/assets/latest/21/hotspot?architecture=x64&image_type=jdk&os=windows&vendor=eclipse";
  const [asset] = await (await fetch(query)).json();
  const { link, checksum, name } = asset.binary.package;
  const data = Buffer.from(await (await fetch(link)).arrayBuffer());
  if (createHash("sha256").update(data).digest("hex") !== checksum) throw new Error(`Checksum mismatch for ${name}`);
  mkdirSync(cache, { recursive: true });
  const zip = join(cache, name);
  writeFileSync(zip, data);
  // Windows ships bsdtar, which extracts ZIP files.
  execFileSync(join(process.env.SystemRoot ?? "C:\\Windows", "System32", "tar.exe"), ["-xf", zip, "-C", cache]);
  rmSync(zip);
  return findJdk();
}
