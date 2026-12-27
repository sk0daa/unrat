import type { AppError, Language, Priority, SeverityName } from "@/types";

const LOADERS: Record<string, string> = { fabric: "Fabric", forge: "Forge", neoforge: "NeoForge", quilt: "Quilt", android: "Android app", windows: "Windows program" };
export const loaderNames = (ids: string[] = []) => ids.map((l) => LOADERS[l] ?? l).join(", ");

/** What the two views of a class are called. Without a second name there is only one view. */
export const CODE: Record<Language, { source: string; exact?: string; hint: string }> = {
  java: { source: "Java", exact: "Bytecode", hint: "Recovered from bytecode by Vineflower. It can differ from the original source." },
  android: { source: "Java", exact: "Bytecode", hint: "Converted from Android code and recovered by Vineflower. It can differ from the original source." },
  dotnet: { source: "C#", exact: "IL", hint: "Written back from the compiled .NET code. It can differ from the original source." },
  il2cpp: { source: "Outline", hint: "Names only. The code itself was compiled to machine code." },
  native: { source: "Listing", hint: "" },
};

export const dots = (internal: string) => internal.replaceAll("/", ".");
export const simpleName = (internal: string) => internal.slice(internal.lastIndexOf("/") + 1);
export const packageName = (internal: string) => internal.slice(0, Math.max(0, internal.lastIndexOf("/")));
export const fileName = (path: string) => path.slice(Math.max(path.lastIndexOf("/"), path.lastIndexOf("\\")) + 1);

export function bytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const units = ["KB", "MB", "GB"];
  let value = n;
  let unit = "B";
  for (const u of units) {
    if (value < 1024) break;
    value /= 1024;
    unit = u;
  }
  return `${value.toFixed(value < 10 ? 1 : 0)} ${unit}`;
}

export const number = (n: number) => n.toLocaleString("en-US");
export const plural = (n: number, one: string, many = `${one}s`) => `${number(n)} ${n === 1 ? one : many}`;

export function date(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

export const SEVERITIES: SeverityName[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"];
export const SEVERITY_LABEL: Record<SeverityName, string> = {
  CRITICAL: "Critical", HIGH: "High", MEDIUM: "Medium", LOW: "Low", INFO: "Informational", UNKNOWN: "Unknown",
};
export const PRIORITY_LABEL: Record<Priority, string> = {
  urgent: "Urgent review", high: "High review priority", moderate: "Moderate review priority", low: "No elevated findings",
  unchecked: "Not checked: no compiled code",
};

export const STAGE_LABEL: Record<string, string> = {
  hashing: "Calculating SHA-256", enumerating: "Reading archive entries", parsing: "Reading classes", code: "Reading programs and app code", findings: "Evaluating findings",
  decompiling: "Recovering source", cleaning: "Undoing obfuscation", scanning: "Scanning folder",
};

export function errorOf(e: unknown): AppError {
  if (e && typeof e === "object" && "message" in e) {
    const x = e as Partial<AppError>;
    return { code: x.code ?? "internal", message: String(x.message) };
  }
  return { code: "internal", message: String(e) };
}

/** "(Ljava/lang/String;I)V" becomes "(String, int)". */
export function signature(desc: string): string {
  const names: Record<string, string> = { Z: "boolean", B: "byte", C: "char", S: "short", I: "int", J: "long", F: "float", D: "double", V: "void" };
  const out: string[] = [];
  const end = desc.indexOf(")");
  for (let i = 1; i < end; i++) {
    let arrays = 0;
    while (desc[i] === "[") {
      arrays++;
      i++;
    }
    let name = names[desc[i] ?? ""] ?? "?";
    if (desc[i] === "L") {
      const stop = desc.indexOf(";", i);
      name = simpleName(desc.slice(i + 1, stop)).replaceAll("$", ".");
      i = stop;
    }
    out.push(name + "[]".repeat(arrays));
  }
  return `(${out.join(", ")})`;
}

export function javaVersion(major: number): string {
  return major >= 49 ? `${major} (Java ${major - 44})` : `${major} (Java 1.${major - 44})`;
}
