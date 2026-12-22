import type { Bytecode, Source, Token } from "@/types";

/** A place inside a class. Bytecode offsets are exact; everything else is derived from them. */
export interface Target {
  owner?: string;
  member?: string | null;
  desc?: string | null;
  offset?: number;
  /** Original debug line, when the class has line data. */
  line?: number;
  kind?: string;
  text?: string;
}

export interface Location {
  line: number;
  column?: number;
  /** Explains how the line was found. "exact" may be highlighted as evidence, "member" only as context. */
  precision: "exact" | "member" | "class";
}

const lineAt = (text: string, offset: number) => {
  let line = 1;
  for (let i = text.indexOf("\n"); i >= 0 && i < offset; i = text.indexOf("\n", i + 1)) line++;
  return line;
};

function memberRange(source: Source, target: Target): [number, number] | null {
  const text = source.text ?? "";
  const declarations = source.tokens.filter((t) => t[2] !== "c" && t[3] === 1);
  const own = declarations.findIndex(
    (t) => t[4] === target.owner && t[5] === target.member && (!target.desc || t[6] === target.desc),
  );
  if (own < 0) return null;
  const next = declarations[own + 1];
  return [declarations[own]![0], next ? next[0] : text.length];
}

/** Finds a target in recovered source. Returns null rather than guessing when nothing matches. */
export function locateInSource(source: Source, target: Target): Location | null {
  const text = source.text;
  if (!text) return null;
  const nested = source.unit.replace(/^.*!\//, "").replace(/\.class$/, "") !== target.owner;

  // Debug lines are only unique within one source file, so inner classes fall through to symbols.
  if (target.line !== undefined && source.lines && !nested) {
    const mapped = new Set<number>();
    for (let i = 0; i + 1 < source.lines.length; i += 2) if (source.lines[i] === target.line) mapped.add(source.lines[i + 1]!);
    if (mapped.size === 1) return { line: [...mapped][0]!, precision: "exact" };
  }

  const range = target.member ? memberRange(source, target) : null;
  if (range) {
    const [from, to] = range;
    if (target.kind === "call" && target.text) {
      const call = /^(.*)\.([^.(]+)(?:\(\)| \(method reference\))$/.exec(target.text);
      const owner = call?.[1]?.replaceAll(".", "/");
      const uses = call ? source.tokens.filter((t) => t[2] === "m" && t[3] === 0 && t[0] > from && t[0] < to && t[4] === owner && t[5] === call[2]) : [];
      if (uses.length === 1) return { line: lineAt(text, uses[0]![0]), precision: "exact" };
    }
    if (target.kind === "string" && target.text?.startsWith('"') && target.text.endsWith('"')) {
      const body = text.slice(from, to);
      const candidate = `"${target.text.slice(1, -1).replaceAll("\\", "\\\\")}"`;
      const at = body.indexOf(candidate);
      if (at >= 0 && body.indexOf(candidate, at + 1) < 0) return { line: lineAt(text, from + at), precision: "exact" };
    }
    return { line: lineAt(text, from), precision: "member" };
  }
  const declaration = source.tokens.find((t) => t[2] === "c" && t[3] === 1 && t[4] === target.owner);
  return declaration ? { line: lineAt(text, declaration[0]), precision: "class" } : null;
}

export function locateInBytecode(code: Bytecode, target: Target): Location | null {
  let declaration: number | null = null;
  for (const [method, desc, offset, line] of code.anchors) {
    if (method !== target.member || (target.desc && desc !== target.desc)) continue;
    if (offset === -1) declaration ??= line;
    else if (offset === target.offset) return { line, precision: "exact" };
  }
  return declaration === null ? null : { line: declaration, precision: "member" };
}

/** Resolves a simple name through the import lines. Names that nothing imports return null. */
export function importedClass(text: string, word: string): string | null {
  if (!/^[\w$]+$/.test(word)) return null;
  const path = new RegExp(`^import ([\\w.$]+\\.${word.replaceAll("$", "\\$")});`, "m").exec(text)?.[1];
  if (!path) return null;
  // Packages are lower case by convention, so everything after the first capitalised part is nested.
  const parts = path.split(".");
  const outer = parts.findIndex((p) => /^[A-Z]/.test(p));
  return outer < 0 ? parts.join("/") : [...parts.slice(0, outer), parts.slice(outer).join("$")].join("/");
}

/** Binary search for the symbol under a character offset. Tokens arrive in text order. */
export function tokenAt(tokens: Token[], offset: number): Token | null {
  let low = 0;
  let high = tokens.length - 1;
  while (low <= high) {
    const mid = (low + high) >> 1;
    const t = tokens[mid]!;
    if (offset < t[0]) high = mid - 1;
    else if (offset > t[0] + t[1]) low = mid + 1;
    else return t;
  }
  return null;
}
