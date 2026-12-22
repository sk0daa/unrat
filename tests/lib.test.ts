import { importedClass } from "@/lib/locate";
import { describe, expect, it } from "vitest";
import { sortFindings, type Row } from "@/components/findings/FindingsTable";
import { score } from "@/components/layout/CommandPalette";
import { bytes, javaVersion, signature } from "@/lib/format";
import { collapsePackages, mergeGraphs } from "@/lib/graph";
import { locateInBytecode, locateInSource, tokenAt } from "@/lib/locate";
import { ancestors, buildTree, flatten } from "@/lib/tree";
import { sanitize } from "@/stores/settings";
import type { Bytecode, ClassRow, GraphData, ResourceRow, Source, Summary, Token } from "@/types";

const TEXT = [
  "class Main {", "   void first() {", '      Helper.run("same");', "   }", "", "   void second() {", '      Helper.run("same");', '      Helper.run("only here");', "      Helper.stop();", "   }", "}",
].join("\n");
const at = (needle: string, nth = 0) => {
  let i = -1;
  for (let n = 0; n <= nth; n++) i = TEXT.indexOf(needle, i + 1);
  return i;
};
const tokens: Token[] = [
  [at("Main"), 4, "c", 1, "a/Main", null, null],
  [at("first"), 5, "m", 1, "a/Main", "first", "()V"],
  [at("run", 0), 3, "m", 0, "a/Helper", "run", "(Ljava/lang/String;)V"],
  [at("second"), 6, "m", 1, "a/Main", "second", "()V"],
  [at("run", 1), 3, "m", 0, "a/Helper", "run", "(Ljava/lang/String;)V"],
  [at("run", 2), 3, "m", 0, "a/Helper", "run", "(Ljava/lang/String;)V"],
  [at("stop"), 4, "m", 0, "a/Helper", "stop", "()V"],
];
const source: Source = { unit: "a/Main.class", text: TEXT, tokens, lines: [40, 3, 41, 7, 41, 8] };

describe("evidence location", () => {
  it("uses a debug line only when it maps to one reconstructed line", () => {
    expect(locateInSource(source, { owner: "a/Main", member: "first", line: 40 })).toEqual({ line: 3, precision: "exact" });
    expect(locateInSource(source, { owner: "a/Main", member: "second", desc: "()V", line: 41 })).toEqual({ line: 6, precision: "member" });
  });
  it("does not trust debug lines of another class in the same file", () => {
    expect(locateInSource(source, { owner: "a/Main$Inner", line: 40 })).toBeNull();
  });
  it("marks a call only when it is unique in its method", () => {
    const base = { owner: "a/Main", member: "second", desc: "()V", kind: "call" };
    expect(locateInSource(source, { ...base, text: "a.Helper.stop()" })).toEqual({ line: 9, precision: "exact" });
    expect(locateInSource(source, { ...base, text: "a.Helper.run()" })).toEqual({ line: 6, precision: "member" });
  });
  it("finds a string that occurs once in the method", () => {
    const base = { owner: "a/Main", member: "second", desc: "()V", kind: "string" };
    expect(locateInSource(source, { ...base, text: '"only here"' })).toEqual({ line: 8, precision: "exact" });
    expect(locateInSource(source, { ...base, text: '"same"' })).toEqual({ line: 7, precision: "exact" });
  });
  it("never guesses when nothing matches", () => {
    expect(locateInSource(source, { owner: "b/Other", member: "x" })).toBeNull();
    expect(locateInSource({ unit: "x", tokens: [] }, { owner: "a/Main" })).toBeNull();
  });
  it("matches bytecode offsets exactly", () => {
    const code: Bytecode = { text: "", anchors: [["run", "()V", -1, 10], ["run", "()V", 4, 13], ["run", "(I)V", 4, 30]] };
    expect(locateInBytecode(code, { member: "run", desc: "()V", offset: 4 })).toEqual({ line: 13, precision: "exact" });
    expect(locateInBytecode(code, { member: "run", desc: "()V", offset: 9 })).toEqual({ line: 10, precision: "member" });
    expect(locateInBytecode(code, { member: "stop" })).toBeNull();
  });
  it("finds the symbol under the cursor", () => {
    expect(tokenAt(tokens, at("second") + 2)?.[5]).toBe("second");
    expect(tokenAt(tokens, 0)).toBeNull();
  });
});

const cls = (id: string, extra: Partial<ClassRow> = {}): ClassRow => ({
  id, archive: id.includes("!/") ? id.slice(0, id.indexOf("!/")) : "", name: id.replace(/^.*!\//, "").replace(/\.class$/, ""), kind: "class", access: "public", methods: 1, fields: 0, status: "ok", findings: 0, entrypoint: false, mixin: false, ...extra,
});
const res = (id: string): ResourceRow => ({ id, archive: id.includes("!/") ? "x" : "", path: id, size: 1, compressed: 1, kind: "text", extension: "txt", mismatch: false, entropy: 1 });
const inv = {
  fileName: "x.jar",
  classes: [cls("com/acme/mod/Main.class", { entrypoint: true }), cls("com/acme/mod/Main$Inner.class"), cls("com/acme/mod/net/Client.class", { severity: "HIGH", findings: 1 }), cls("META-INF/jars/lib.jar!/org/lib/A.class")],
  resources: [res("fabric.mod.json"), res("META-INF/jars/lib.jar"), res("assets/x/lang/en.json")],
  nested: [{ id: "META-INF/jars/lib.jar", depth: 1, size: 1, declared: true, classes: 1 }],
} as unknown as Summary;
const everything = (root: ReturnType<typeof buildTree>) => flatten(root, new Set(), true).map((r) => r.node);

describe("explorer tree", () => {
  it("compacts package chains and nests inner classes and archives", () => {
    const nodes = everything(buildTree(inv, "all", ""));
    expect(nodes.find((n) => n.type === "folder" && n.label === "com.acme.mod")).toBeTruthy();
    expect(nodes.find((n) => n.type === "folder" && n.label === "assets/x/lang")).toBeTruthy();
    expect(nodes.find((n) => n.label === "Main")!.children[0]!.label).toBe("Inner");
    expect(nodes.filter((n) => n.label === "lib.jar")).toHaveLength(1);
    expect(nodes.find((n) => n.label === "lib.jar")!.type).toBe("archive");
  });
  it("carries the worst severity to parents", () => {
    expect(buildTree(inv, "all", "").severity).toBe("HIGH");
  });
  it("filters by kind, name and method matches", () => {
    const names = (n: ReturnType<typeof everything>) => n.filter((x) => x.classRow).map((x) => x.classRow!.name);
    expect(names(everything(buildTree(inv, "findings", "")))).toEqual(["com/acme/mod/net/Client"]);
    expect(names(everything(buildTree(inv, "all", "acme.mod.main")))).toHaveLength(2);
    expect(names(everything(buildTree(inv, "nested", "")))).toEqual(["org/lib/A"]);
    expect(names(everything(buildTree(inv, "all", "method:x", new Set(["com/acme/mod/Main.class"]))))).toEqual(["com/acme/mod/Main"]);
    expect(everything(buildTree(inv, "resources", "")).some((n) => n.classRow)).toBe(false);
  });
  it("knows which rows must open to show an entry", () => {
    const root = buildTree(inv, "all", "");
    const open = new Set(ancestors(root, "com/acme/mod/net/Client.class"));
    expect(flatten(root, open).some((r) => r.node.ref === "com/acme/mod/net/Client.class")).toBe(true);
  });
});

const graph: GraphData = {
  mode: "classes", hidden: 1,
  nodes: [
    { id: "class:a/X.class", type: "class", label: "X", ref: "a/X.class", weight: 1, severity: "LOW" }, { id: "class:a/Y.class", type: "class", label: "Y", ref: "a/Y.class", weight: 1, severity: "HIGH" }, { id: "class:b/Z.class", type: "class", label: "Z", ref: "b/Z.class", weight: 1 },
  ],
  edges: [
    { id: "1", source: "class:a/X.class", target: "class:a/Y.class", kind: "call", count: 2 }, { id: "2", source: "class:a/X.class", target: "class:b/Z.class", kind: "call", count: 3 }, { id: "3", source: "class:a/Y.class", target: "class:b/Z.class", kind: "extends", count: 1 },
  ],
};

describe("graph", () => {
  it("collapses a package and combines its edges", () => {
    const c = collapsePackages(graph, new Set(["a"]));
    expect(c.nodes.map((n) => n.id).sort()).toEqual(["class:b/Z.class", "group:a"]);
    expect(c.nodes.find((n) => n.id === "group:a")).toMatchObject({ weight: 2, severity: "HIGH" });
    expect(c.edges).toEqual([{ id: "reference:group:a>class:b/Z.class", source: "group:a", target: "class:b/Z.class", kind: "reference", count: 4 }]);
    expect(collapsePackages(graph, new Set())).toBe(graph);
  });
  it("merges expansions without duplicates", () => {
    const m = mergeGraphs(graph, { ...graph, nodes: [...graph.nodes, { id: "n", type: "api", label: "Network", weight: 0 }] });
    expect(m.nodes).toHaveLength(4);
    expect(m.edges).toHaveLength(3);
  });
});

describe("formatting and settings", () => {
  it("formats sizes, versions and signatures", () => {
    expect(bytes(512)).toBe("512 B");
    expect(bytes(1536)).toBe("1.5 KB");
    expect(javaVersion(65)).toBe("65 (Java 21)");
    expect(signature("([Ljava/lang/String;IJ)V")).toBe("(String[], int, long)");
  });
  it("orders findings by severity and keeps blanks last", () => {
    const row = (id: string, severity: Row["severity"], method?: string) => ({ id, severity, method, title: id, confidence: "HIGH", category: "c", review: "unreviewed" }) as Row;
    const rows = [row("a", "LOW", "z"), row("b", "CRITICAL"), row("c", "MEDIUM", "a")];
    expect(sortFindings(rows, "severity", false).map((r) => r.id)).toEqual(["b", "c", "a"]);
    expect(sortFindings(rows, "method", false).map((r) => r.id)).toEqual(["c", "a", "b"]);
  });
  it("ranks exact names above scattered matches", () => {
    expect(score("ModMain", "main")!).toBeGreaterThan(score("MapAreaIn", "main")!);
    expect(score("Config", "xyz")).toBeNull();
  });
  it("repairs damaged settings", () => {
    const s = sanitize({ accent: "red;}", fontSize: 900, motion: "spin", layout: { sidebarWidth: -5 }, limits: null });
    expect(s).toMatchObject({ accent: "#D5D5DD", fontSize: 22, motion: "system", limits: {} });
    expect(s.layout.sidebarWidth).toBe(180);
  });
});

describe("importedClass", () => {
  const text = "package a;\n\nimport org.lib.Mixin;\nimport net.game.Outer.Inner;\n";
  it("follows imports, including nested classes", () => {
    expect(importedClass(text, "Mixin")).toBe("org/lib/Mixin");
    expect(importedClass(text, "Inner")).toBe("net/game/Outer$Inner");
  });
  it("does not guess names that are not imported", () => {
    expect(importedClass(text, "Other")).toBeNull();
    expect(importedClass(text, "Mix")).toBeNull();
  });
});
