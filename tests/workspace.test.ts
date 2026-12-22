import { beforeEach, describe, expect, it, vi } from "vitest";
import type { Summary } from "@/types";

const calls: [string, unknown][] = [];
const replies: Record<string, unknown> = {};
vi.mock("@tauri-apps/api/core", () => ({
  invoke: async (name: string, args: unknown) => {
    calls.push([name, args]);
    const r = replies[name];
    return typeof r === "function" ? r(args) : r;
  },
}));

const { useWorkspace } = await import("@/stores/workspace");
const { useUi } = await import("@/stores/ui");
const { useSettings } = await import("@/stores/settings");

const row = (id: string, status = "ok") => ({ id, archive: "", name: id.replace(".class", ""), kind: "class", access: "", methods: 1, fields: 0, status, findings: 0, entrypoint: false, mixin: false });
const summary = {
  session: "s1", sha256: "s1", fileName: "x.jar", path: "C:\\x.jar", size: 1, durationMs: 5, complete: true, cancelled: false, priority: "low", metadata: { mods: [], loaders: [] },
  counts: { classes: 3, resources: 1 }, classes: [row("a/A.class"), row("a/B.class"), row("a/C.class", "partial")], resources: [{ id: "x.json" }], nested: [], failures: [], anomalies: [],
  findings: [{ id: "f1", title: "t", classId: "a/A.class", severity: "HIGH", evidence: [{ kind: "metric", text: "m" }, { kind: "call", text: "x.Y.z()", targetId: "a/B.class", method: "go", methodDesc: "()V", offset: 7 }], related: [] }],
} as unknown as Summary;
const inv = () => useWorkspace.getState().open.s1!;
const tabs = (g = 0) => inv().groups[g]!.tabs.map((t) => t.ref);

beforeEach(async () => {
  calls.length = 0;
  Object.assign(replies, { begin_request: 1, open_archive: summary, get_annotations: { reviews: [], bookmarks: [], notes: [] } });
  useWorkspace.setState({ open: {}, order: [], active: null });
  await useWorkspace.getState().openPath("C:\\x.jar");
});

describe("workspace", () => {
  it("opens an investigation and clears the job", () => {
    expect(useWorkspace.getState().active).toBe("s1");
    expect(useUi.getState()).toMatchObject({ view: "analysis", jobs: [] });
  });
  it("reuses tabs and starts partly read classes in bytecode", () => {
    const ws = useWorkspace.getState();
    ws.openClass("a/A.class");
    ws.openClass("a/C.class");
    ws.openClass("a/A.class");
    expect(tabs()).toEqual(["a/A.class", "a/C.class"]);
    expect(inv().groups[0]!.tabs[1]!.mode).toBe("bytecode");
  });
  it("walks back and forward without adding history", () => {
    const ws = useWorkspace.getState();
    ws.openClass("a/A.class");
    ws.openClass("a/B.class");
    ws.travel(-1);
    expect(inv().groups[0]!.active).toBe("c:a/A.class");
    ws.travel(1);
    expect(inv().groups[0]!.active).toBe("c:a/B.class");
    expect(inv().places).toHaveLength(2);
  });
  it("splits, closes the last tab of a group and joins", () => {
    const ws = useWorkspace.getState();
    ws.openClass("a/A.class");
    ws.split();
    ws.openClass("a/B.class");
    expect(inv().groups).toHaveLength(2);
    expect(tabs(1)).toEqual(["a/A.class", "a/B.class"]);
    ws.split();
    expect(inv().groups).toHaveLength(1);
    expect(tabs()).toEqual(["a/A.class", "a/B.class"]);
    ws.closeTab();
    expect(inv().groups[0]!.active).toBe("c:a/A.class");
  });
  it("opens a finding at its located evidence", () => {
    useWorkspace.getState().openFinding(summary.findings[0]!);
    expect(inv().selection).toEqual({ type: "finding", id: "f1" });
    expect(inv().reveal).toMatchObject({ tab: "c:a/B.class", finding: "f1", target: { owner: "a/B", member: "go", offset: 7 } });
  });
  it("reports failures without losing the open file", async () => {
    replies.open_archive = () => Promise.reject({ code: "archive", message: "Not an archive" });
    await useWorkspace.getState().openPath("C:\\bad.jar");
    expect(useWorkspace.getState().active).toBe("s1");
    expect(useUi.getState().logs.at(-1)).toMatchObject({ level: "error", message: "Could not open bad.jar: Not an archive" });
    expect(useUi.getState().jobs).toEqual([]);
  });
  it("closes the backend session", async () => {
    await useWorkspace.getState().closeInvestigation("s1");
    expect(calls.some(([n, a]) => n === "close_investigation" && (a as { session: string }).session === "s1")).toBe(true);
    expect(useUi.getState().view).toBe("home");
  });
  it("undoes layout changes", () => {
    const s = useSettings.getState();
    const width = s.layout.sidebarWidth;
    s.setLayout({ sidebarWidth: 400 });
    useSettings.getState().undoLayout();
    expect(useSettings.getState().layout.sidebarWidth).toBe(width);
  });
});
