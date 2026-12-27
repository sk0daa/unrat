import { create } from "zustand";
import { fileName, plural, simpleName, dots } from "@/lib/format";
import type { Target } from "@/lib/locate";
import { api } from "@/services/api";
import { useSettings } from "@/stores/settings";
import { useUi } from "@/stores/ui";
import type { Annotations, ClassRow, Comparison, Evidence, Finding, GraphMode, Hit, ReviewState, Summary, ProjectMatch } from "@/types";

export interface Tab {
  id: string;
  kind: "class" | "resource" | "diff" | "project";
  ref: string;
  title: string;
  mode: "java" | "bytecode";
}

export interface Group {
  tabs: Tab[];
  active: string | null;
}

export type Selection =
  | { type: "class"; id: string; member?: string; desc?: string }
  | { type: "resource"; id: string }
  | { type: "finding"; id: string };

/** A request for an editor to scroll to a place. */
export interface Reveal {
  tab: string;
  group: number;
  target: Target;
  finding?: string;
  line?: number;
  serial: number;
}

interface Place {
  tab: Tab;
  target?: Target;
  finding?: string;
  line?: number;
}

export interface Investigation {
  summary: Summary;
  classes: Map<string, ClassRow>;
  byName: Map<string, ClassRow>;
  annotations: Annotations;
  groups: Group[];
  focus: number;
  selection: Selection | null;
  reveal: Reveal | null;
  places: Place[];
  place: number;
  comparison: Comparison | null;
  project: ProjectMatch | null;
  reference: Summary | null;
  graph: { mode: GraphMode; focus?: string; depth: number };
}

interface OpenOptions {
  mode?: Tab["mode"];
  target?: Target;
  finding?: string;
  line?: number;
  split?: boolean;
  /** Set when moving through history, which must not add to it. */
  silent?: boolean;
}

interface State {
  open: Record<string, Investigation>;
  order: string[];
  active: string | null;
  openPath(path: string): Promise<void>;
  openDialog(): Promise<void>;
  reopen(sha256: string): Promise<void>;
  closeInvestigation(sha256: string): Promise<void>;
  activate(sha256: string): void;
  patch(patch: Partial<Investigation>, sha256?: string): void;
  select(selection: Selection | null): void;
  openClass(id: string, options?: OpenOptions): void;
  openResource(id: string, options?: OpenOptions): void;
  openDiff(name: string): void;
  /** Shows a class next to its file in the matched source project. */
  openProjectDiff(id: string): void;
  openFinding(finding: Finding, evidence?: Evidence): void;
  openHit(hit: Hit & { line?: number }): void;
  activateTab(group: number, id: string): void;
  closeTab(group?: number, id?: string): void;
  closeOthers(group: number, id: string): void;
  cycleTab(step: number): void;
  setMode(group: number, id: string, mode: Tab["mode"]): void;
  split(): void;
  travel(step: -1 | 1): void;
  showGraph(mode: GraphMode, focus?: string, depth?: number): void;
  findReferences(owner: string, name?: string | null, desc?: string | null): Promise<void>;
  searchAll(query: string): Promise<void>;
  review(finding: string, state: ReviewState, note: string): Promise<void>;
  bookmark(target: string, label: string, member?: string | null): Promise<void>;
  note(target: string, body: string): Promise<void>;
}

let serial = 0;

const place = (o: OpenOptions, tab: Tab): Place => ({ tab, target: o.target, finding: o.finding, line: o.line });

export const useWorkspace = create<State>((set, get) => {
  const ui = () => useUi.getState();
  const current = () => {
    const { active, open } = get();
    return active ? open[active] : undefined;
  };
  const patch = (p: Partial<Investigation>, sha = get().active) => {
    if (!sha) return;
    set((s) => (s.open[sha] ? { open: { ...s.open, [sha]: { ...s.open[sha]!, ...p } } } : s));
  };

  async function adopt(work: Promise<Summary>) {
    const summary = await work;
    const annotations = await api.annotations(summary.sha256);
    const old = get().open[summary.sha256];
    const byName = new Map<string, ClassRow>();
    for (const c of summary.classes) if (!byName.has(c.name)) byName.set(c.name, c);
    const inv: Investigation = {
      groups: [{ tabs: [], active: null }], focus: 0, selection: null, reveal: null, places: [], place: -1,
      comparison: null, project: null, reference: null, graph: { mode: "packages", depth: 1 },
      ...old,
      summary, annotations, byName, classes: new Map(summary.classes.map((c) => [c.id, c])),
    };
    set((s) => ({
      open: { ...s.open, [summary.sha256]: inv },
      order: s.order.includes(summary.sha256) ? s.order : [...s.order, summary.sha256],
      active: summary.sha256,
    }));
    const { log } = ui();
    const c = summary.counts;
    log("info", `${summary.fileName}: read ${plural(c.classes, "class", "classes")} and ${plural(c.resources, "resource")} in ${(summary.durationMs / 1000).toFixed(1)} s.`);
    if (!summary.complete) log("warning", `${summary.fileName}: analysis is incomplete. ${summary.cancelled ? "It was cancelled." : "Some content could not be read."}`);
    ui().set({ view: "analysis", bottomTab: "findings", references: null, search: null });
  }

  const openTab = (tab: Tab, o: OpenOptions) => {
    const inv = current();
    if (!inv) return;
    let groups = inv.groups;
    let focus = inv.focus;
    if (o.split) {
      if (groups.length < 2) groups = [...groups, { tabs: [], active: null }];
      focus = focus === 0 ? 1 : 0;
    }
    const group = groups[focus]!;
    const existing = group.tabs.find((t) => t.id === tab.id);
    const shown = existing ? { ...existing, mode: o.mode ?? existing.mode } : tab;
    const tabs = existing ? group.tabs.map((t) => (t.id === tab.id ? shown : t)) : [...group.tabs, shown];
    groups = groups.map((g, i) => (i === focus ? { tabs, active: tab.id } : g));
    const wantsReveal = o.target || o.line !== undefined;
    const p: Partial<Investigation> = {
      groups, focus,
      reveal: wantsReveal ? { tab: tab.id, group: focus, target: o.target ?? {}, finding: o.finding, line: o.line, serial: ++serial } : null,
    };
    if (!o.silent) {
      p.places = [...inv.places.slice(0, inv.place + 1).slice(-99), place(o, shown)];
      p.place = p.places.length - 1;
    }
    patch(p);
    ui().set({ view: "explorer" });
  };

  const annotate = async (what: string, work: (session: string) => Promise<Annotations>) => {
    const session = get().active;
    if (!session) return;
    try {
      patch({ annotations: await work(session) }, session);
    } catch (e) {
      ui().fail(what, e);
    }
  };

  return {
    open: {},
    order: [],
    active: null,
    patch,

    async openPath(path) {
      try {
        await ui().job(`Analysing ${fileName(path)}`, (id) => adopt(api.open(id, path)));
      } catch (e) {
        ui().fail(`Could not open ${fileName(path)}`, e);
      }
    },
    async openDialog() {
      const path = await api.pick("Open archive");
      if (path) await get().openPath(path);
    },
    async reopen(sha256) {
      if (get().open[sha256]) {
        get().activate(sha256);
        return;
      }
      try {
        await ui().job("Opening investigation", (id) => adopt(api.reopen(id, sha256)));
      } catch (e) {
        ui().fail("Could not reopen the investigation", e);
      }
    },
    async closeInvestigation(sha256) {
      const reference = get().open[sha256]?.reference?.sha256;
      set((s) => {
        const { [sha256]: _, ...open } = s.open;
        const order = s.order.filter((x) => x !== sha256);
        return { open, order, active: s.active === sha256 ? (order.at(-1) ?? null) : s.active };
      });
      if (!get().active) ui().set({ view: "home", references: null, search: null });
      const shas = [sha256, reference].filter((x): x is string => !!x);
      const inUse = (x: string) => !!get().open[x] || Object.values(get().open).some((i) => i.reference?.sha256 === x);
      for (const x of shas) if (!inUse(x)) await api.close(x).catch(() => undefined);
    },
    activate(sha256) {
      if (!get().open[sha256]) return;
      set({ active: sha256 });
      const { view } = ui();
      ui().set({ references: null, search: null, view: view === "home" || view === "history" ? "analysis" : view });
    },
    select: (selection) => patch({ selection }),

    openClass(id, o = {}) {
      const inv = current();
      const row = inv?.classes.get(id);
      if (!inv || !row) return;
      const mode = o.mode ?? (row.status === "ok" && row.language !== "native" ? "java" : "bytecode");
      const options = { ...o };
      if (options.target && !options.target.owner) options.target = { ...options.target, owner: row.name };
      openTab({ id: `c:${id}`, kind: "class", ref: id, title: simpleName(row.name), mode }, options);
      patch({
        selection: o.finding ? { type: "finding", id: o.finding } : { type: "class", id, member: o.target?.member ?? undefined, desc: o.target?.desc ?? undefined },
      });
    },
    openResource(id, o = {}) {
      openTab({ id: `r:${id}`, kind: "resource", ref: id, title: simpleName(id), mode: "java" }, o);
      patch({ selection: o.finding ? { type: "finding", id: o.finding } : { type: "resource", id } });
    },
    openDiff(name) {
      openTab({ id: `d:${name}`, kind: "diff", ref: name, title: `${simpleName(name)} (compare)`, mode: "java" }, {});
    },
    openProjectDiff(id) {
      const name = current()?.classes.get(id)?.name;
      if (name) openTab({ id: `p:${id}`, kind: "project", ref: id, title: `${simpleName(name)} (project)`, mode: "java" }, {});
    },
    openFinding(finding, evidence) {
      const inv = current();
      if (!inv) return;
      const e = evidence ?? finding.evidence.find((x) => x.targetId && x.kind === "call") ?? finding.evidence.find((x) => x.targetId);
      const id = e?.targetId ?? finding.classId;
      if (id && inv.classes.has(id)) {
        const owner = inv.classes.get(id)!.name;
        const member = e?.method ?? (e ? undefined : finding.method);
        get().openClass(id, {
          finding: finding.id,
          target: { owner, member, desc: e?.methodDesc ?? (e ? undefined : finding.methodDesc), offset: e?.offset, line: e?.line ?? (e ? undefined : finding.line), kind: e?.kind, text: e?.text },
        });
      } else if (id && inv.summary.resources.some((r) => r.id === id)) get().openResource(id, { finding: finding.id });
      else patch({ selection: { type: "finding", id: finding.id } });
      if (!useSettings.getState().layout.inspector) useSettings.getState().setLayout({ inspector: true });
    },
    openHit(hit) {
      if (hit.resource) get().openResource(hit.resource);
      else if (hit.classId) {
        const target = hit.member ? { member: hit.member, desc: hit.desc, offset: hit.offset, line: hit.line, kind: hit.type, text: hit.label } : undefined;
        get().openClass(hit.classId, { target });
      }
    },

    activateTab(group, id) {
      const inv = current();
      const tab = inv?.groups[group]?.tabs.find((t) => t.id === id);
      if (!inv || !tab) return;
      patch({
        focus: group,
        groups: inv.groups.map((g, i) => (i === group ? { ...g, active: id } : g)),
        selection: tab.kind === "class" ? { type: "class", id: tab.ref } : tab.kind === "resource" ? { type: "resource", id: tab.ref } : inv.selection,
      });
    },
    closeTab(group, id) {
      const inv = current();
      if (!inv) return;
      const g = group ?? inv.focus;
      const target = inv.groups[g];
      const tabId = id ?? target?.active;
      if (!target || !tabId) return;
      const at = target.tabs.findIndex((t) => t.id === tabId);
      const tabs = target.tabs.filter((t) => t.id !== tabId);
      const active = target.active === tabId ? ((tabs[at] ?? tabs[at - 1])?.id ?? null) : target.active;
      let groups = inv.groups.map((x, i) => (i === g ? { tabs, active } : x));
      let focus = inv.focus;
      if (!tabs.length && groups.length > 1) {
        groups = groups.filter((_, i) => i !== g);
        focus = 0;
      }
      patch({ groups, focus });
    },
    closeOthers(group, id) {
      const inv = current();
      if (inv) patch({ groups: inv.groups.map((g, i) => (i === group ? { tabs: g.tabs.filter((t) => t.id === id), active: id } : g)) });
    },
    cycleTab(step) {
      const inv = current();
      const g = inv?.groups[inv.focus];
      if (!inv || !g || g.tabs.length < 2) return;
      const at = g.tabs.findIndex((t) => t.id === g.active);
      get().activateTab(inv.focus, g.tabs[(at + step + g.tabs.length) % g.tabs.length]!.id);
    },
    setMode(group, id, mode) {
      const inv = current();
      if (inv) patch({ groups: inv.groups.map((g, i) => (i === group ? { ...g, tabs: g.tabs.map((t) => (t.id === id ? { ...t, mode } : t)) } : g)) });
    },
    split() {
      const inv = current();
      const g = inv?.groups[inv.focus];
      const tab = g?.tabs.find((t) => t.id === g.active);
      if (!inv || !tab) return;
      if (inv.groups.length > 1) {
        const [a, b] = inv.groups as [Group, Group];
        const tabs = [...a.tabs, ...b.tabs.filter((t) => !a.tabs.some((x) => x.id === t.id))];
        patch({ groups: [{ tabs, active: tab.id }], focus: 0 });
      } else patch({ groups: [...inv.groups, { tabs: [tab], active: tab.id }], focus: 1 });
    },
    travel(step) {
      const inv = current();
      const next = inv?.places[inv.place + step];
      if (!inv || !next) return;
      patch({ place: inv.place + step });
      const o: OpenOptions = { target: next.target, finding: next.finding, line: next.line, silent: true, mode: next.tab.mode };
      if (next.tab.kind === "class") get().openClass(next.tab.ref, o);
      else if (next.tab.kind === "resource") get().openResource(next.tab.ref, o);
      else openTab(next.tab, o);
    },
    showGraph(mode, focus, depth = 1) {
      patch({ graph: { mode, focus, depth } });
      ui().set({ view: "graph" });
    },
    async findReferences(owner, name, desc) {
      const session = get().active;
      if (!session) return;
      const title = `${dots(owner)}${name ? `.${name}` : ""}`;
      ui().set({ references: { title, items: [], truncated: false, running: true }, bottomTab: "references" });
      if (!useSettings.getState().layout.bottom) useSettings.getState().setLayout({ bottom: true });
      try {
        const found = await api.references(session, owner, name, desc);
        if (ui().references?.title === title) ui().set({ references: { title, ...found, running: false } });
      } catch (e) {
        ui().set({ references: null });
        ui().fail("Could not search references", e);
      }
    },
    async searchAll(query) {
      const session = get().active;
      if (!session || !query.trim()) return;
      const empty = { query, hits: [], source: [], truncated: false, searched: 0 };
      ui().set({ search: { ...empty, running: true }, bottomTab: "search" });
      if (!useSettings.getState().layout.bottom) useSettings.getState().setLayout({ bottom: true });
      try {
        const [hits, source] = await Promise.all([api.search(session, query, 1000), api.searchSource(session, query, false)]);
        if (ui().search?.query === query)
          ui().set({ search: { query, running: false, hits: hits.items, truncated: hits.truncated, source: source.items, searched: source.searched } });
      } catch (e) {
        ui().set({ search: { ...empty, running: false } });
        ui().fail("Search failed", e);
      }
    },
    review: (finding, state, note) => annotate("Could not save the review", (s) => api.setReview(s, finding, state, note)),
    bookmark: (target, label, member = null) => annotate("Could not save the bookmark", (s) => api.toggleBookmark(s, target, label, member)),
    note: (target, body) => annotate("Could not save the note", (s) => api.setNote(s, target, body)),
  };
});

export const useInvestigation = (): Investigation | undefined => useWorkspace((s) => (s.active ? s.open[s.active] : undefined));

export const reviewOf = (inv: Investigation, finding: string): ReviewState =>
  inv.annotations.reviews.find((r) => r.finding === finding)?.state ?? "unreviewed";
