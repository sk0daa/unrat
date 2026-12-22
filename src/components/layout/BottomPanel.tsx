import { useVirtualizer } from "@tanstack/react-virtual";
import { X } from "lucide-react";
import { useMemo, useRef } from "react";
import { Button, Empty, IconButton } from "@/components/common/controls";
import { FindingsTable } from "@/components/findings/FindingsTable";
import { cx } from "@/lib/cx";
import { dots, plural, simpleName } from "@/lib/format";
import { toggleBottom } from "@/services/actions";
import { api } from "@/services/api";
import { type BottomTab, useUi } from "@/stores/ui";
import { type Investigation, useWorkspace } from "@/stores/workspace";
import type { Hit } from "@/types";

/** Virtual list of one-line results. */
function Rows<T>({ items, render, label }: { items: T[]; render(item: T): React.ReactNode; label: string }) {
  const scroller = useRef<HTMLDivElement>(null);
  const virtual = useVirtualizer({ count: items.length, getScrollElement: () => scroller.current, estimateSize: () => 25, overscan: 12 });
  return (
    <div ref={scroller} role="list" aria-label={label} className="min-h-0 flex-1 overflow-auto py-1">
      <div className="relative" style={{ height: virtual.getTotalSize() }}>
        {virtual.getVirtualItems().map((v) => <div key={v.key} role="listitem" className="absolute inset-x-0 h-[25px]" style={{ transform: `translateY(${v.start}px)` }}>{render(items[v.index]!)}</div>)}
      </div>
    </div>
  );
}

const row = "row-hover grid h-full w-full grid-cols-[92px_minmax(0,1.2fr)_minmax(0,1fr)] items-center gap-3 px-3 text-left text-xs";

function HitRow({ hit }: { hit: Hit }) {
  return (
    <button type="button" className={row} onClick={() => useWorkspace.getState().openHit(hit)}>
      <span className="text-dim">{hit.type}</span>
      <span className="truncate font-mono text-2xs" title={hit.label}>{hit.label}</span>
      <span className="truncate font-mono text-2xs text-dim">{hit.className ? `${dots(hit.className)}${hit.member ? `.${hit.member}` : ""}` : hit.resource}</span>
    </button>
  );
}

function References() {
  const refs = useUi((s) => s.references);
  if (!refs) return <Empty title="No reference search yet">Press Shift+F12 on a symbol, or choose Show references on a class.</Empty>;
  return (
    <div className="flex h-full flex-col">
      <p className="shrink-0 truncate border-b border-line px-3 py-1.5 text-xs text-dim">
        {refs.running ? "Searching for " : `${plural(refs.items.length, "static reference")}${refs.truncated ? " (limit reached)" : ""} to `}<span className="font-mono text-2xs text-text">{refs.title}</span>
      </p>
      {!refs.running && !refs.items.length ? <Empty title="No static references">It may still be reached through reflection, a mixin or the mod loader.</Empty> : <Rows label="References" items={refs.items} render={(h) => <HitRow hit={h} />} />}
    </div>
  );
}

function SearchResults({ inv }: { inv: Investigation }) {
  const search = useUi((s) => s.search);
  const { searchAll, openClass } = useWorkspace.getState();
  type Item = { hit?: Hit; source?: { classId: string; line: number; column: number; text: string } };
  const items = useMemo<Item[]>(() => (search ? [...search.hits.map((hit) => ({ hit })), ...search.source.map((source) => ({ source }))] : []), [search]);
  const total = useMemo(() => inv.summary.classes.filter((c) => !simpleName(c.name).includes("$")).length, [inv.summary]);
  const recover = async () => {
    const ui = useUi.getState();
    try {
      const r = await ui.job("Recovering all source", (id) => api.recoverAll(id, inv.summary.sha256));
      ui.log("info", `Recovered source for ${plural(r.done - r.failed, "class", "classes")}. ${r.failed} failed.${r.cancelled ? " Cancelled before the end." : ""}`);
      if (search) await searchAll(search.query);
    } catch (e) {
      ui.fail("Could not recover all source", e);
    }
  };
  return (
    <div className="flex h-full flex-col">
      <form className="flex shrink-0 items-center gap-2 border-b border-line px-3 py-1.5" onSubmit={(e) => (e.preventDefault(), void searchAll(String(new FormData(e.currentTarget).get("q") ?? "")))}>
        <input key={search?.query} name="q" id="global-search" defaultValue={search?.query} className="field h-6 w-72" placeholder="Search names, strings and recovered source" aria-label="Search everywhere" spellCheck={false} />
        <Button type="submit" className="h-6">Search</Button>
        <span className="min-w-0 flex-1 truncate text-2xs text-dim">
          {search?.running ? "Searching" : search && `${plural(items.length, "result")}${search.truncated ? " (limit reached)" : ""}. Source text searched in ${search.searched.toLocaleString("en-US")} of ${total.toLocaleString("en-US")} files.`}
        </span>
        {search && !search.running && search.searched < total && <Button variant="ghost" className="h-6" data-tip="Recovers source for every class so the search covers all of it" onClick={() => void recover()}>Recover all source</Button>}
      </form>
      {search && !search.running && !items.length && <Empty title={`No results for “${search.query}”`} />}
      <Rows label="Search results" items={items} render={({ hit, source }) => hit ? <HitRow hit={hit} /> : (
        <button type="button" className={row} onClick={() => openClass(source!.classId, { mode: "java", line: source!.line })}>
          <span className="text-dim">source</span>
          <span className="truncate font-mono text-2xs" title={source!.text}>{source!.text.trim()}</span>
          <span className="truncate font-mono text-2xs text-dim">{dots(source!.classId.replace(/\.class$/, ""))}:{source!.line}</span>
        </button>
      )} />
    </div>
  );
}

function Log({ level }: { level?: "error" }) {
  const logs = useUi((s) => s.logs);
  const items = useMemo(() => (level ? logs.filter((l) => l.level === level) : logs), [logs, level]);
  if (!items.length) return <Empty title="Nothing logged" />;
  return <Rows label="Analysis log" items={items} render={(l) => (
    <p className="selectable flex h-full items-center gap-3 px-3 font-mono text-2xs" title={l.message}>
      <span className="shrink-0 text-muted">{l.time.toLocaleTimeString("en-GB")}</span>
      <span className={cx("truncate", l.level === "error" ? "text-critical" : l.level === "warning" ? "text-warning" : "text-text")}>{l.message}</span>
    </p>
  )} />;
}

function Issues({ inv, kind }: { inv: Investigation; kind: "errors" | "warnings" }) {
  const s = inv.summary;
  const logs = useUi((st) => st.logs);
  const items = useMemo(() => {
    if (kind === "errors")
      return [
        ...s.failures.filter((f) => !f.limit).map((f) => ({ a: f.stage, b: f.reason, c: f.id })),
        ...s.nested.filter((n) => n.error).map((n) => ({ a: "nested archive", b: n.error!, c: n.id })),
        ...logs.filter((l) => l.level === "error").map((l) => ({ a: "application", b: l.message, c: "" })),
      ];
    return [
      ...s.failures.filter((f) => f.limit).map((f) => ({ a: "limit reached", b: f.reason, c: f.id })),
      ...s.anomalies.map((a) => ({ a: "archive", b: a.detail, c: a.entry ?? "" })),
      ...s.metadata.warnings.map((w) => ({ a: "metadata", b: w, c: "" })),
      ...logs.filter((l) => l.level === "warning").map((l) => ({ a: "application", b: l.message, c: "" })),
    ];
  }, [s, logs, kind]);
  if (!items.length) return <Empty title={kind === "errors" ? "No errors" : "No warnings"} />;
  return <Rows label={kind} items={items} render={(i) => {
    const known = inv.classes.has(i.c);
    return (
      <button type="button" disabled={!known} className={cx(row, "!opacity-100")} onClick={() => useWorkspace.getState().openClass(i.c, { mode: "bytecode" })}>
        <span className="truncate text-dim">{i.a}</span><span className="truncate" title={i.b}>{i.b}</span><span className="truncate font-mono text-2xs text-dim" title={i.c}>{i.c}</span>
      </button>
    );
  }} />;
}

export function BottomPanel({ inv }: { inv: Investigation }) {
  const tab = useUi((s) => s.bottomTab);
  const set = useUi((s) => s.set);
  const s = inv.summary;
  const TABS: [BottomTab, string, number?][] = [
    ["findings", "Findings", s.findings.length], ["references", "References"], ["search", "Search results"], ["log", "Analysis log"],
    ["errors", "Errors", s.failures.filter((f) => !f.limit).length + s.nested.filter((n) => n.error).length],
    ["warnings", "Warnings", s.failures.filter((f) => f.limit).length + s.anomalies.length + s.metadata.warnings.length],
  ];
  return (
    <section aria-label="Bottom panel" className="flex h-full min-h-0 flex-col bg-panel">
      <div role="tablist" className="flex h-8 shrink-0 items-center gap-1 border-b border-line px-1.5">
        {TABS.map(([id, label, count]) => (
          <button key={id} type="button" role="tab" aria-selected={tab === id} onClick={() => set({ bottomTab: id })} className={cx("relative h-full px-2 text-xs", tab === id ? "text-text" : "text-dim hover:text-text")}>
            {label}{!!count && <span className="ml-1.5 text-2xs tabular-nums text-muted">{count}</span>}
            {tab === id && <span className="absolute inset-x-2 bottom-0 h-px bg-accent" />}
          </button>
        ))}
        <IconButton label="Hide panel (Ctrl+J)" className="ml-auto" onClick={toggleBottom}><X size={13} /></IconButton>
      </div>
      <div className="min-h-0 flex-1">
        {tab === "findings" && <FindingsTable inv={inv} />}
        {tab === "references" && <References />}
        {tab === "search" && <SearchResults inv={inv} />}
        {tab === "log" && <Log />}
        {(tab === "errors" || tab === "warnings") && <Issues inv={inv} kind={tab} />}
      </div>
    </section>
  );
}
