import { useVirtualizer } from "@tanstack/react-virtual";
import { lazy, Suspense, useMemo, useRef, useState } from "react";
import { Checkbox, Empty } from "@/components/common/controls";
import { cx } from "@/lib/cx";
import { bytes, plural } from "@/lib/format";
import { type Investigation, useWorkspace } from "@/stores/workspace";

const ResourceViewer = lazy(() => import("@/components/editor/ResourceViewer"));

export function ResourcesView({ inv }: { inv: Investigation }) {
  const [text, setText] = useState("");
  const [kind, setKind] = useState("");
  const [flagged, setFlagged] = useState(false);
  const { select, openResource } = useWorkspace.getState();
  const all = inv.summary.resources;
  const marked = useMemo(() => new Set(inv.summary.findings.flatMap((f) => f.evidence.map((e) => e.targetId))), [inv.summary]);
  const kinds = useMemo(() => [...new Set(all.map((r) => r.kind))].sort(), [all]);
  const rows = useMemo(() => {
    const q = text.trim().toLowerCase();
    return all.filter((r) => (!kind || r.kind === kind) && (!q || r.id.toLowerCase().includes(q)) && (!flagged || r.mismatch || marked.has(r.id)));
  }, [all, text, kind, flagged, marked]);
  const scroller = useRef<HTMLDivElement>(null);
  const virtual = useVirtualizer({ count: rows.length, getScrollElement: () => scroller.current, estimateSize: () => 26, overscan: 12 });
  const selected = inv.selection?.type === "resource" ? inv.selection.id : null;
  const key = (e: React.KeyboardEvent) => {
    const step = e.key === "ArrowDown" ? 1 : e.key === "ArrowUp" ? -1 : 0;
    if (!step) return;
    e.preventDefault();
    const to = Math.min(rows.length - 1, Math.max(0, rows.findIndex((r) => r.id === selected) + step));
    if (rows[to]) select({ type: "resource", id: rows[to]!.id });
    virtual.scrollToIndex(to);
  };
  return (
    <div className="flex h-full min-h-0 bg-app">
      <div className="flex w-[44%] min-w-72 flex-col border-r border-line">
        <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-line px-3 py-1.5">
          <input className="field min-w-32 flex-1" placeholder="Filter resources" aria-label="Filter resources" value={text} spellCheck={false} onChange={(e) => setText(e.target.value)} />
          <select className="field" aria-label="Content type" value={kind} onChange={(e) => setKind(e.target.value)}><option value="">All types</option>{kinds.map((k) => <option key={k}>{k}</option>)}</select>
          <Checkbox checked={flagged} onChange={setFlagged}>Flagged only</Checkbox>
        </div>
        <div ref={scroller} role="listbox" aria-label="Resources" tabIndex={0} onKeyDown={key} className="min-h-0 flex-1 overflow-auto focus-visible:outline-none">
          <div className="relative" style={{ height: virtual.getTotalSize() }}>
            {virtual.getVirtualItems().map((v) => {
              const r = rows[v.index]!;
              return (
                <div key={r.id} role="option" aria-selected={selected === r.id} title={r.id} onClick={() => select({ type: "resource", id: r.id })} onDoubleClick={() => openResource(r.id)}
                  className={cx("absolute inset-x-0 grid h-[26px] grid-cols-[minmax(0,1fr)_76px_64px] items-center gap-2 px-3 text-xs", selected === r.id ? "bg-raised" : "row-hover")} style={{ transform: `translateY(${v.start}px)` }}>
                  <span className="flex min-w-0 items-center gap-2"><span className="truncate font-mono text-2xs" dir="rtl"><bdi>{r.id}</bdi></span>{(r.mismatch || marked.has(r.id)) && <span className="size-1.5 shrink-0 rounded-full bg-warning" data-tip={r.mismatch ? "Content does not match the extension" : "Part of a finding"} />}</span>
                  <span className="truncate text-2xs text-dim">{r.kind}</span><span className="text-right text-2xs tabular-nums text-dim">{bytes(r.size)}</span>
                </div>
              );
            })}
          </div>
          {!rows.length && <Empty title={all.length ? "No matching resources" : "This archive has no resources"} />}
        </div>
        <p className="shrink-0 border-t border-line px-3 py-1 text-2xs text-dim">{plural(rows.length, "resource")}. Nothing here is run or rendered as a web page.</p>
      </div>
      <div className="min-w-0 flex-1 bg-editor">
        {selected ? <Suspense fallback={null}><ResourceViewer session={inv.summary.sha256} id={selected} /></Suspense> : <Empty title="No resource selected">Select one to preview it as text, an image or hex.</Empty>}
      </div>
    </div>
  );
}
