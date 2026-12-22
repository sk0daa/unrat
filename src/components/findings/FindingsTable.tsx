import { useVirtualizer } from "@tanstack/react-virtual";
import { ArrowDown, ArrowUp } from "lucide-react";
import { useMemo, useRef, useState } from "react";
import { Empty } from "@/components/common/controls";
import { SeverityLabel } from "@/components/common/Severity";
import { cx } from "@/lib/cx";
import { dots, SEVERITIES, SEVERITY_LABEL, simpleName, plural } from "@/lib/format";
import { classMenu, copy } from "@/services/actions";
import { useUi } from "@/stores/ui";
import { type Investigation, useWorkspace } from "@/stores/workspace";
import type { Finding, ReviewState, SeverityName } from "@/types";

export const REVIEW_LABEL: Record<ReviewState, string> = {
  unreviewed: "Unreviewed", investigating: "Investigating", explained: "Explained", confirmed: "Confirmed concern", false_positive: "False positive",
};
const CONFIDENCE = { HIGH: 0, MEDIUM: 1, LOW: 2 };
const CONFIDENCE_LABEL = { HIGH: "High", MEDIUM: "Medium", LOW: "Low" };
type Column = "severity" | "title" | "className" | "method" | "confidence" | "category" | "review";

export interface Row extends Finding {
  review: ReviewState;
}

export function sortFindings(rows: Row[], column: Column, descending: boolean): Row[] {
  const value = (r: Row): number | string => {
    if (column === "severity") return SEVERITIES.indexOf(r.severity);
    if (column === "confidence") return CONFIDENCE[r.confidence];
    return r[column] ?? "\uffff";
  };
  return [...rows].sort((a, b) => {
    const x = value(a);
    const y = value(b);
    const order = typeof x === "number" ? x - (y as number) : x.localeCompare(y as string);
    return (descending ? -order : order) || SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || a.title.localeCompare(b.title);
  });
}

const COLUMNS: { id: Column; label: string; width: string }[] = [
  { id: "severity", label: "Severity", width: "116px" },
  { id: "title", label: "Finding", width: "minmax(180px,3fr)" },
  { id: "className", label: "Class", width: "minmax(84px,.9fr)" },
  { id: "method", label: "Method", width: "minmax(68px,.6fr)" },
  { id: "confidence", label: "Confidence", width: "84px" },
  { id: "category", label: "Category", width: "minmax(124px,.8fr)" },
  { id: "review", label: "Review", width: "132px" },
];
const GRID = COLUMNS.map((c) => c.width).join(" ");

export function FindingsTable({ inv }: { inv: Investigation }) {
  const [text, setText] = useState("");
  const [severity, setSeverity] = useState<SeverityName | "">("");
  const [category, setCategory] = useState("");
  const [review, setReview] = useState<ReviewState | "">("");
  const [sort, setSort] = useState<{ column: Column; descending: boolean }>({ column: "severity", descending: false });
  const all = useMemo(() => {
    const states = new Map(inv.annotations.reviews.map((r) => [r.finding, r.state]));
    return inv.summary.findings.map((f): Row => ({ ...f, review: states.get(f.id) ?? "unreviewed" }));
  }, [inv.summary.findings, inv.annotations.reviews]);
  const categories = useMemo(() => [...new Set(all.map((f) => f.category))].sort(), [all]);
  const rows = useMemo(() => {
    const q = text.trim().toLowerCase();
    return sortFindings(
      all.filter((f) => (!severity || f.severity === severity) && (!category || f.category === category) && (!review || f.review === review)
        && (!q || `${f.title} ${dots(f.className ?? "")} ${f.method ?? ""}`.toLowerCase().includes(q))),
      sort.column, sort.descending,
    );
  }, [all, text, severity, category, review, sort]);
  const scroller = useRef<HTMLDivElement>(null);
  const virtual = useVirtualizer({ count: rows.length, getScrollElement: () => scroller.current, estimateSize: () => 28, overscan: 10 });
  const selected = inv.selection?.type === "finding" ? inv.selection.id : null;
  const { openFinding, select } = useWorkspace.getState();

  if (inv.summary.priority === "unchecked")
    return (
      <Empty title="This file was not checked">
        {inv.summary.resources.some((r) => r.extension === "java" || r.path.endsWith(".java.txt"))
          ? "It holds source text. UNRAT checks compiled code, so the lack of findings says nothing about it. Open the original JAR for its findings. They still apply."
          : "UNRAT checks compiled code, and this file has none. The lack of findings says nothing about it."}
      </Empty>
    );
  if (!all.length)
    return <Empty title="No findings">None of the review rules matched the code that could be read. This does not prove that the file is safe.</Empty>;

  const key = (e: React.KeyboardEvent) => {
    const at = rows.findIndex((r) => r.id === selected);
    const step = e.key === "ArrowDown" ? 1 : e.key === "ArrowUp" ? -1 : 0;
    if (step) {
      const to = Math.min(rows.length - 1, Math.max(0, at + step));
      if (rows[to]) select({ type: "finding", id: rows[to]!.id });
      virtual.scrollToIndex(to);
    } else if (e.key === "Enter" && rows[at]) openFinding(rows[at]!);
    else return;
    e.preventDefault();
  };

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-line px-3 py-1.5">
        <input className="field h-6 w-48" placeholder="Filter findings" aria-label="Filter findings" value={text} onChange={(e) => setText(e.target.value)} />
        <select className="field h-6" aria-label="Severity" value={severity} onChange={(e) => setSeverity(e.target.value as SeverityName)}>
          <option value="">All severities</option>
          {SEVERITIES.map((s) => <option key={s} value={s}>{SEVERITY_LABEL[s]}</option>)}
        </select>
        <select className="field h-6 max-w-44" aria-label="Category" value={category} onChange={(e) => setCategory(e.target.value)}>
          <option value="">All categories</option>
          {categories.map((c) => <option key={c}>{c}</option>)}
        </select>
        <select className="field h-6" aria-label="Review state" value={review} onChange={(e) => setReview(e.target.value as ReviewState)}>
          <option value="">Any review state</option>
          {Object.entries(REVIEW_LABEL).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
        <span className="ml-auto text-2xs tabular-nums text-dim">{rows.length === all.length ? plural(all.length, "finding") : `${rows.length} of ${all.length}`}</span>
      </div>
      <div ref={scroller} role="grid" aria-label="Findings" aria-rowcount={rows.length} tabIndex={0} onKeyDown={key} className="min-h-0 flex-1 overflow-auto focus-visible:outline-none">
        <div className="min-w-[788px]">
          <div role="row" className="sticky top-0 z-10 grid h-7 items-center border-b border-line bg-panel" style={{ gridTemplateColumns: GRID }}>
            {COLUMNS.map((c) => {
              const on = sort.column === c.id;
              return (
                <button
                  key={c.id} type="button" role="columnheader" aria-sort={on ? (sort.descending ? "descending" : "ascending") : "none"}
                  onClick={() => setSort({ column: c.id, descending: on && !sort.descending })}
                  className={cx("flex h-full items-center gap-1 px-3 text-left text-2xs font-medium", on ? "text-text" : "text-dim hover:text-text")}
                >
                  {c.label}{on && (sort.descending ? <ArrowUp size={11} /> : <ArrowDown size={11} />)}
                </button>
              );
            })}
          </div>
          {!rows.length && <p className="px-3 py-4 text-xs text-dim">No findings match these filters.</p>}
          <div className="relative" style={{ height: virtual.getTotalSize() }}>
            {virtual.getVirtualItems().map((v) => {
              const f = rows[v.index]!;
              return (
                <div
                  key={f.id} role="row" aria-selected={selected === f.id}
                  onClick={() => openFinding(f)}
                  onContextMenu={(e) => {
                    e.preventDefault();
                    select({ type: "finding", id: f.id });
                    const row = f.classId ? inv.classes.get(f.classId) : undefined;
                    useUi.getState().set({
                      menu: {
                        x: e.clientX, y: e.clientY,
                        items: [
                          { label: "Go to evidence", run: () => openFinding(f) },
                          { label: "Copy finding", run: () => void copy(`${SEVERITY_LABEL[f.severity]}: ${f.title}\n${f.className ? dots(f.className) : ""}${f.method ? `.${f.method}` : ""}\n${f.evidence.map((x) => `- ${x.text}`).join("\n")}`, "Finding") },
                          ...(row ? classMenu(row).slice(3).map((i, n) => ({ ...i, separated: n === 0 || i.separated })) : []),
                        ],
                      },
                    });
                  }}
                  className={cx("absolute inset-x-0 grid h-7 items-center text-xs", selected === f.id ? "bg-raised" : "row-hover", f.review === "explained" || f.review === "false_positive" ? "text-dim" : "")}
                  style={{ gridTemplateColumns: GRID, transform: `translateY(${v.start}px)` }}
                >
                  <span role="gridcell" className="px-3"><SeverityLabel severity={f.severity} /></span>
                  <span role="gridcell" className="truncate px-3" title={f.title}>{f.title}</span>
                  <span role="gridcell" className="truncate px-3 font-mono text-2xs" title={f.className && dots(f.className)}>{f.className ? simpleName(f.className) : ""}</span>
                  <span role="gridcell" className="truncate px-3 font-mono text-2xs text-dim">{f.method}</span>
                  <span role="gridcell" className="px-3 text-dim">{CONFIDENCE_LABEL[f.confidence]}</span>
                  <span role="gridcell" className="truncate px-3 text-dim">{f.category}</span>
                  <span role="gridcell" className={cx("truncate px-3", f.review === "confirmed" ? "text-critical" : f.review === "unreviewed" ? "text-muted" : "text-dim")}>{REVIEW_LABEL[f.review]}</span>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
}
