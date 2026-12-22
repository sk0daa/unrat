import { useVirtualizer } from "@tanstack/react-virtual";
import { useMemo, useRef, useState } from "react";
import { Button, Checkbox, Empty, Facts, Segmented } from "@/components/common/controls";
import { SeverityLabel } from "@/components/common/Severity";
import { cx } from "@/lib/cx";
import { bytes, dots, loaderNames, number, plural } from "@/lib/format";
import { api } from "@/services/api";
import { useUi } from "@/stores/ui";
import { useInvestigation, useWorkspace } from "@/stores/workspace";
import type { Comparison, Summary } from "@/types";

type Tab = "classes" | "resources" | "metadata" | "findings";
const STATUS: Record<string, { label: string; tone: string }> = {
  added: { label: "Added", tone: "text-success" }, removed: { label: "Removed", tone: "text-critical" }, modified: { label: "Modified", tone: "text-warning" }, rebuilt: { label: "Rebuilt", tone: "text-dim" }, identical: { label: "Identical", tone: "text-muted" },
};

function FileCard({ title, summary, action, empty }: { title: string; summary?: Summary | null; action: React.ReactNode; empty: string }) {
  const m = summary?.metadata.mods[0];
  return (
    <section className="min-w-0 flex-1 rounded-lg border border-line bg-panel p-3.5">
      <div className="mb-2 flex h-7 items-center justify-between gap-2"><h2 className="label">{title}</h2>{action}</div>
      {summary ? (
        <>
          <p className="mb-2 truncate text-sm">{summary.fileName}</p>
          <Facts rows={[["Mod", m?.name && `${m.name} ${m.version ?? ""}`], ["Loader", loaderNames(summary.metadata.loaders)], ["Size", bytes(summary.size)], ["Classes", number(summary.counts.classes)], ["SHA-256", <span key="h" className="break-all font-mono text-2xs">{summary.sha256}</span>]]} />
        </>
      ) : <p className="text-xs text-dim">{empty}</p>}
    </section>
  );
}

function Results({ c }: { c: Comparison }) {
  const [tab, setTab] = useState<Tab>("classes");
  const [only, setOnly] = useState("");
  const [text, setText] = useState("");
  const { openDiff, openFinding } = useWorkspace.getState();
  type Line = { key: string; label: string; status: string; detail: string };
  const lines = useMemo<Line[]>(() => {
    if (tab === "classes")
      return c.classes.map((x) => ({
        key: x.name, label: dots(x.name), status: x.status,
        detail: [x.addedMethods.length && `${plural(x.addedMethods.length, "method")} added`, x.removedMethods.length && `${plural(x.removedMethods.length, "method")} removed`].filter(Boolean).join(", ") || (x.status === "rebuilt" ? "Same instructions, different debug data" : ""),
      }));
    if (tab === "resources") return c.resources.map((x) => ({ key: x.path, label: x.path, status: x.status, detail: `${x.referenceId ? bytes(x.referenceSize) : "none"} to ${x.subjectId ? bytes(x.subjectSize) : "none"}` }));
    return [];
  }, [c, tab]);
  const q = text.trim().toLowerCase();
  const shown = lines.filter((l) => (!only || l.status === only) && (!q || l.label.toLowerCase().includes(q)));
  const scroller = useRef<HTMLDivElement>(null);
  const virtual = useVirtualizer({ count: shown.length, getScrollElement: () => scroller.current, estimateSize: () => 27, overscan: 12 });
  const counts = tab === "classes" ? c.classCounts : c.resourceCounts;
  return (
    <section className="flex min-h-0 flex-1 flex-col rounded-lg border border-line bg-panel">
      <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-line px-3 py-1.5">
        <Segmented label="Differences" value={tab} onChange={(t) => (setTab(t), setOnly(""))} options={[
          { value: "classes", label: "Classes", count: c.classes.length }, { value: "resources", label: "Resources", count: c.resources.length }, { value: "metadata", label: "Metadata", count: c.metadata.length }, { value: "findings", label: "New findings", count: c.newFindings.length },
        ]} />
        {(tab === "classes" || tab === "resources") && (
          <>
            <input className="field h-6 w-44" placeholder="Filter by name" aria-label="Filter differences" value={text} onChange={(e) => setText(e.target.value)} />
            <Checkbox checked={only === "modified"} onChange={(v) => setOnly(v ? "modified" : "")}>Modified only</Checkbox>
            <span className="ml-auto flex gap-3 text-2xs">
              {Object.entries(counts).filter(([, n]) => n > 0).map(([k, n]) => <button key={k} type="button" disabled={k === "identical"} aria-pressed={only === k} onClick={() => setOnly(only === k ? "" : k)} className={cx("!opacity-100 enabled:hover:underline", STATUS[k]?.tone, only === k && "underline")}>{STATUS[k]?.label ?? k} <span className="tabular-nums">{number(n)}</span></button>)}
            </span>
          </>
        )}
      </div>
      {tab === "metadata" ? (
        <div className="selectable overflow-auto p-3 text-xs">
          {!c.metadata.length && <p className="text-dim">The declared metadata, dependencies and entrypoints match.</p>}
          {c.metadata.map((m) => <div key={m.field} className="grid grid-cols-[150px_1fr_1fr] gap-4 border-b border-line py-1.5 last:border-0"><span className="text-dim">{m.field}</span><span className="break-words"><span className="block text-2xs text-muted">Reference</span>{m.reference ?? "Not present"}</span><span className="break-words"><span className="block text-2xs text-muted">Inspected</span>{m.subject ?? "Not present"}</span></div>)}
        </div>
      ) : tab === "findings" ? (
        <div className="overflow-auto py-1">
          {!c.newFindings.length && <p className="px-3 py-2 text-xs text-dim">The inspected file has no findings that are missing from the reference.</p>}
          {c.newFindings.map((f) => <button key={f.id} type="button" onClick={() => openFinding(f)} className="row-hover grid h-7 w-full grid-cols-[110px_minmax(0,1.4fr)_minmax(0,1fr)] items-center gap-3 px-3 text-left text-xs"><SeverityLabel severity={f.severity} /><span className="truncate">{f.title}</span><span className="truncate font-mono text-2xs text-dim">{f.className && dots(f.className)}</span></button>)}
        </div>
      ) : shown.length ? (
        <div ref={scroller} role="list" className="min-h-0 flex-1 overflow-auto">
          <div className="relative" style={{ height: virtual.getTotalSize() }}>
            {virtual.getVirtualItems().map((v) => {
              const l = shown[v.index]!;
              return <button key={l.key} type="button" role="listitem" onClick={() => openDiff(l.key)} className="row-hover absolute inset-x-0 grid h-[27px] grid-cols-[76px_minmax(0,1.6fr)_minmax(0,1fr)] items-center gap-3 px-3 text-left text-xs" style={{ transform: `translateY(${v.start}px)` }}><span className={STATUS[l.status]?.tone}>{STATUS[l.status]?.label ?? l.status}</span><span className="truncate font-mono text-2xs" title={l.label}>{l.label}</span><span className="truncate text-2xs text-dim">{l.detail}</span></button>;
            })}
          </div>
        </div>
      ) : <Empty title={lines.length ? "Nothing matches" : `No different ${tab}`} />}
    </section>
  );
}

export function CompareView() {
  const inv = useInvestigation();
  const { openDialog, patch } = useWorkspace.getState();
  const [basis, setBasis] = useState(inv?.comparison?.trustBasis ?? "");
  const [busy, setBusy] = useState(false);
  const reference = inv?.reference;
  const c = inv?.comparison;
  const pick = async () => {
    if (!inv) return;
    const path = await api.pick("Choose the trusted reference");
    if (!path) return;
    const ui = useUi.getState();
    setBusy(true);
    try {
      const summary = await ui.job("Analysing the reference", (id) => api.open(id, path));
      patch({ reference: summary, comparison: null }, inv.summary.sha256);
    } catch (e) {
      ui.fail("Could not open the reference", e);
    } finally {
      setBusy(false);
    }
  };
  const run = async () => {
    if (!inv || !reference) return;
    setBusy(true);
    try {
      patch({ comparison: await api.compare(inv.summary.sha256, reference.sha256, basis.trim()) }, inv.summary.sha256);
    } catch (e) {
      useUi.getState().fail("Could not compare the files", e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="flex h-full min-h-0 flex-col gap-3 overflow-auto bg-app p-4">
      <div className="flex shrink-0 gap-3">
        <FileCard title="Inspected file" summary={inv?.summary} empty="Open the file you want to check." action={<Button onClick={() => void openDialog()}>{inv ? "Open another" : "Open file"}</Button>} />
        <FileCard title="Trusted reference" summary={reference} empty={inv ? "Choose a copy of the same mod or client from a source you trust." : "Open the inspected file first."} action={<Button disabled={!inv || busy} onClick={() => void pick()}>{reference ? "Change" : "Choose file"}</Button>} />
      </div>
      {inv && reference && (
        <form className="flex shrink-0 items-end gap-2" onSubmit={(e) => (e.preventDefault(), void run())}>
          <label className="flex flex-1 flex-col gap-1 text-xs text-dim">Why do you trust the reference?
            <input className="field" value={basis} onChange={(e) => setBasis(e.target.value)} placeholder="For example: downloaded from the author's Modrinth page, hash matches" />
          </label>
          <Button type="submit" variant="primary" disabled={!basis.trim() || busy}>Compare</Button>
        </form>
      )}
      {c && (
        <>
          <div className="shrink-0 text-xs text-dim">
            {c.identicalFiles && <p className="text-success">Both files are byte-for-byte identical.</p>}
            {c.notes.map((n) => <p key={n}>{n}</p>)}
          </div>
          {!c.identicalFiles && <div className="flex min-h-72 flex-1 flex-col"><Results c={c} /></div>}
        </>
      )}
      {!inv && <Empty title="Compare a file with a trusted copy">You will see which classes, resources, metadata and findings differ, with the source side by side.</Empty>}
    </div>
  );
}
