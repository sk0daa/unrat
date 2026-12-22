import { useVirtualizer } from "@tanstack/react-virtual";
import { useDeferredValue, useEffect, useRef, useState } from "react";
import { Button, Checkbox, Empty } from "@/components/common/controls";
import { cx } from "@/lib/cx";
import { dots, number, plural, simpleName } from "@/lib/format";
import { copy } from "@/services/actions";
import { api } from "@/services/api";
import { useSettings } from "@/stores/settings";
import { useUi } from "@/stores/ui";
import { type Investigation, useWorkspace } from "@/stores/workspace";
import type { StringItem, StringPlace } from "@/types";

const CATEGORIES: [string, string][] = [
  ["", "All strings"], ["url", "URLs"], ["service", "Service endpoints"], ["domain", "Domains"], ["ip", "IP addresses"], ["path", "Paths"], ["config", "Configuration keys"], ["encoded", "Encoded-looking"], ["text", "Text"],
];
const PAGE = 300;

export function StringsView({ inv }: { inv: Investigation }) {
  const session = inv.summary.sha256;
  const reveal = useSettings((s) => s.revealSensitive);
  const update = useSettings((s) => s.update);
  const [text, setText] = useState("");
  const query = useDeferredValue(text);
  const [category, setCategory] = useState("");
  const [data, setData] = useState<{ total: number; counts: Record<string, number>; items: StringItem[] }>();
  const [selected, setSelected] = useState<StringItem | null>(null);
  const [busy, setBusy] = useState(false);
  const scroller = useRef<HTMLDivElement>(null);
  const items = data?.items ?? [];
  const virtual = useVirtualizer({ count: items.length, getScrollElement: () => scroller.current, estimateSize: () => 26, overscan: 15 });
  const { openClass, openResource, openFinding } = useWorkspace.getState();

  useEffect(() => {
    let live = true;
    const timer = setTimeout(() => {
      api.strings(session, { query, category, offset: 0, limit: PAGE, reveal }).then(
        (d) => {
          if (!live) return;
          setData(d);
          setSelected(null);
          scroller.current?.scrollTo(0, 0);
        },
        (e) => live && useUi.getState().fail("Could not list strings", e),
      );
    }, 120);
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [session, query, category, reveal]);

  const last = virtual.getVirtualItems().at(-1)?.index ?? 0;
  useEffect(() => {
    if (!data || busy || items.length >= data.total || last < items.length - 40) return;
    setBusy(true);
    api.strings(session, { query, category, offset: items.length, limit: PAGE, reveal })
      .then((d) => setData((old) => (old === data ? { ...d, items: [...old.items, ...d.items] } : old)), (e) => useUi.getState().fail("Could not list strings", e))
      .finally(() => setBusy(false));
  }, [last, data, busy, items.length, session, query, category, reveal]);

  const go = (p: StringPlace, item: StringItem) => {
    if (p.resource) openResource(p.resource);
    else if (p.classId) openClass(p.classId, { target: { member: p.method, desc: p.desc, offset: p.offset, line: p.line, kind: "string", text: JSON.stringify(item.value) } });
  };
  return (
    <div className="flex h-full min-h-0 bg-app">
      <nav aria-label="String categories" className="w-44 shrink-0 overflow-auto border-r border-line bg-side p-1.5">
        {CATEGORIES.map(([id, label]) => {
          const n = data ? (id ? (data.counts[id] ?? 0) : Object.values(data.counts).reduce((a, b) => a + b, 0)) : undefined;
          return <button key={id} type="button" aria-pressed={category === id} onClick={() => setCategory(id)} className={cx("flex h-7 w-full items-center justify-between rounded-sm px-2 text-xs", category === id ? "bg-raised" : "row-hover text-dim")}><span className="truncate">{label}</span><span className="text-2xs tabular-nums text-muted">{n !== undefined && number(n)}</span></button>;
        })}
      </nav>
      <div className="flex min-w-0 flex-1 flex-col">
        <div className="flex shrink-0 items-center gap-3 border-b border-line px-3 py-1.5">
          <input className="field w-72" placeholder="Search strings" aria-label="Search strings" value={text} spellCheck={false} onChange={(e) => setText(e.target.value)} />
          <span className="flex-1 text-2xs tabular-nums text-dim">{data && plural(data.total, "string")}</span>
          <Checkbox checked={reveal} onChange={(v) => update({ revealSensitive: v })}>Reveal sensitive values</Checkbox>
        </div>
        {data && !items.length ? <Empty title="No matching strings" /> : (
          <div ref={scroller} role="list" aria-label="Strings" className="min-h-0 flex-1 overflow-auto">
            <div className="relative" style={{ height: virtual.getTotalSize() }}>
              {virtual.getVirtualItems().map((v) => {
                const s = items[v.index]!;
                const p = s.places[0];
                return (
                  <button key={v.key} type="button" role="listitem" onClick={() => setSelected(s)} onDoubleClick={() => p && go(p, s)}
                    className={cx("absolute inset-x-0 grid h-[26px] grid-cols-[minmax(0,1fr)_minmax(120px,220px)_52px] items-center gap-3 px-3 text-left text-xs", selected === s ? "bg-raised" : "row-hover")} style={{ transform: `translateY(${v.start}px)` }}>
                    <span className="flex min-w-0 items-center gap-2"><span className="truncate font-mono text-2xs">{s.value.replaceAll("\n", "↵")}</span>{s.redacted && <span className="shrink-0 text-2xs text-warning">redacted</span>}{s.findings.length > 0 && <span className="size-1.5 shrink-0 rounded-full bg-warning" data-tip="Part of a finding" />}</span>
                    <span className="truncate font-mono text-2xs text-dim">{p?.className ? simpleName(p.className) : p?.resource && simpleName(p.resource)}{p?.method && `.${p.method}`}</span>
                    <span className="text-right text-2xs tabular-nums text-muted">{s.count > 1 && number(s.count)}</span>
                  </button>
                );
              })}
            </div>
          </div>
        )}
        {selected && (
          <section aria-label="Selected string" className="flex max-h-[45%] shrink-0 flex-col gap-2 overflow-auto border-t border-line bg-panel p-3">
            <div className="flex items-start gap-3">
              <pre className="selectable m-0 max-h-32 min-w-0 flex-1 overflow-auto whitespace-pre-wrap break-all font-mono text-xs">{selected.value}</pre>
              <Button className="h-6" onClick={() => void copy(selected.value, "String")}>Copy</Button>
            </div>
            <p className="text-2xs text-dim">{plural(selected.length, "character")}. UNRAT never contacts addresses found in a file.</p>
            {selected.findings.length > 0 && (
              <div className="flex flex-wrap gap-2">{selected.findings.map((id) => inv.summary.findings.find((f) => f.id === id)).filter((f) => !!f).map((f) => <Button key={f.id} variant="ghost" className="h-6 px-0" onClick={() => openFinding(f)}>{f.title}</Button>)}</div>
            )}
            <ul className="font-mono text-2xs">{selected.places.map((p, i) => <li key={i}><button type="button" className="max-w-full truncate py-0.5 text-dim hover:text-text hover:underline" onClick={() => go(p, selected)}>{p.resource ?? `${dots(p.className ?? "")}${p.method ? `.${p.method}` : ""}`}</button></li>)}</ul>
            {selected.count > selected.places.length && <p className="text-2xs text-dim">{number(selected.count - selected.places.length)} more uses are not listed.</p>}
          </section>
        )}
      </div>
    </div>
  );
}
