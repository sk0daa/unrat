import { Search } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { ClassIcon } from "@/components/explorer/ClassIcon";
import { cx } from "@/lib/cx";
import { dots, simpleName } from "@/lib/format";
import { exportSources, showBottom, toggleBottom } from "@/services/actions";
import { api } from "@/services/api";
import { useSettings } from "@/stores/settings";
import { useUi, type View } from "@/stores/ui";
import { useInvestigation, useWorkspace } from "@/stores/workspace";
import type { Hit } from "@/types";

interface Entry {
  id: string;
  label: string;
  detail?: string;
  hint?: string;
  icon?: React.ReactNode;
  run(): void;
}

/** Subsequence match that favours word starts and compact runs. Returns null for no match. */
export function score(text: string, query: string): number | null {
  const t = text.toLowerCase();
  const q = query.toLowerCase().replaceAll(" ", "");
  const direct = t.indexOf(q);
  if (direct >= 0) return 1000 - direct - t.length / 100 + (direct === 0 || /[^a-z0-9]/.test(t[direct - 1]!) || /[A-Z]/.test(text[direct]!) ? 200 : 0);
  let at = -1;
  let gaps = 0;
  for (const c of q) {
    const next = t.indexOf(c, at + 1);
    if (next < 0) return null;
    gaps += next - at - 1;
    at = next;
  }
  return 400 - gaps - t.length / 100;
}

function commands(hasFile: boolean): Entry[] {
  const { set } = useUi.getState();
  const ws = useWorkspace.getState();
  const s = useSettings.getState();
  const go = (view: View, label: string): Entry => ({ id: `go-${view}`, label: `Go to ${label}`, run: () => set({ view }) });
  const always: Entry[] = [
    { id: "open", label: "Open archive", hint: "Ctrl+O", run: () => void ws.openDialog() },
    go("home", "home"), go("compare", "compare"), go("recovery", "recovery"), go("history", "history"), go("settings", "settings"),
  ];
  if (!hasFile) return always;
  return [
    ...always,
    go("explorer", "explorer"), go("analysis", "analysis"), go("graph", "class graph"), go("strings", "strings"), go("resources", "resources"), go("reports", "reports"),
    { id: "sidebar", label: "Toggle explorer", hint: "Ctrl+B", run: () => s.setLayout({ sidebar: !s.layout.sidebar }) },
    { id: "bottom", label: "Toggle bottom panel", hint: "Ctrl+J", run: toggleBottom },
    { id: "inspector", label: "Toggle inspector", hint: "Ctrl+I", run: () => s.setLayout({ inspector: !s.layout.inspector }) },
    { id: "undo", label: "Undo layout change", hint: "Ctrl+Alt+Z", run: s.undoLayout },
    { id: "split", label: "Split or join editors", hint: "Ctrl+\\", run: () => (ws.split(), set({ view: "explorer" })) },
    { id: "log", label: "Show analysis log", run: () => showBottom("log") },
    { id: "zip", label: "Download source as ZIP", run: () => void exportSources(null, true) },
    { id: "export", label: "Export recovered source to a folder", run: () => void exportSources(null) },
    { id: "close", label: "Close investigation", run: () => ws.active && void ws.closeInvestigation(ws.active) },
  ];
}

export function CommandPalette() {
  const { set } = useUi.getState();
  const inv = useInvestigation();
  const [text, setText] = useState("");
  const [at, setAt] = useState(0);
  const [hits, setHits] = useState<{ query: string; items: Hit[] }>({ query: "", items: [] });
  const list = useRef<HTMLDivElement>(null);
  const query = text.trim();
  const session = inv?.summary.sha256;

  useEffect(() => {
    if (!session || query.length < 2) return;
    let live = true;
    const timer = setTimeout(() => {
      api.search(session, query, 60).then((r) => live && setHits({ query, items: r.items }), () => undefined);
    }, 120);
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [session, query]);

  const entries = useMemo(() => {
    const all = commands(!!inv);
    if (!query) return all;
    const ws = useWorkspace.getState();
    const ranked = all.map((c) => ({ c, s: score(c.label, query) })).filter((x) => x.s !== null && x.s > 300).sort((a, b) => b.s! - a.s!).slice(0, 6).map((x) => x.c);
    if (!inv) return ranked;
    const classes = [...inv.classes.values()].map((c) => ({ c, s: score(simpleName(c.name), query) ?? score(dots(c.name), query) }))
      .filter((x) => x.s !== null).sort((a, b) => b.s! - a.s!).slice(0, 12)
      .map(({ c }): Entry => ({ id: c.id, label: simpleName(c.name), detail: dots(c.name), icon: <ClassIcon kind={c.kind} />, run: () => ws.openClass(c.id) }));
    const other = (hits.query === query ? hits.items : []).filter((h) => h.type !== "class").slice(0, 25)
      .map((h, i): Entry => ({ id: `h${i}`, label: h.label, detail: h.className ? dots(h.className) : h.resource, hint: h.type, run: () => ws.openHit(h) }));
    return [
      ...classes, ...ranked, ...other,
      { id: "everywhere", label: `Search everywhere for “${query}”`, hint: "Ctrl+Shift+F", run: () => void ws.searchAll(query) },
    ];
  }, [inv, query, hits]);

  useEffect(() => setAt(0), [query]);
  useEffect(() => {
    void list.current?.children[at]?.scrollIntoView({ block: "nearest" });
  }, [at]);

  const close = () => set({ palette: null });
  const choose = (e?: Entry) => {
    if (!e) return;
    close();
    e.run();
  };
  return (
    <div className="fixed inset-0 z-50 flex justify-center bg-black/40 pt-[12vh]" onPointerDown={(e) => e.target === e.currentTarget && close()}>
      <div role="dialog" aria-modal="true" aria-label="Search and commands" className="flex max-h-[60vh] w-[620px] max-w-[92vw] flex-col self-start overflow-hidden rounded-lg border border-line-strong bg-panel">
        <div className="flex h-11 shrink-0 items-center gap-2.5 border-b border-line px-3.5 text-dim">
          <Search size={14} />
          <input
            autoFocus
            role="combobox"
            aria-expanded="true"
            aria-controls="palette-list"
            aria-activedescendant={entries[at] ? `palette-${at}` : undefined}
            aria-label="Search and commands"
            placeholder={inv ? "Class, method, string, resource or command" : "Command"}
            className="h-full flex-1 bg-transparent text-sm text-text"
            style={{ outline: "none" }}
            spellCheck={false}
            value={text}
            onChange={(e) => setText(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") setAt((at + 1) % entries.length);
              else if (e.key === "ArrowUp") setAt((at - 1 + entries.length) % entries.length);
              else if (e.key === "Enter") choose(entries[at]);
              else return;
              e.preventDefault();
            }}
          />
        </div>
        <div ref={list} id="palette-list" role="listbox" className="overflow-auto p-1">
          {entries.map((e, i) => (
            <div
              key={e.id}
              id={`palette-${i}`}
              role="option"
              aria-selected={i === at}
              onPointerMove={() => i !== at && setAt(i)}
              onClick={() => choose(e)}
              className={cx("flex h-7.5 items-center gap-2 rounded-sm px-2.5 text-xs", i === at && "bg-raised")}
            >
              {e.icon}
              <span className="max-w-[60%] shrink-0 truncate">{e.label}</span>
              <span className="min-w-0 flex-1 truncate font-mono text-2xs text-muted">{e.detail}</span>
              {e.hint && <span className="shrink-0 text-2xs text-muted">{e.hint}</span>}
            </div>
          ))}
          {!entries.length && <p className="px-2.5 py-3 text-xs text-dim">No matching command.</p>}
        </div>
      </div>
    </div>
  );
}
