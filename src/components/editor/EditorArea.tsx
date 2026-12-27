import { ArrowLeft, ArrowRight, Bookmark, Columns2, FileText, GitCompareArrows, StickyNote, X } from "lucide-react";
import { lazy, Suspense, useEffect, useRef, useState } from "react";
import { Button, Empty, IconButton, Segmented } from "@/components/common/controls";
import { ClassIcon } from "@/components/explorer/ClassIcon";
import { cx } from "@/lib/cx";
import { CODE, dots, packageName, simpleName } from "@/lib/format";
import { classMenu, editNote } from "@/services/actions";
import { useUi } from "@/stores/ui";
import { type Group, type Investigation, type Tab, useWorkspace } from "@/stores/workspace";

const CodeView = lazy(() => import("@/components/editor/CodeView"));
const DiffView = lazy(() => import("@/components/editor/DiffView"));
const ResourceViewer = lazy(() => import("@/components/editor/ResourceViewer"));

function TabStrip({ inv, group, index }: { inv: Investigation; group: Group; index: number }) {
  const { activateTab, closeTab, closeOthers, split, travel, openClass } = useWorkspace.getState();
  const active = useRef<HTMLDivElement>(null);
  useEffect(() => {
    // Newer WebView2 versions return a promise here, which must not become the effect's cleanup.
    void active.current?.scrollIntoView({ block: "nearest", inline: "nearest" });
  }, [group.active]);
  const menu = (e: React.MouseEvent, tab: Tab) => {
    e.preventDefault();
    const row = inv.classes.get(tab.ref);
    useUi.getState().set({
      menu: {
        x: e.clientX, y: e.clientY,
        items: [
          { label: "Close", hint: "Ctrl+W", run: () => closeTab(index, tab.id) },
          { label: "Close others", run: () => closeOthers(index, tab.id) },
          ...(row ? classMenu(row).filter((i) => !i.label.startsWith("Open ")).map((i, n) => ({ ...i, separated: n === 0 || i.separated })) : []),
          ...(row && inv.groups.length < 2 ? [{ label: "Open to the side", separated: true, run: () => openClass(row.id, { split: true, mode: tab.mode }) }] : []),
        ],
      },
    });
  };
  return (
    <div className="flex h-9 shrink-0 items-stretch border-b border-line bg-side">
      {index === 0 && (
        <div className="flex items-center gap-0.5 border-r border-line px-1.5">
          <IconButton label="Back (Alt+Left)" disabled={inv.place <= 0} onClick={() => travel(-1)}><ArrowLeft size={13} /></IconButton>
          <IconButton label="Forward (Alt+Right)" disabled={inv.place >= inv.places.length - 1} onClick={() => travel(1)}><ArrowRight size={13} /></IconButton>
        </div>
      )}
      <div role="tablist" className="flex min-w-0 flex-1 overflow-x-auto [scrollbar-width:none]" onWheel={(e) => (e.currentTarget.scrollLeft += e.deltaY)}>
        {group.tabs.map((t) => {
          const row = inv.classes.get(t.ref);
          const on = t.id === group.active;
          return (
            <div
              key={t.id}
              ref={on ? active : undefined}
              role="tab"
              aria-selected={on}
              tabIndex={0}
              data-tip={t.kind === "class" && row ? dots(row.name) : t.ref}
              onMouseDown={(e) => (e.button === 1 ? (e.preventDefault(), closeTab(index, t.id)) : e.button === 0 && activateTab(index, t.id))}
              onKeyDown={(e) => e.key === "Enter" && activateTab(index, t.id)}
              onContextMenu={(e) => menu(e, t)}
              className={cx("group relative flex max-w-56 shrink-0 items-center gap-1.5 border-r border-line pl-3 pr-1.5 text-xs", on ? "bg-editor text-text" : "text-dim hover:text-text")}
            >
              {on && index === inv.focus && <span className="absolute inset-x-0 top-0 h-px bg-accent" />}
              {t.kind === "diff" || t.kind === "project" ? <GitCompareArrows size={12} /> : row ? <ClassIcon kind={row.kind} /> : <FileText size={12} />}
              <span className="truncate">{t.title}</span>
              <button type="button" aria-label={`Close ${t.title}`} onMouseDown={(e) => e.stopPropagation()} onClick={() => closeTab(index, t.id)} className={cx("flex size-4.5 items-center justify-center rounded-sm hover:bg-raised", !on && "opacity-0 group-hover:opacity-100")}><X size={11} /></button>
            </div>
          );
        })}
      </div>
      <div className="flex items-center px-1.5">
        <IconButton label={inv.groups.length > 1 ? "Join editors (Ctrl+\\)" : "Split editor (Ctrl+\\)"} active={inv.groups.length > 1} onClick={split}><Columns2 size={13} /></IconButton>
      </div>
    </div>
  );
}

function EditorGroup({ inv, group, index }: { inv: Investigation; group: Group; index: number }) {
  const { setMode, bookmark, showGraph } = useWorkspace.getState();
  const tab = group.tabs.find((t) => t.id === group.active);
  const row = tab?.kind === "class" ? inv.classes.get(tab.ref) : undefined;
  const names = CODE[row?.language ?? "java"];
  const [member, setMember] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ text: string; offerBytecode: boolean } | null>(null);
  const session = inv.summary.sha256;
  const marked = tab && inv.annotations.bookmarks.some((b) => b.target === tab.ref && !b.member);
  const noted = tab && inv.annotations.notes.some((n) => n.target === tab.ref);
  return (
    <div className="flex h-full min-w-0 flex-1 flex-col bg-editor" onPointerDownCapture={() => inv.focus !== index && useWorkspace.getState().patch({ focus: index })}>
      <TabStrip inv={inv} group={group} index={index} />
      {tab && (tab.kind !== "resource") && (
        <div className="@container flex h-8.5 shrink-0 items-center gap-2 border-b border-line px-3 text-xs">
          {tab.kind !== "project" && names.exact && <Segmented label="Code view" value={tab.mode} onChange={(m) => setMode(index, tab.id, m)} options={[{ value: "java", label: names.source }, { value: "bytecode", label: names.exact }]} />}
          <div className="flex min-w-0 flex-1 items-center gap-1 truncate text-2xs text-dim" aria-label="Location">
            {row && packageName(row.name) && (
              <>
                <button type="button" className="shrink-[50] truncate hover:text-text" data-tip="Show this package in the graph" onClick={() => showGraph("classes", packageName(row.name))}>{dots(packageName(row.name))}</button>
                <span className="text-muted">/</span>
              </>
            )}
            <span className="min-w-12 truncate text-text">{row ? simpleName(row.name) : tab.title}</span>
            {member && <><span className="text-muted">/</span><span className="truncate">{member.replace(/^[^.]*\./, "")}</span></>}
          </div>
          {(row ? tab.mode === "java" && names.hint : tab.kind === "project") && <span className="hidden shrink-0 text-2xs text-dim @[520px]:inline" data-tip={names.hint}>{names.exact ? "Reconstructed source" : "Outline"}</span>}
          {row && (
            <div className="flex shrink-0">
              <IconButton label={marked ? "Remove bookmark" : "Bookmark"} active={!!marked} onClick={() => void bookmark(tab.ref, dots(row.name))}><Bookmark size={13} className={marked ? "fill-current" : ""} /></IconButton>
              <IconButton label={noted ? "Edit note" : "Add note"} active={!!noted} onClick={() => void editNote(tab.ref, dots(row.name))}><StickyNote size={13} /></IconButton>
            </div>
          )}
        </div>
      )}
      {tab && tab.kind === "class" && notice && (
        <div className="flex shrink-0 items-center gap-3 border-b border-line bg-warning/8 px-3 py-1.5 text-xs text-text">
          <span className="min-w-0 flex-1">{notice.text}</span>
          {notice.offerBytecode && <Button variant="ghost" className="h-6" onClick={() => setMode(index, tab.id, "bytecode")}>Show exact {names.exact === "IL" ? "IL" : "bytecode"}</Button>}
        </div>
      )}
      <div className="min-h-0 flex-1">
        <Suspense fallback={null}>
          {!tab && (
            <Empty title="No file open">Select a class or resource in the explorer, or press Ctrl+K to search.</Empty>
          )}
          {tab?.kind === "class" && (
            <CodeView session={session} tab={tab} group={index} reveal={inv.reveal} onMember={setMember} onNotice={(text, offerBytecode) => setNotice(text ? { text, offerBytecode } : null)} />
          )}
          {tab?.kind === "resource" && <ResourceViewer session={session} id={tab.ref} />}
          {(tab?.kind === "diff" || tab?.kind === "project") && <DiffView key={tab.id} inv={inv} tab={tab} />}
        </Suspense>
      </div>
    </div>
  );
}

export function EditorArea({ inv }: { inv: Investigation }) {
  const [ratio, setRatio] = useState(0.5);
  const box = useRef<HTMLDivElement>(null);
  const [a, b] = inv.groups;
  return (
    <div ref={box} className="flex h-full min-w-0">
      <div className="min-w-0" style={{ width: b ? `${ratio * 100}%` : "100%" }}><EditorGroup key={`${inv.summary.sha256}-0`} inv={inv} group={a!} index={0} /></div>
      {b && (
        <>
          <div
            role="separator" aria-orientation="vertical" aria-label="Resize editors" tabIndex={0}
            className="relative z-10 w-px shrink-0 cursor-col-resize bg-line after:absolute after:-inset-x-1 after:inset-y-0 hover:bg-line-strong"
            onPointerDown={(e) => e.currentTarget.setPointerCapture(e.pointerId)}
            onPointerMove={(e) => {
              if (!e.currentTarget.hasPointerCapture(e.pointerId)) return;
              const r = box.current!.getBoundingClientRect();
              setRatio(Math.min(0.8, Math.max(0.2, (e.clientX - r.left) / r.width)));
            }}
            onKeyDown={(e) => {
              const by = { ArrowLeft: -0.03, ArrowRight: 0.03 }[e.key];
              if (by) setRatio(Math.min(0.8, Math.max(0.2, ratio + by)));
            }}
          />
          <div className="min-w-0 flex-1"><EditorGroup key={`${inv.summary.sha256}-1`} inv={inv} group={b} index={1} /></div>
        </>
      )}
    </div>
  );
}
