import { useVirtualizer } from "@tanstack/react-virtual";
import { Archive, Bookmark, ChevronRight, ChevronsDownUp, File, FileImage, FileText, Folder, FolderOpen, StickyNote } from "lucide-react";
import { useDeferredValue, useEffect, useMemo, useRef, useState } from "react";
import { Empty, IconButton } from "@/components/common/controls";
import { SeverityMark } from "@/components/common/Severity";
import { ClassIcon } from "@/components/explorer/ClassIcon";
import { cx } from "@/lib/cx";
import { ancestors, buildTree, flatten, type TreeFilter, type TreeNode } from "@/lib/tree";
import { classMenu, copy, editNote } from "@/services/actions";
import { api } from "@/services/api";
import { useUi } from "@/stores/ui";
import { type Investigation, useWorkspace } from "@/stores/workspace";

const FILTERS: [TreeFilter, string][] = [
  ["all", "Everything"], ["findings", "With findings"], ["entrypoints", "Entrypoints"], ["mixins", "Mixins"], ["nested", "Nested archives"], ["resources", "Resources"],
];

/** Classes that declare a matching method, for "method:name" queries. */
function useMethodFilter(session: string, text: string): Set<string> | undefined {
  const name = /^method:\s*(\S.*)$/i.exec(text)?.[1]?.trim();
  const [found, setFound] = useState<{ name: string; ids: Set<string> }>();
  useEffect(() => {
    if (!name) return;
    let live = true;
    const timer = setTimeout(() => {
      api.search(session, name, 2000).then(
        (r) => live && setFound({ name, ids: new Set(r.items.filter((i) => i.type === "method" && i.classId).map((i) => i.classId!)) }),
        (e) => useUi.getState().fail("Could not filter by method", e),
      );
    }, 180);
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [session, name]);
  return name ? (found?.name === name ? found.ids : new Set()) : undefined;
}

function Icon({ node, open }: { node: TreeNode; open: boolean }) {
  if (node.classRow) return <ClassIcon kind={node.classRow.kind} />;
  const props = { size: 14, strokeWidth: 1.6, className: "shrink-0 text-dim" };
  if (node.type === "archive") return <Archive {...props} />;
  if (node.type === "folder") return open ? <FolderOpen {...props} /> : <Folder {...props} />;
  const kind = node.resource?.kind;
  return kind === "image" ? <FileImage {...props} /> : kind === "binary" ? <File {...props} /> : <FileText {...props} />;
}

export function Explorer({ inv }: { inv: Investigation }) {
  const { openClass, openResource, select } = useWorkspace.getState();
  const [text, setText] = useState("");
  const [filter, setFilter] = useState<TreeFilter>("all");
  const [open, setOpen] = useState<Set<string>>(new Set());
  const [cursor, setCursor] = useState("");
  const query = useDeferredValue(text);
  const matches = useMethodFilter(inv.summary.sha256, query);
  const root = useMemo(() => buildTree(inv.summary, filter, query, matches), [inv.summary, filter, query, matches]);
  const filtering = !!query.trim() || filter !== "all";
  const rows = useMemo(() => flatten(root, open, filtering && root.children.length < 4000), [root, open, filtering]);
  const scroller = useRef<HTMLDivElement>(null);
  const virtual = useVirtualizer({ count: rows.length, getScrollElement: () => scroller.current, estimateSize: () => 24, overscan: 12 });

  const bookmarks = useMemo(() => new Set(inv.annotations.bookmarks.map((b) => b.target)), [inv.annotations]);
  const notes = useMemo(() => new Set(inv.annotations.notes.map((n) => n.target)), [inv.annotations]);

  // Follow the selected class or resource.
  const selected = inv.selection && inv.selection.type !== "finding" ? inv.selection.id : (inv.groups[inv.focus]?.tabs.find((t) => t.id === inv.groups[inv.focus]!.active)?.ref ?? null);
  const followed = useRef<string | null>(null);
  useEffect(() => {
    if (!selected || followed.current === selected) return;
    const needed = ancestors(root, selected).filter((id) => id && !open.has(id));
    if (needed.length && !filtering) {
      setOpen(new Set([...open, ...needed]));
      return;
    }
    followed.current = selected;
    const at = rows.findIndex((r) => r.node.ref === selected && r.node.type !== "folder");
    if (at >= 0) {
      setCursor(rows[at]!.node.id);
      virtual.scrollToIndex(at, { align: "auto" });
    }
  }, [selected, root, rows, open, filtering, virtual]);

  const toggle = (id: string, to?: boolean) => {
    const next = new Set(open);
    if (to ?? !next.has(id)) next.add(id);
    else next.delete(id);
    setOpen(next);
  };
  const activate = (node: TreeNode) => {
    if (node.classRow) {
      followed.current = node.ref;
      openClass(node.ref);
    } else if (node.resource) {
      followed.current = node.ref;
      openResource(node.ref);
    } else toggle(node.id);
  };
  const menu = (node: TreeNode, x: number, y: number) => {
    const items = node.classRow
      ? classMenu(node.classRow)
      : node.resource
        ? [
            { label: "Open resource", run: () => openResource(node.ref) },
            { label: "Copy path", run: () => void copy(node.ref, "Path") },
            { label: "Bookmark", separated: true, run: () => void useWorkspace.getState().bookmark(node.ref, node.ref) },
            { label: "Add investigation note", run: () => void editNote(node.ref, node.label) },
          ]
        : [
            { label: "Show package in graph", disabled: node.type !== "folder", run: () => useWorkspace.getState().showGraph("classes", node.ref.replace(/^.*!\//, "")) },
            { label: "Copy path", run: () => void copy(node.ref, "Path") },
          ];
    useUi.getState().set({ menu: { x, y, items } });
  };

  const key = (e: React.KeyboardEvent) => {
    const at = Math.max(0, rows.findIndex((r) => r.node.id === cursor));
    const row = rows[at];
    if (!row) return;
    const go = (i: number) => {
      const to = Math.min(rows.length - 1, Math.max(0, i));
      setCursor(rows[to]!.node.id);
      virtual.scrollToIndex(to);
    };
    const canOpen = row.node.children.length > 0;
    if (e.key === "ArrowDown") go(at + 1);
    else if (e.key === "ArrowUp") go(at - 1);
    else if (e.key === "Home") go(0);
    else if (e.key === "End") go(rows.length - 1);
    else if (e.key === "ArrowRight") canOpen && !row.open ? toggle(row.node.id, true) : go(at + 1);
    else if (e.key === "ArrowLeft") {
      if (canOpen && row.open && at) toggle(row.node.id, false);
      else {
        let i = at - 1;
        while (i > 0 && rows[i]!.depth >= row.depth) i--;
        go(i);
      }
    } else if (e.key === "Enter" || e.key === " ") activate(row.node);
    else if (e.key === "ContextMenu" || (e.key === "F10" && e.shiftKey)) {
      const box = document.getElementById("tree-row-active")?.getBoundingClientRect();
      menu(row.node, (box?.left ?? 80) + 40, box?.bottom ?? 120);
    } else return;
    e.preventDefault();
  };

  const count = filtering ? rows.filter((r) => r.node.type === "class" || r.node.type === "resource").length : 0;

  return (
    <div className="flex h-full min-w-0 flex-col bg-side">
      <div className="flex h-9 shrink-0 items-center justify-between pl-3 pr-1.5">
        <h2 className="label">Explorer</h2>
        <IconButton label="Collapse all" onClick={() => setOpen(new Set())}><ChevronsDownUp size={13} /></IconButton>
      </div>
      <div className="flex shrink-0 flex-col gap-1.5 border-b border-line px-2 pb-2">
        <input className="field w-full" placeholder="Filter by name, or method:name" aria-label="Filter explorer" value={text} spellCheck={false}
          onChange={(e) => setText(e.target.value)} onKeyDown={(e) => e.key === "Escape" && text && (setText(""), e.stopPropagation())} />
        <div className="flex items-center gap-2">
          <select className="field h-6 min-w-0 flex-1" aria-label="Show" value={filter} onChange={(e) => setFilter(e.target.value as TreeFilter)}>
            {FILTERS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
          {filtering && <span className="text-2xs tabular-nums text-dim">{count.toLocaleString("en-US")} shown</span>}
        </div>
      </div>
      {rows.length <= 1 && filtering ? (
        <Empty title="Nothing matches">Change the filter or clear the text.</Empty>
      ) : (
        <div ref={scroller} role="tree" aria-label="Archive contents" aria-activedescendant="tree-row-active" tabIndex={0} onKeyDown={key} className="min-h-0 flex-1 overflow-auto py-1 focus-visible:outline-none">
          <div className="relative" style={{ height: virtual.getTotalSize() }}>
            {virtual.getVirtualItems().map((v) => {
              const { node, depth, open: isOpen } = rows[v.index]!;
              const active = selected === node.ref && (node.type === "class" || node.type === "resource");
              return (
                <div
                  key={node.id}
                  id={cursor === node.id ? "tree-row-active" : undefined}
                  role="treeitem"
                  aria-level={depth + 1}
                  aria-expanded={node.children.length ? isOpen : undefined}
                  aria-selected={active}
                  title={node.ref || inv.summary.fileName}
                  onClick={() => (setCursor(node.id), node.type === "resource" || node.type === "class" ? activate(node) : node === root ? select(null) : toggle(node.id))}
                  onContextMenu={(e) => (e.preventDefault(), setCursor(node.id), menu(node, e.clientX, e.clientY))}
                  className={cx("absolute inset-x-0 flex h-6 items-center gap-1.5 pr-2 text-xs", active ? "bg-raised text-text" : "row-hover text-text/90", cursor === node.id && "[[role=tree]:focus-visible_&]:shadow-[inset_0_0_0_1px_var(--color-line-strong)]")}
                  style={{ transform: `translateY(${v.start}px)`, paddingLeft: 6 + depth * 11 }}
                >
                  <span
                    className="flex size-3.5 shrink-0 items-center justify-center text-muted"
                    onClick={(e) => node.children.length > 0 && node !== root && (e.stopPropagation(), toggle(node.id))}
                  >
                    {node.children.length > 0 && <ChevronRight size={12} className={cx("transition-transform duration-100", isOpen && "rotate-90")} />}
                  </span>
                  <Icon node={node} open={isOpen} />
                  <span className={cx("min-w-0 flex-1 truncate", node.classRow?.status === "failed" && "text-dim line-through")}>{node.label}</span>
                  {node.classRow?.entrypoint && <span className="text-2xs text-muted">entry</span>}
                  {node.classRow?.mixin && <span className="text-2xs text-muted">mixin</span>}
                  {notes.has(node.ref) && <StickyNote size={11} className="shrink-0 text-dim" aria-label="Has a note" />}
                  {bookmarks.has(node.ref) && <Bookmark size={11} className="shrink-0 fill-current text-dim" aria-label="Bookmarked" />}
                  {node.severity && node !== root && (node.classRow || !isOpen) && <SeverityMark severity={node.severity} />}
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
