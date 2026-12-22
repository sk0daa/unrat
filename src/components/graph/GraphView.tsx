import "@xyflow/react/dist/base.css";
import { type Edge, MiniMap, NodeChangeset, ReactFlow, ReactFlowProvider, useReactFlow } from "@xyflow/react";
import { ArrowLeft, Maximize, Minus, Package, Plus, RotateCcw } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Button, Empty, IconButton } from "@/components/common/controls";
import { SEVERITY_COLOR } from "@/components/common/Severity";
import { type FlowNode, GraphNodeView } from "@/components/graph/GraphNodeView";
import { cx } from "@/lib/cx";
import { dots, number, simpleName } from "@/lib/format";
import { collapsePackages, mergeGraphs, nodePackage } from "@/lib/graph";
import { classMenu, copy } from "@/services/actions";
import { api } from "@/services/api";
import { layoutGraph, nodeSize } from "@/services/elk";
import { type MenuItem, useUi } from "@/stores/ui";
import { type Investigation, useWorkspace } from "@/stores/workspace";
import type { GraphData, GraphMode, GraphNode } from "@/types";

const MODES: [GraphMode, string][] = [
  ["packages", "Package overview"], ["classes", "Class relationships"], ["methods", "Method references"], ["entrypoints", "Entrypoints"], ["findings", "Findings"], ["neighbourhood", "Class neighbourhood"],
];
const nodeTypes = { item: GraphNodeView };

function Flow({ inv }: { inv: Investigation }) {
  const session = inv.summary.sha256;
  const { mode, focus, depth } = inv.graph;
  const { showGraph, openClass, openResource, select } = useWorkspace.getState();
  const flow = useReactFlow<FlowNode, Edge>();
  const [raw, setRaw] = useState<GraphData | null>(null);
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());
  const [nodes, setNodes] = useState<FlowNode[]>([]);
  const [picked, setPicked] = useState<string | null>(null);
  const [text, setText] = useState("");
  const [working, setWorking] = useState(true);
  const [failure, setFailure] = useState<string | null>(null);
  const [version, setVersion] = useState(0);
  const anchor = useRef<string | null>(null);
  const pane = useRef<HTMLDivElement>(null);
  const moved = useRef(false);
  const arrange = useRef<"fit" | { x: number; y: number } | null>(null);
  const trail = useRef<{ mode: GraphMode; focus?: string; depth: number }[]>([]);

  const needsClass = mode === "methods" || mode === "neighbourhood";
  const selectedClass = inv.selection?.type === "class" ? inv.selection.id : undefined;
  const subject = needsClass ? (focus && inv.classes.has(focus) ? focus : selectedClass) : focus;
  // Following the selection would redraw the graph on every click, so the subject is fixed once chosen.
  useEffect(() => {
    if (needsClass && !focus && subject) useWorkspace.getState().patch({ graph: { mode, focus: subject, depth } });
  }, [needsClass, focus, subject, mode, depth]);

  useEffect(() => {
    let live = true;
    setCollapsed(new Set());
    setPicked(null);
    setFailure(null);
    anchor.current = null;
    if (needsClass && !subject) {
      setRaw(null);
      setWorking(false);
      return;
    }
    setWorking(true);
    api.graph(session, mode, subject, depth).then((g) => live && setRaw(g), (e) => live && (setFailure(e?.message ?? String(e)), setWorking(false)));
    return () => {
      live = false;
    };
  }, [session, mode, subject, depth, needsClass, version]);

  const data = useMemo(() => (raw ? collapsePackages(raw, collapsed) : null), [raw, collapsed]);

  useEffect(() => {
    if (!data) {
      setNodes([]);
      return;
    }
    let live = true;
    setWorking(true);
    layoutGraph(data).then(
      (at) => {
        if (!live) return;
        const inside = mode === "packages" && subject ? `${dots(subject)}.` : null;
        setNodes(data.nodes.map((full) => {
          // Inside a package every name starts the same way, which would hide the part that differs.
          const n = inside && full.type === "package" && full.label.startsWith(inside) ? { ...full, label: full.label.slice(inside.length) } : full;
          const size = nodeSize(n);
          return { id: n.id, type: "item", position: at.get(n.id) ?? { x: 0, y: 0 }, ...size, style: size, data: { node: n, dim: false, found: false, focus: n.ref === subject && needsClass } };
        }));
        setWorking(false);
        arrange.current = (anchor.current && at.get(anchor.current)) || "fit";
      },
      (e) => live && (setFailure(`The layout failed: ${e?.message ?? e}`), setWorking(false)),
    );
    return () => {
      live = false;
    };
  }, [data, flow, mode, needsClass, subject]);

  // Panels may still be opening when a graph appears. Keep it framed until someone moves it.
  useEffect(() => {
    const watch = new ResizeObserver(() => {
      if (!moved.current) void flow.fitView({ padding: 0.12, maxZoom: 1.1 });
    });
    watch.observe(pane.current!);
    return () => watch.disconnect();
  }, [flow]);

  // The view can only be framed once the new nodes are in the flow's own store.
  useEffect(() => {
    const to = arrange.current;
    if (!to || !nodes.length) return;
    const timer = setTimeout(() => {
      arrange.current = null;
      moved.current = to !== "fit";
      if (to === "fit") void flow.fitView({ padding: 0.12, maxZoom: 1.1, duration: 200 });
      else void flow.setCenter(to.x + 100, to.y + 20, { zoom: flow.getZoom(), duration: 200 });
    }, 40);
    return () => clearTimeout(timer);
  }, [nodes, flow]);

  const near = useMemo(() => {
    if (!picked || !data) return null;
    const set = new Set([picked]);
    for (const e of data.edges) {
      if (e.source === picked) set.add(e.target);
      if (e.target === picked) set.add(e.source);
    }
    return set;
  }, [picked, data]);
  const query = text.trim().toLowerCase();
  const found = useMemo(() => (query && data ? data.nodes.filter((n) => `${n.label} ${n.ref ?? ""}`.toLowerCase().replaceAll("/", ".").includes(query.replaceAll("/", "."))).map((n) => n.id) : []), [query, data]);
  const shown = useMemo(() => {
    const hits = new Set(found);
    return nodes.map((n) => {
      const dim = (!!near && !near.has(n.id)) || (hits.size > 0 && !near && !hits.has(n.id));
      const hit = hits.has(n.id);
      return n.data.dim === dim && n.data.found === hit && n.selected === (n.id === picked) ? n : { ...n, selected: n.id === picked, data: { ...n.data, dim, found: hit } };
    });
  }, [nodes, near, found, picked]);
  const edges = useMemo<Edge[]>(() => (data?.edges ?? []).map((e) => ({
    id: e.id, source: e.source, target: e.target, focusable: false, selectable: false,
    className: cx(picked && (e.source === picked ? "edge-out" : e.target === picked ? "edge-in" : "edge-dim"), (e.kind === "extends" || e.kind === "implements") && "edge-dashed"),
    zIndex: picked && (e.source === picked || e.target === picked) ? 1 : 0,
  })), [data, picked]);

  const onNodesChange = useCallback((changes: NodeChangeset<FlowNode>) => {
    const moves = changes.getByType("position");
    if (moves.length) setNodes((n) => new NodeChangeset<FlowNode>(moves).applyTo(n));
  }, []);

  const expand = async (n: GraphNode) => {
    if (n.type !== "class" || !n.ref || !raw) return;
    try {
      const extra = await api.graph(session, "neighbourhood", n.ref, 1, 80);
      const merged = mergeGraphs(raw, extra);
      if (merged.nodes.length === raw.nodes.length) useUi.getState().toast("Every related class is already shown.");
      anchor.current = n.id;
      setRaw(merged);
    } catch (e) {
      useUi.getState().fail("Could not expand the graph", e);
    }
  };
  const drill = (to: GraphMode, target?: string, d = 1) => {
    trail.current.push({ mode, focus, depth });
    showGraph(to, target, d);
  };
  const open = (n: GraphNode) => {
    if (n.id.startsWith("group:")) {
      const next = new Set(collapsed);
      next.delete(n.ref!);
      anchor.current = null;
      setCollapsed(next);
    } else if (n.type === "package") drill(n.weight > 120 && !(mode === "packages" && focus === n.ref) ? "packages" : "classes", n.ref);
    else if (n.type === "class" && n.ref) openClass(n.ref);
    else if (n.type === "method" && n.ref) {
      const at = n.member?.indexOf("(") ?? -1;
      openClass(n.ref, { target: { member: n.member?.slice(0, at), desc: n.member?.slice(at) } });
    } else if (n.type === "resource" && n.ref) openResource(n.ref);
  };
  const pick = (n: GraphNode) => {
    setPicked(n.id);
    if ((n.type === "class" || n.type === "method") && n.ref) select({ type: "class", id: n.ref });
    else if (n.type === "resource" && n.ref) select({ type: "resource", id: n.ref });
  };
  const menu = (e: { clientX: number; clientY: number }, n: GraphNode) => {
    const row = n.ref ? inv.classes.get(n.ref) : undefined;
    const pkg = nodePackage(n);
    const items: MenuItem[] = [];
    if (row) {
      items.push(
        ...classMenu(row).filter((i) => i.label !== "Focus in graph"),
        { label: "Expand related classes", separated: true, disabled: n.type !== "class", run: () => void expand(n) },
        { label: "Focus on this class", run: () => drill("neighbourhood", row.id) },
        { label: "Show method references", run: () => drill("methods", row.id) },
      );
      if (pkg !== null) items.push({ label: `Collapse ${dots(pkg) || "default package"}`, run: () => setCollapsed(new Set([...collapsed, pkg])) });
    } else if (n.type === "package") {
      items.push({ label: n.id.startsWith("group:") ? "Expand package" : "Show classes", run: () => open(n) }, { label: "Copy package name", run: () => void copy(dots(n.ref ?? ""), "Package name") });
    } else items.push({ label: "Copy name", run: () => void copy(n.label, "Name") });
    useUi.getState().set({ menu: { x: e.clientX, y: e.clientY, items } });
  };

  const packagesHere = useMemo(() => new Set((raw?.nodes ?? []).map(nodePackage).filter((p): p is string => p !== null)), [raw]);
  const jump = (step: number) => {
    if (!found.length) return;
    const id = found[(found.indexOf(picked ?? "") + step + found.length) % found.length]!;
    const node = nodes.find((n) => n.id === id);
    if (!node) return;
    pick(node.data.node);
    void flow.setCenter(node.position.x + node.width! / 2, node.position.y + node.height! / 2, { zoom: Math.max(1, flow.getZoom()), duration: 200 });
  };

  return (
    <div className="flex h-full min-h-0 flex-col bg-app">
      <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-line px-3 py-1.5">
        <IconButton label="Previous graph" disabled={!trail.current.length} onClick={() => {
          const last = trail.current.pop();
          if (last) showGraph(last.mode, last.focus, last.depth);
        }}><ArrowLeft size={13} /></IconButton>
        <select className="field" aria-label="Graph type" value={mode} onChange={(e) => {
          const m = e.target.value as GraphMode;
          const keepsClass = m === "methods" || m === "neighbourhood";
          drill(m, keepsClass ? (needsClass ? subject : selectedClass) : undefined);
        }}>
          {MODES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
        {subject && <span className="max-w-64 truncate font-mono text-2xs text-dim" title={subject}>{needsClass ? simpleName(subject.replace(/\.class$/, "")) : dots(subject)}</span>}
        {mode === "neighbourhood" && (
          <select className="field" aria-label="Depth" value={depth} onChange={(e) => showGraph(mode, subject, Number(e.target.value))}>
            {[1, 2, 3].map((d) => <option key={d} value={d}>{d === 1 ? "Direct relations" : `${d} steps`}</option>)}
          </select>
        )}
        <input className="field w-44" placeholder="Find in graph" aria-label="Find in graph" value={text} onChange={(e) => setText(e.target.value)} onKeyDown={(e) => e.key === "Enter" && (e.preventDefault(), jump(e.shiftKey ? -1 : 1))} />
        {query && <span className="text-2xs tabular-nums text-dim">{found.length} found</span>}
        <span className="flex-1" />
        {packagesHere.size > 1 && (
          <Button variant="ghost" icon={<Package size={13} />} onClick={() => (anchor.current = null, setCollapsed(collapsed.size ? new Set() : packagesHere))}>{collapsed.size ? "Expand packages" : "Collapse packages"}</Button>
        )}
        <IconButton label="Zoom out" onClick={() => (moved.current = true, void flow.zoomOut({ duration: 120 }))}><Minus size={13} /></IconButton>
        <IconButton label="Zoom in" onClick={() => (moved.current = true, void flow.zoomIn({ duration: 120 }))}><Plus size={13} /></IconButton>
        <IconButton label="Fit graph" onClick={() => (moved.current = false, void flow.fitView({ padding: 0.12, duration: 200 }))}><Maximize size={13} /></IconButton>
        <IconButton label="Reset graph" onClick={() => (setText(""), setVersion((v) => v + 1))}><RotateCcw size={13} /></IconButton>
      </div>
      <div ref={pane} className="relative min-h-0 flex-1">
        <ReactFlow<FlowNode, Edge>
          nodes={shown} edges={edges} nodeTypes={nodeTypes} onNodesChange={onNodesChange}
          onMoveStart={(e) => e && (moved.current = true)}
          onNodeClick={(_, n) => pick(n.data.node)}
          onNodeDoubleClick={(_, n) => open(n.data.node)}
          onNodeContextMenu={(e, n) => (e.preventDefault(), pick(n.data.node), menu(e, n.data.node))}
          onPaneClick={() => setPicked(null)}
          onPaneContextMenu={(e) => e.preventDefault()}
          onlyRenderVisibleElements minZoom={0.05} maxZoom={2.5} zoomOnDoubleClick={false} nodesConnectable={false} deleteKeyCode={null} selectionKeyCode={null} multiSelectionKeyCode={null}
          className="dark"
        >
          <MiniMap pannable zoomable nodeColor={(n) => ((n as FlowNode).data.node.severity ? SEVERITY_COLOR[(n as FlowNode).data.node.severity!] : "#45454d")} maskColor="rgba(9,9,11,.65)" style={{ width: 170, height: 110 }} />
        </ReactFlow>
        {(working || failure || !nodes.length) && (
          <div className={cx("absolute inset-0", !working && "bg-app")}>
            {failure ? <Empty title="The graph could not be drawn">{failure}</Empty>
              : working ? <p className="absolute left-3 top-2 text-xs text-dim">Laying out graph</p>
                : needsClass && !subject ? <Empty title="Select a class first">Choose a class in the explorer, then open this graph again, or right-click a class and choose Focus in graph.</Empty>
                  : <Empty title={mode === "findings" ? "No findings to show" : "Nothing to show"}>{mode === "findings" && "This graph lists classes with findings of low severity or above."}</Empty>}
          </div>
        )}
      </div>
      <p className="flex shrink-0 flex-wrap items-center gap-x-4 border-t border-line px-3 py-1 text-2xs text-dim">
        <span>Edges are static references. They do not show what ran.</span>
        {data && <span className="tabular-nums">{number(data.nodes.length)} nodes, {number(data.edges.length)} edges{data.hidden > 0 && `, ${number(data.hidden)} left out to keep the graph readable`}</span>}
        {picked && <span className="flex items-center gap-3"><span className="flex items-center gap-1"><i className="h-px w-3.5 bg-info" />incoming</span><span className="flex items-center gap-1"><i className="h-px w-3.5 bg-accent" />outgoing</span></span>}
      </p>
    </div>
  );
}

export default function GraphView({ inv }: { inv: Investigation }) {
  return <ReactFlowProvider><Flow key={inv.summary.sha256} inv={inv} /></ReactFlowProvider>;
}
