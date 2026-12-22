import { dots, packageName, SEVERITIES } from "@/lib/format";
import type { GraphData, GraphEdge, GraphNode } from "@/types";

/** Package of a class node, without the path of a nested archive. */
export const nodePackage = (n: GraphNode) => (n.type === "class" && n.ref ? packageName(n.ref.replace(/^.*!\//, "")) : null);

export function mergeGraphs(base: GraphData, extra: GraphData): GraphData {
  const nodes = new Map(base.nodes.map((n) => [n.id, n]));
  for (const n of extra.nodes) if (!nodes.has(n.id)) nodes.set(n.id, n);
  const edges = new Map(base.edges.map((e) => [e.id, e]));
  for (const e of extra.edges) if (!edges.has(e.id)) edges.set(e.id, e);
  return { ...base, nodes: [...nodes.values()], edges: [...edges.values()], hidden: base.hidden + extra.hidden };
}

/** Replaces the classes of each collapsed package with one node and combines their edges. */
export function collapsePackages(data: GraphData, collapsed: Set<string>): GraphData {
  if (!collapsed.size) return data;
  const target = new Map<string, string>();
  const groups = new Map<string, GraphNode>();
  const nodes: GraphNode[] = [];
  for (const n of data.nodes) {
    const pkg = nodePackage(n);
    if (pkg === null || !collapsed.has(pkg)) {
      nodes.push(n);
      continue;
    }
    const id = `group:${pkg}`;
    target.set(n.id, id);
    let group = groups.get(pkg);
    if (!group) {
      group = { id, type: "package", label: dots(pkg) || "(default package)", ref: pkg, weight: 0 };
      groups.set(pkg, group);
      nodes.push(group);
    }
    group.weight++;
    group.detail = `${group.weight} ${group.weight === 1 ? "class" : "classes"} shown here`;
    if (n.severity && (!group.severity || SEVERITIES.indexOf(n.severity) < SEVERITIES.indexOf(group.severity))) group.severity = n.severity;
  }
  const edges = new Map<string, GraphEdge>();
  for (const e of data.edges) {
    const source = target.get(e.source) ?? e.source;
    const to = target.get(e.target) ?? e.target;
    if (source === to) continue;
    const moved = source !== e.source || to !== e.target;
    const kind = moved ? "reference" : e.kind;
    const id = moved ? `${kind}:${source}>${to}` : e.id;
    const known = edges.get(id);
    edges.set(id, known ? { ...known, count: known.count + e.count } : { id, source, target: to, kind, count: e.count });
  }
  return { ...data, nodes, edges: [...edges.values()] };
}
