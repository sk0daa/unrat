import ELK from "elkjs/lib/elk-api.js";
import ElkWorker from "elkjs/lib/elk-worker.min.js?worker";
import type { GraphData, GraphNode } from "@/types";

const elk = new ELK({ workerFactory: () => new ElkWorker() });

export const nodeSize = (n: GraphNode) => ({ width: Math.min(250, Math.max(110, n.label.length * 7 + (n.severity ? 72 : 52))), height: n.detail ? 42 : 30 });

/** Positions nodes in a background worker so that large graphs never block the window. */
export async function layoutGraph(data: GraphData): Promise<Map<string, { x: number; y: number }>> {
  const connected = new Set(data.edges.flatMap((e) => [e.source, e.target]));
  const loose = data.nodes.filter((n) => !connected.has(n.id));
  const result = await elk.layout({
    id: "root",
    layoutOptions: {
      "elk.algorithm": "layered",
      "elk.direction": "RIGHT",
      "elk.layered.spacing.nodeNodeBetweenLayers": "90",
      "elk.spacing.nodeNode": "18",
      "elk.spacing.componentComponent": "40",
      "elk.layered.nodePlacement.strategy": "BRANDES_KOEPF",
      "elk.layered.compaction.postCompaction.strategy": "EDGE_LENGTH",
      "elk.aspectRatio": "1.7",
    },
    children: data.nodes.filter((n) => connected.has(n.id)).map((n) => ({ id: n.id, ...nodeSize(n) })),
    edges: data.edges.map((e) => ({ id: e.id, sources: [e.source], targets: [e.target] })),
  });
  const at = new Map((result.children ?? []).map((c) => [c.id, { x: c.x ?? 0, y: c.y ?? 0 }]));
  // Unconnected nodes go in a compact grid below the rest.
  const top = connected.size ? Math.max(...(result.children ?? []).map((c) => (c.y ?? 0) + (c.height ?? 0))) + 70 : 0;
  const columns = Math.max(3, Math.ceil(Math.sqrt(loose.length / 3)));
  loose.forEach((n, i) => at.set(n.id, { x: (i % columns) * 270, y: top + Math.floor(i / columns) * 56 }));
  return at;
}
