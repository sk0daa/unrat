import { Handle, type Node, type NodeProps, Position } from "@xyflow/react";
import { Archive, Boxes, FileText, FunctionSquare, Library, type LucideIcon, Package, Play, Puzzle, SquareDashed } from "lucide-react";
import { memo } from "react";
import { SEVERITY_COLOR, SeverityMark } from "@/components/common/Severity";
import { cx } from "@/lib/cx";
import type { GraphNode } from "@/types";

export type FlowNode = Node<{ node: GraphNode; dim: boolean; found: boolean; focus: boolean }, "item">;

const ICON: Record<GraphNode["type"], LucideIcon> = {
  package: Package, class: Boxes, method: FunctionSquare, api: Puzzle, entrypoint: Play, missing: SquareDashed, library: Library, resource: FileText, archive: Archive,
};
const handle = "!size-1 !min-h-0 !min-w-0 !border-0 !bg-line-strong";

export const GraphNodeView = memo(function GraphNodeView({ data, selected }: NodeProps<FlowNode>) {
  const { node, dim, found, focus } = data;
  const Icon = ICON[node.type];
  return (
    <div
      title={node.type === "class" && node.ref ? node.ref.replace(/\.class$/, "").replaceAll("/", ".") : node.label}
      className={cx(
        "flex h-full w-full items-center gap-2 rounded border px-2.5 text-left transition-[opacity,border-color]",
        node.type === "api" || node.type === "missing" ? "border-dashed bg-app" : node.type === "package" ? "bg-raised" : "bg-panel",
        selected ? "border-accent" : found ? "border-warning" : focus ? "border-dim" : "border-line-strong hover:border-muted",
        dim && "opacity-25",
      )}
      style={node.severity && !selected ? { borderLeftColor: SEVERITY_COLOR[node.severity] } : undefined}
    >
      <Handle type="target" position={Position.Left} className={handle} isConnectable={false} />
      <Icon size={13} strokeWidth={1.6} className="shrink-0 text-dim" />
      <span className="min-w-0 flex-1">
        <span className="block truncate font-mono text-2xs text-text">{node.label}</span>
        {node.detail && <span className="block truncate text-[10px] leading-tight text-dim">{node.detail}</span>}
      </span>
      {node.severity && <SeverityMark severity={node.severity} />}
      <Handle type="source" position={Position.Right} className={handle} isConnectable={false} />
    </div>
  );
});
