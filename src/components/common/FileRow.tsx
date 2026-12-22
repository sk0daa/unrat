import { SeverityMark } from "@/components/common/Severity";
import { PRIORITY_LABEL, SEVERITIES, SEVERITY_LABEL } from "@/lib/format";
import type { Priority, SeverityName } from "@/types";

export function SeverityCounts({ counts }: { counts?: Partial<Record<SeverityName, number>> }) {
  const present = SEVERITIES.filter((s) => s !== "INFO" && s !== "UNKNOWN" && counts?.[s]);
  if (!present.length) return null;
  return <span className="flex gap-3">{present.map((s) => <span key={s} data-tip={SEVERITY_LABEL[s]} className="flex items-center gap-1 tabular-nums"><SeverityMark severity={s} />{counts![s]}</span>)}</span>;
}

export const priorityTone = (p: Priority) => (p === "urgent" || p === "high" ? "text-critical" : p === "moderate" || p === "unchecked" ? "text-warning" : "text-dim");

export const PriorityText = ({ priority }: { priority: Priority }) => <span className={priorityTone(priority)}>{PRIORITY_LABEL[priority]}</span>;
