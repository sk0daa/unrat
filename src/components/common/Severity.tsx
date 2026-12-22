import { SEVERITY_LABEL } from "@/lib/format";
import { cx } from "@/lib/cx";
import type { SeverityName } from "@/types";

export const SEVERITY_COLOR: Record<SeverityName, string> = {
  CRITICAL: "var(--color-critical)", HIGH: "var(--color-critical)", MEDIUM: "var(--color-warning)",
  LOW: "var(--color-info)", INFO: "var(--color-dim)", UNKNOWN: "var(--color-muted)",
};

/** Shape carries the level as well as colour: filled for critical, ringed for high, smaller marks below. */
export function SeverityMark({ severity, className }: { severity: SeverityName; className?: string }) {
  const color = SEVERITY_COLOR[severity];
  return (
    <svg viewBox="0 0 10 10" className={cx("size-2.5 shrink-0", className)} aria-hidden="true">
      {severity === "CRITICAL" && <path d="M5 0 10 5 5 10 0 5Z" fill={color} />}
      {severity === "HIGH" && <path d="M5 1.1 8.9 5 5 8.9 1.1 5Z" fill="none" stroke={color} strokeWidth="1.6" />}
      {severity === "MEDIUM" && <circle cx="5" cy="5" r="3.4" fill={color} />}
      {severity === "LOW" && <circle cx="5" cy="5" r="3" fill="none" stroke={color} strokeWidth="1.5" />}
      {severity === "INFO" && <circle cx="5" cy="5" r="1.8" fill={color} />}
      {severity === "UNKNOWN" && <path d="M2 5h6" stroke={color} strokeWidth="1.5" />}
    </svg>
  );
}

export function SeverityLabel({ severity }: { severity: SeverityName }) {
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
      <SeverityMark severity={severity} />
      {SEVERITY_LABEL[severity]}
    </span>
  );
}
