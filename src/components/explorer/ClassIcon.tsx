import type { ClassRow } from "@/types";
import { cx } from "@/lib/cx";

const GLYPH: Record<ClassRow["kind"], string> = { class: "C", interface: "I", enum: "E", annotation: "@", record: "R" };

export function ClassIcon({ kind, className }: { kind: ClassRow["kind"]; className?: string }) {
  return (
    <span
      aria-label={kind}
      className={cx(
        "inline-flex size-3.5 shrink-0 items-center justify-center border border-line-strong text-[9px] font-semibold leading-none text-dim",
        kind === "interface" || kind === "annotation" ? "rounded-full" : "rounded-[3px]",
        className,
      )}
    >
      {GLYPH[kind]}
    </span>
  );
}
