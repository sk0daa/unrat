import { useRef } from "react";
import { cx } from "@/lib/cx";
import { useSettings } from "@/stores/settings";

type Size = "sidebarWidth" | "inspectorWidth" | "bottomHeight";
const BOUNDS: Record<Size, [number, number]> = { sidebarWidth: [180, 560], inspectorWidth: [220, 560], bottomHeight: [100, 700] };

/** Drag handle between panels. Arrow keys resize it too. */
export function Splitter({ size, label }: { size: Size; label: string }) {
  const setLayout = useSettings((s) => s.setLayout);
  const setResizing = useSettings((s) => s.setResizing);
  const value = useSettings((s) => s.layout[size]);
  const start = useRef<{ at: number; value: number } | null>(null);
  const horizontal = size === "bottomHeight";
  const sign = size === "sidebarWidth" ? 1 : -1;
  const [min, max] = BOUNDS[size];
  const clamp = (n: number) => Math.min(max, Math.max(min, Math.round(n)));
  return (
    <div
      role="separator"
      aria-label={label}
      aria-orientation={horizontal ? "horizontal" : "vertical"}
      aria-valuenow={value}
      aria-valuemin={min}
      aria-valuemax={max}
      tabIndex={0}
      onPointerDown={(e) => {
        e.currentTarget.setPointerCapture(e.pointerId);
        start.current = { at: horizontal ? e.clientY : e.clientX, value };
        setLayout({});
        setResizing(true);
      }}
      onPointerMove={(e) => {
        const s = start.current;
        if (s) setLayout({ [size]: clamp(s.value + sign * ((horizontal ? e.clientY : e.clientX) - s.at)) }, false);
      }}
      onLostPointerCapture={() => {
        start.current = null;
        setResizing(false);
      }}
      onKeyDown={(e) => {
        const grow = horizontal ? { ArrowUp: 1, ArrowDown: -1 }[e.key] : { ArrowRight: sign, ArrowLeft: -sign }[e.key];
        if (grow) setLayout({ [size]: clamp(value + grow * 16) });
      }}
      className={cx(
        "relative z-10 shrink-0 bg-line transition-colors hover:bg-line-strong focus-visible:bg-accent focus-visible:outline-none",
        horizontal ? "h-px cursor-row-resize after:absolute after:inset-x-0 after:-inset-y-1" : "w-px cursor-col-resize after:absolute after:-inset-x-1 after:inset-y-0",
      )}
    />
  );
}
