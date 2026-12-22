import type { ButtonHTMLAttributes, ReactNode } from "react";
import { cx } from "@/lib/cx";

type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & { variant?: "primary" | "plain" | "danger" | "ghost"; icon?: ReactNode };

export function Button({ variant = "plain", icon, className, children, ...rest }: ButtonProps) {
  return (
    <button
      type="button"
      {...rest}
      className={cx(
        "inline-flex h-7 shrink-0 items-center justify-center gap-1.5 whitespace-nowrap rounded border px-2.5 text-xs transition-colors",
        variant === "primary" && "border-transparent bg-accent font-medium text-app enabled:hover:opacity-90",
        variant === "plain" && "border-line bg-raised text-text enabled:hover:border-line-strong",
        variant === "danger" && "border-critical/45 bg-critical/10 text-critical enabled:hover:bg-critical/20",
        variant === "ghost" && "border-transparent text-dim enabled:hover:bg-raised enabled:hover:text-text",
        className,
      )}
    >
      {icon}
      {children}
    </button>
  );
}

export function IconButton({ label, active, className, children, ...rest }: ButtonHTMLAttributes<HTMLButtonElement> & { label: string; active?: boolean }) {
  return (
    <button
      type="button"
      aria-label={label}
      data-tip={label}
      aria-pressed={active}
      {...rest}
      className={cx(
        "inline-flex size-6 shrink-0 items-center justify-center rounded-sm transition-colors enabled:hover:bg-raised enabled:hover:text-text",
        active ? "bg-raised text-text" : "text-dim",
        className,
      )}
    >
      {children}
    </button>
  );
}

/** Compact exclusive choice. */
export function Segmented<T extends string>({ value, options, onChange, label }: { value: T; options: { value: T; label: string; count?: number }[]; onChange(v: T): void; label: string }) {
  return (
    <div role="group" aria-label={label} className="inline-flex shrink-0 rounded border border-line bg-editor p-px">
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          aria-pressed={o.value === value}
          onClick={() => onChange(o.value)}
          className={cx("h-6 rounded-sm px-2 text-xs transition-colors", o.value === value ? "bg-raised text-text" : "text-dim hover:text-text")}
        >
          {o.label}
          {o.count !== undefined && <span className="ml-1.5 tabular-nums text-muted">{o.count.toLocaleString("en-US")}</span>}
        </button>
      ))}
    </div>
  );
}

export function Empty({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex h-full min-h-0 flex-col items-center justify-center gap-2 p-6 text-center">
      <p className="text-sm text-text">{title}</p>
      {children && <div className="max-w-[46ch] text-xs text-dim">{children}</div>}
      {action && <div className="mt-2 flex gap-2">{action}</div>}
    </div>
  );
}

/** Label and value rows used by the inspector and overview. */
export function Facts({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[minmax(72px,auto)_1fr] gap-x-3 gap-y-1 text-xs">
      {rows.map(([k, v]) =>
        v === undefined || v === null || v === "" || v === false ? null : (
          <div key={k} className="contents">
            <dt className="text-dim">{k}</dt>
            <dd className="selectable m-0 min-w-0 break-words">{v}</dd>
          </div>
        ),
      )}
    </dl>
  );
}

export function Section({ title, aside, children }: { title: string; aside?: ReactNode; children: ReactNode }) {
  return (
    <section className="border-b border-line px-3 py-3 last:border-b-0">
      <div className="mb-2 flex min-h-5 items-center justify-between gap-2">
        <h3 className="label">{title}</h3>
        {aside}
      </div>
      {children}
    </section>
  );
}

export function Checkbox({ checked, onChange, children, disabled }: { checked: boolean; onChange(v: boolean): void; children: ReactNode; disabled?: boolean }) {
  return (
    <label className={cx("flex items-start gap-2 text-xs", disabled && "opacity-50")}>
      <input type="checkbox" className="mt-0.5 shrink-0" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
      <span>{children}</span>
    </label>
  );
}
