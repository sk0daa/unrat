import type { ReactNode } from "react";

/** Scrolling page used by views that are not split into panels. */
export function Page({ title, intro, actions, children }: { title: string; intro?: string; actions?: ReactNode; children: ReactNode }) {
  return (
    <div className="h-full overflow-auto bg-app">
      <div className="mx-auto flex max-w-[1040px] flex-col gap-5 px-6 pb-28 pt-5">
        <header className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h1 className="text-lg">{title}</h1>
            {intro && <p className="mt-0.5 max-w-[72ch] text-xs text-dim">{intro}</p>}
          </div>
          {actions && <div className="flex gap-2">{actions}</div>}
        </header>
        {children}
      </div>
    </div>
  );
}

export function Panel({ title, note, aside, children }: { title: string; note?: string; aside?: ReactNode; children: ReactNode }) {
  return (
    <section className="rounded-lg border border-line bg-panel">
      <div className="flex min-h-10 flex-wrap items-center justify-between gap-2 border-b border-line px-3.5 py-1.5">
        <div><h2 className="text-sm">{title}</h2>{note && <p className="text-xs text-dim">{note}</p>}</div>
        {aside && <div className="flex items-center gap-2">{aside}</div>}
      </div>
      <div className="p-3.5">{children}</div>
    </section>
  );
}
