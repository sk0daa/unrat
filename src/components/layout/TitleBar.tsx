import { getCurrentWindow } from "@tauri-apps/api/window";
import { ChevronDown, Copy, Minus, Search, Settings, Square, X } from "lucide-react";
import { useEffect, useState } from "react";
import { IconButton } from "@/components/common/controls";
import { Logo } from "@/components/common/Logo";
import { cx } from "@/lib/cx";
import { STAGE_LABEL } from "@/lib/format";
import { useUi } from "@/stores/ui";
import { useInvestigation, useWorkspace } from "@/stores/workspace";

function WindowButtons() {
  const [maximised, setMaximised] = useState(false);
  useEffect(() => {
    const w = getCurrentWindow();
    const read = () => void w.isMaximized().then(setMaximised);
    read();
    const stop = w.onResized(read);
    return () => void stop.then((f) => f());
  }, []);
  const button = "flex h-full w-11 items-center justify-center text-dim transition-colors hover:bg-raised hover:text-text";
  const w = getCurrentWindow();
  return (
    <div className="flex h-full">
      <button type="button" aria-label="Minimise" className={button} onClick={() => void w.minimize()}><Minus size={14} /></button>
      <button type="button" aria-label={maximised ? "Restore" : "Maximise"} className={button} onClick={() => void w.toggleMaximize()}>{maximised ? <Copy size={12} className="-scale-x-100" /> : <Square size={11} />}</button>
      <button type="button" aria-label="Close" className={cx(button, "hover:!bg-critical hover:!text-white")} onClick={() => void w.close()}><X size={15} /></button>
    </div>
  );
}

function Status() {
  const job = useUi((s) => s.jobs[0]);
  const inv = useInvestigation();
  if (job) {
    const known = job.total > 0;
    return (
      <span className="flex items-center gap-2 whitespace-nowrap text-xs text-dim">
        <span className="relative h-1 w-20 overflow-hidden rounded-full bg-line">
          <span className={cx("absolute inset-y-0 left-0 rounded-full bg-accent", !known && "w-1/3 animate-[indeterminate_1.1s_linear_infinite]")} style={known ? { width: `${(100 * job.done) / job.total}%` } : undefined} />
        </span>
        {job.cancelling ? "Cancelling" : (STAGE_LABEL[job.stage] ?? job.title)}
      </span>
    );
  }
  if (!inv) return null;
  const { complete, priority } = inv.summary;
  const checked = priority !== "unchecked";
  return (
    <span className="flex items-center gap-1.5 whitespace-nowrap text-xs text-dim">
      <span className={cx("size-1.5 rounded-full", complete && checked ? "bg-success" : "bg-warning")} />
      {!checked ? "Not checked" : complete ? "Analysis complete" : "Analysis incomplete"}
    </span>
  );
}

export function TitleBar() {
  const inv = useInvestigation();
  const { open, order, active } = useWorkspace();
  const { set } = useUi.getState();
  const mod = inv?.summary.metadata.mods[0];

  const switcher = (e: React.MouseEvent) => {
    const box = e.currentTarget.getBoundingClientRect();
    const { activate, closeInvestigation, openDialog } = useWorkspace.getState();
    set({
      menu: {
        x: box.left, y: box.bottom + 4,
        items: [
          ...order.map((sha) => ({ label: open[sha]!.summary.fileName, hint: sha === active ? "Open" : undefined, run: () => activate(sha) })),
          { label: "Open archive", hint: "Ctrl+O", separated: true, run: () => void openDialog() },
          { label: "Close this investigation", run: () => active && void closeInvestigation(active) },
        ],
      },
    });
  };

  return (
    <header data-tauri-drag-region className="grid h-10 shrink-0 grid-cols-[1fr_minmax(180px,420px)_1fr] items-center border-b border-line bg-side">
      <div data-tauri-drag-region className="flex min-w-0 items-center gap-2 pl-3.5">
        <Logo size={18} />
        <span className="pointer-events-none text-xs font-semibold tracking-[.08em]">UNRAT</span>
        {inv && (
          <button type="button" onClick={switcher} className="ml-2 flex h-6 min-w-0 items-center gap-1.5 rounded-sm px-1.5 text-xs text-dim hover:bg-raised hover:text-text">
            {mod?.name && <span className="shrink-0 text-text">{mod.name}</span>}
            <span className="truncate">{inv.summary.fileName}</span>
            <ChevronDown size={12} className="shrink-0" />
          </button>
        )}
      </div>
      <button type="button" onClick={() => set({ palette: "search" })} className="flex h-6.5 items-center gap-2 rounded border border-line bg-editor px-2.5 text-xs text-dim transition-colors hover:border-line-strong">
        <Search size={12} />
        <span className="flex-1 truncate text-left">{inv ? "Search classes, methods and strings" : "Search commands"}</span>
        <kbd className="font-sans text-2xs text-muted">Ctrl+K</kbd>
      </button>
      <div data-tauri-drag-region className="flex h-full min-w-0 items-center justify-end gap-2">
        <Status />
        <IconButton label="Settings" onClick={() => set({ view: "settings" })}><Settings size={14} /></IconButton>
        <WindowButtons />
      </div>
    </header>
  );
}
