import { FileArchive } from "lucide-react";
import { Button } from "@/components/common/controls";
import { cx } from "@/lib/cx";
import { STAGE_LABEL } from "@/lib/format";
import { HistoryList } from "@/features/history/HistoryList";
import { useHistory } from "@/hooks/useHistory";
import { useUi } from "@/stores/ui";
import { useWorkspace } from "@/stores/workspace";

export function HomeView() {
  const { items } = useHistory();
  const dropping = useUi((s) => s.dropping);
  const job = useUi((s) => s.jobs[0]);
  const set = useUi((s) => s.set);
  const cancel = useUi((s) => s.cancel);
  const openDialog = useWorkspace((s) => s.openDialog);
  const known = !!job && job.total > 0;
  return (
    <div className="h-full overflow-auto bg-app">
      <div className="mx-auto flex min-h-full max-w-[860px] flex-col gap-7 px-6 py-8">
        <div className={cx("flex h-60 shrink-0 flex-col items-center justify-center gap-1.5 rounded-lg border border-dashed transition-colors", dropping ? "border-accent bg-raised" : "border-line-strong bg-side")}>
          {job ? (
            <div className="flex w-80 flex-col items-center gap-3" aria-live="polite">
              <p className="max-w-full truncate text-sm">{job.title}</p>
              <div role="progressbar" aria-valuenow={known ? job.done : undefined} aria-valuemax={known ? job.total : undefined} className="relative h-1 w-full overflow-hidden rounded-full bg-line">
                <span className={cx("absolute inset-y-0 left-0 rounded-full bg-accent", !known && "w-1/3 animate-[indeterminate_1.1s_linear_infinite]")} style={known ? { width: `${(100 * job.done) / job.total}%` } : undefined} />
              </div>
              <p className="text-xs tabular-nums text-dim">{STAGE_LABEL[job.stage] ?? "Starting"}{known && `, ${job.done.toLocaleString("en-US")} of ${job.total.toLocaleString("en-US")}`}</p>
              <Button disabled={job.cancelling} onClick={() => cancel(job.id)}>{job.cancelling ? "Cancelling" : "Cancel"}</Button>
            </div>
          ) : (
            <>
              <FileArchive size={26} strokeWidth={1.3} className="mb-2 text-dim" />
              <h1 className="text-base">Drop a JAR, EXE or APK to inspect</h1>
              <button type="button" className="text-xs text-dim underline underline-offset-2 hover:text-text" onClick={() => void openDialog()}>or browse your computer</button>
              <p className="mt-3 text-2xs text-dim">Minecraft mods and clients, Windows programs and DLLs, Android and VR apps, game folders as ZIP</p>
              <p className="text-2xs text-dim">Files are read, never run, and stay on this computer.</p>
            </>
          )}
        </div>
        <div className="flex flex-wrap gap-2">
          <Button onClick={() => void openDialog()}>Open file</Button>
          <Button onClick={() => set({ view: "compare" })}>Compare files</Button>
          <Button onClick={() => set({ view: "recovery" })}>Scan mods folder</Button>
          <Button onClick={() => set({ view: "history" })}>Open previous investigation</Button>
        </div>
        <section>
          <h2 className="mb-2 text-sm">Recent investigations</h2>
          {items?.length ? <HistoryList items={items.slice(0, 6)} /> : items && <p className="text-xs text-dim">No investigations yet. Files you open are listed here.</p>}
        </section>
      </div>
    </div>
  );
}
