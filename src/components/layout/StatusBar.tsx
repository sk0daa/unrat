import { PanelBottom, PanelLeft, PanelRight } from "lucide-react";
import { IconButton } from "@/components/common/controls";
import { bytes, dots, plural, STAGE_LABEL } from "@/lib/format";
import { showBottom, toggleBottom } from "@/services/actions";
import { useSettings } from "@/stores/settings";
import { useUi } from "@/stores/ui";
import { useInvestigation } from "@/stores/workspace";

export function StatusBar({ version, problem }: { version: string; problem: string | null }) {
  const inv = useInvestigation();
  const jobs = useUi((s) => s.jobs);
  const cancel = useUi((s) => s.cancel);
  const layout = useSettings((s) => s.layout);
  const setLayout = useSettings((s) => s.setLayout);
  const job = jobs[0];
  const sel = inv?.selection;
  const selected = sel?.type === "class" ? inv?.classes.get(sel.id)?.name : undefined;
  const s = inv?.summary;
  return (
    <footer className="flex h-6 shrink-0 items-center gap-4 border-t border-line bg-side px-3 text-2xs text-dim">
      {s && (
        <>
          <span className="tabular-nums">{bytes(s.size)}</span>
          <span className="tabular-nums">{plural(s.counts.classes, "class", "classes")}</span>
          <span className="tabular-nums">{plural(s.counts.resources, "resource")}</span>
          <button type="button" className="tabular-nums hover:text-text" onClick={() => showBottom("findings")}>{plural(s.findings.length, "finding")}</button>
        </>
      )}
      {job && (
        <span className="flex items-center gap-2 text-text">
          {STAGE_LABEL[job.stage] ?? job.title}
          {job.total > 0 && <span className="tabular-nums text-dim">{job.done.toLocaleString("en-US")} of {job.total.toLocaleString("en-US")}</span>}
          <button type="button" className="text-dim underline-offset-2 hover:text-text hover:underline" disabled={job.cancelling} onClick={() => cancel(job.id)}>{job.cancelling ? "Cancelling" : "Cancel"}</button>
        </span>
      )}
      {problem && <span className="truncate text-critical">{problem}</span>}
      <span className="min-w-0 flex-1 truncate text-right font-mono">{selected && dots(selected)}</span>
      {inv && (
        <span className="flex">
          <IconButton className="size-5" label="Toggle explorer (Ctrl+B)" active={layout.sidebar} onClick={() => setLayout({ sidebar: !layout.sidebar })}><PanelLeft size={12} /></IconButton>
          <IconButton className="size-5" label="Toggle bottom panel (Ctrl+J)" active={layout.bottom} onClick={toggleBottom}><PanelBottom size={12} /></IconButton>
          <IconButton className="size-5" label="Toggle inspector (Ctrl+I)" active={layout.inspector} onClick={() => setLayout({ inspector: !layout.inspector })}><PanelRight size={12} /></IconButton>
        </span>
      )}
      <span className="tabular-nums">{version && `UNRAT ${version}`}</span>
    </footer>
  );
}
