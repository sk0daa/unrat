import { X } from "lucide-react";
import { IconButton } from "@/components/common/controls";
import { PriorityText, SeverityCounts } from "@/components/common/FileRow";
import { bytes, date, loaderNames, plural } from "@/lib/format";
import { useWorkspace } from "@/stores/workspace";
import type { HistoryItem } from "@/types";

export function HistoryList({ items, onForget }: { items: HistoryItem[]; onForget?(item: HistoryItem): void }) {
  const reopen = useWorkspace((s) => s.reopen);
  return (
    <ul className="divide-y divide-line rounded-lg border border-line bg-panel">
      {items.map((h) => (
        <li key={h.sha256} className="row-hover flex items-center gap-2 pr-2">
          <button type="button" onClick={() => void reopen(h.sha256)} className="grid min-w-0 flex-1 grid-cols-[minmax(0,1.5fr)_minmax(140px,.8fr)_minmax(130px,.7fr)] items-center gap-4 px-3.5 py-2 text-left text-xs">
            <span className="min-w-0">
              <span className="block truncate text-sm" title={h.path}>{h.fileName}</span>
              <span className="block truncate text-dim">
                {h.overview.mod && `${h.overview.mod} ${h.overview.version ?? ""}, `}{loaderNames(h.overview.loaders)}{h.overview.loaders?.length ? ", " : ""}{bytes(h.size)}
              </span>
              <span className="block truncate font-mono text-2xs text-muted">{h.sha256.slice(0, 32)}</span>
            </span>
            <span><span className="block"><PriorityText priority={h.priority} /></span>{h.priority !== "low" && h.priority !== "unchecked" && <SeverityCounts counts={h.overview.severities} />}</span>
            <span className="text-dim"><span className="block">{date(h.lastOpened)}</span>{!h.complete ? <span className="text-warning">Incomplete results</span> : h.reviewed ? `${plural(h.reviewed, "finding")} reviewed` : "Not reviewed"}</span>
          </button>
          {onForget && <IconButton label="Remove from history" onClick={() => onForget(h)}><X size={13} /></IconButton>}
        </li>
      ))}
    </ul>
  );
}
