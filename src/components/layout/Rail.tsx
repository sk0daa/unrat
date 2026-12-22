import { ArchiveRestore, ChartNoAxesColumn, FileOutput, FileText, FolderTree, GitCompareArrows, History, House, type LucideIcon, Quote, Settings, Waypoints } from "lucide-react";
import { cx } from "@/lib/cx";
import { useUi, type View } from "@/stores/ui";
import { useInvestigation } from "@/stores/workspace";

const ITEMS: { view: View; label: string; icon: LucideIcon; needs?: boolean }[] = [
  { view: "home", label: "Home", icon: House },
  { view: "explorer", label: "Explorer", icon: FolderTree, needs: true },
  { view: "analysis", label: "Analysis", icon: ChartNoAxesColumn, needs: true },
  { view: "graph", label: "Class graph", icon: Waypoints, needs: true },
  { view: "strings", label: "Strings", icon: Quote, needs: true },
  { view: "resources", label: "Resources", icon: FileText, needs: true },
  { view: "compare", label: "Compare", icon: GitCompareArrows },
  { view: "recovery", label: "Recovery", icon: ArchiveRestore },
  { view: "reports", label: "Reports", icon: FileOutput, needs: true },
  { view: "history", label: "History", icon: History },
  { view: "settings", label: "Settings", icon: Settings },
];

export function Rail() {
  const view = useUi((s) => s.view);
  const set = useUi((s) => s.set);
  const ready = !!useInvestigation();
  return (
    <nav aria-label="Views" className="flex w-13 shrink-0 flex-col items-center gap-0.5 border-r border-line bg-side py-1.5">
      {ITEMS.map(({ view: v, label, icon: Icon, needs }) => (
        <button
          key={v}
          type="button"
          aria-label={label}
          aria-current={view === v ? "page" : undefined}
          data-tip={needs && !ready ? `${label}. Open an archive first.` : label}
          aria-disabled={needs && !ready}
          onClick={() => (!needs || ready) && set({ view: v })}
          className={cx(
            "relative flex size-9 items-center justify-center rounded transition-colors",
            view === v ? "bg-raised text-text" : needs && !ready ? "text-line-strong" : "text-dim hover:text-text",
            v === "settings" && "mt-auto",
          )}
        >
          {view === v && <span className="absolute -left-2 h-4 w-0.5 rounded-full bg-accent" />}
          <Icon size={17} strokeWidth={1.6} />
        </button>
      ))}
    </nav>
  );
}
