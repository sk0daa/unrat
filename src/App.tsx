import { listen } from "@tauri-apps/api/event";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { AnimatePresence, motion, MotionConfig } from "framer-motion";
import { lazy, type ReactNode, Suspense, useEffect, useState } from "react";
import { Boundary } from "@/components/common/Boundary";
import { ContextMenu, Dialogs, Toasts, Tooltips } from "@/components/common/Overlays";
import { EditorArea } from "@/components/editor/EditorArea";
import { Explorer } from "@/components/explorer/Explorer";
import { Inspector } from "@/components/inspector/Inspector";
import { BottomPanel } from "@/components/layout/BottomPanel";
import { CommandPalette } from "@/components/layout/CommandPalette";
import { Rail } from "@/components/layout/Rail";
import { Splitter } from "@/components/layout/Splitter";
import { StatusBar } from "@/components/layout/StatusBar";
import { TitleBar } from "@/components/layout/TitleBar";
import { AnalysisView } from "@/features/analysis/AnalysisView";
import { CompareView } from "@/features/comparison/CompareView";
import { HistoryView } from "@/features/history/HistoryView";
import { HomeView } from "@/features/home/HomeView";
import { RecoveryView } from "@/features/recovery/RecoveryView";
import { ReportsView } from "@/features/reports/ReportsView";
import { ResourcesView } from "@/features/resources/ResourcesView";
import { SettingsView } from "@/features/settings/SettingsView";
import { StringsView } from "@/features/strings/StringsView";
import { useShortcuts } from "@/hooks/useShortcuts";
import { bottomVisible } from "@/services/actions";
import { api } from "@/services/api";
import { useSettings } from "@/stores/settings";
import { type LogLine, useUi, type View } from "@/stores/ui";
import { type Investigation, useInvestigation, useWorkspace } from "@/stores/workspace";

const GraphView = lazy(() => import("@/components/graph/GraphView"));

/** Views that share the explorer, inspector and bottom panel. */
const WORKBENCH: View[] = ["explorer", "analysis", "graph", "strings", "resources"];

function Slide({ show, size, axis, children }: { show: boolean; size: number; axis: "width" | "height"; children: ReactNode }) {
  const resizing = useSettings((s) => s.resizing);
  return (
    <AnimatePresence initial={false}>
      {show && (
        <motion.div
          className="flex shrink-0 overflow-hidden" style={{ flexDirection: axis === "width" ? "row" : "column" }}
          initial={{ [axis]: 0 }} animate={{ [axis]: size + 1 }} exit={{ [axis]: 0 }} transition={{ duration: resizing ? 0 : 0.15, ease: "easeOut" }}
        >
          {children}
        </motion.div>
      )}
    </AnimatePresence>
  );
}

function Workbench({ inv, view }: { inv: Investigation; view: View }) {
  const layout = useSettings((s) => s.layout);
  const bottomTab = useUi((s) => s.bottomTab);
  return (
    <div className="flex h-full min-w-0">
      <Slide show={layout.sidebar && view !== "resources"} size={layout.sidebarWidth} axis="width">
        <div className="shrink-0" style={{ width: layout.sidebarWidth }}><Explorer key={inv.summary.sha256} inv={inv} /></div>
        <Splitter size="sidebarWidth" label="Resize explorer" />
      </Slide>
      <div className="flex min-w-0 flex-1 flex-col">
        <div className="min-h-0 flex-1">
          {view === "explorer" && <EditorArea inv={inv} />}
          {view === "analysis" && <AnalysisView key={inv.summary.sha256} inv={inv} />}
          {view === "graph" && <Suspense fallback={null}><GraphView inv={inv} /></Suspense>}
          {view === "strings" && <StringsView key={inv.summary.sha256} inv={inv} />}
          {view === "resources" && <ResourcesView key={inv.summary.sha256} inv={inv} />}
        </div>
        <Slide show={bottomVisible(view, bottomTab, layout.bottom)} size={layout.bottomHeight} axis="height">
          <Splitter size="bottomHeight" label="Resize bottom panel" />
          <div className="shrink-0" style={{ height: layout.bottomHeight }}><BottomPanel inv={inv} /></div>
        </Slide>
      </div>
      <Slide show={layout.inspector} size={layout.inspectorWidth} axis="width">
        <Splitter size="inspectorWidth" label="Resize inspector" />
        <div className="shrink-0" style={{ width: layout.inspectorWidth }}><Inspector inv={inv} /></div>
      </Slide>
    </div>
  );
}

export function App() {
  const view = useUi((s) => s.view);
  const palette = useUi((s) => s.palette);
  const inv = useInvestigation();
  const { accent, motion: motionSetting, loaded } = useSettings();
  const [info, setInfo] = useState<Awaited<ReturnType<typeof api.appInfo>> | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  useShortcuts();

  useEffect(() => {
    void useSettings.getState().load();
    api.appInfo().then(
      (i) => {
        setInfo(i);
        setProblem(i.problem);
        if (i.problem) useUi.getState().log("error", i.problem);
      },
      (e) => setProblem(e?.message ?? String(e)),
    );
  }, []);

  useEffect(() => {
    document.documentElement.style.setProperty("--accent", accent);
    document.documentElement.dataset.motion = motionSetting;
  }, [accent, motionSetting]);

  useEffect(() => {
    const stops = [
      listen<{ request: number; stage: string; done: number; total: number }>("progress", ({ payload: p }) =>
        useUi.setState((s) => ({ jobs: s.jobs.map((j) => (j.id === p.request ? { ...j, stage: p.stage, done: p.done, total: p.total } : j)) }))),
      listen<{ level: LogLine["level"]; message: string }>("log", ({ payload }) => useUi.getState().log(payload.level, payload.message)),
      getCurrentWebview().onDragDropEvent(({ payload }) => {
        const { set } = useUi.getState();
        if (payload.type === "enter" || payload.type === "over") set({ dropping: true });
        else {
          set({ dropping: false });
          if (payload.type === "drop") void (async () => {
            for (const path of payload.paths) await useWorkspace.getState().openPath(path);
          })();
        }
      }),
    ];
    return () => stops.forEach((s) => void s.then((stop) => stop()));
  }, []);

  if (!loaded) return null;
  const workbench = inv && WORKBENCH.includes(view);
  return (
    <MotionConfig reducedMotion={motionSetting === "reduced" ? "always" : motionSetting === "full" ? "never" : "user"}>
      <div className="flex h-full flex-col" onContextMenu={(e) => !(e.target as Element).closest("input,textarea,.monaco-editor") && e.preventDefault()}>
        <TitleBar />
        <div className="flex min-h-0 flex-1">
          <Rail />
          <main className="min-w-0 flex-1">
            <Boundary resetKey={`${view}-${inv?.summary.sha256}`}>
            {workbench ? <Workbench inv={inv} view={view} />
              : view === "compare" ? <CompareView key={inv?.summary.sha256} />
                : view === "recovery" ? <RecoveryView />
                  : view === "reports" && inv ? <ReportsView inv={inv} />
                    : view === "history" ? <HistoryView />
                      : view === "settings" ? <SettingsView info={info} />
                        : <HomeView />}
            </Boundary>
          </main>
        </div>
        <StatusBar version={info?.version ?? ""} problem={problem} />
        <DropHint />
        {palette && <CommandPalette />}
        <Dialogs />
        <ContextMenu />
        <Toasts />
        <Tooltips />
      </div>
    </MotionConfig>
  );
}

function DropHint() {
  const dropping = useUi((s) => s.dropping);
  const view = useUi((s) => s.view);
  if (!dropping || view === "home") return null;
  return <div className="pointer-events-none fixed inset-0 z-40 flex items-center justify-center bg-black/55"><p className="rounded-lg border border-dashed border-accent bg-panel px-6 py-4 text-sm">Drop to analyse</p></div>;
}
