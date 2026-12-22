import { getCurrentWindow } from "@tauri-apps/api/window";
import { useEffect } from "react";
import { showBottom, toggleBottom } from "@/services/actions";
import { useSettings } from "@/stores/settings";
import { useUi } from "@/stores/ui";
import { useWorkspace } from "@/stores/workspace";

/** Application shortcuts. They run in the capture phase so that the editor cannot swallow them. */
export function useShortcuts() {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const ui = useUi.getState();
      const ws = useWorkspace.getState();
      const s = useSettings.getState();
      const key = e.key.toLowerCase();
      const ctrl = e.ctrlKey || e.metaKey;
      const run = (action: () => unknown) => {
        e.preventDefault();
        e.stopPropagation();
        void action();
      };
      if (e.key === "Escape") {
        if (ui.menu) return run(() => ui.set({ menu: null }));
        if (ui.palette) return run(() => ui.set({ palette: null }));
        if (ui.dialog) return run(() => ui.dialog?.resolve(null));
        return;
      }
      if (e.key === "F11") return run(async () => {
        const w = getCurrentWindow();
        await w.setFullscreen(!(await w.isFullscreen()));
      });
      if (ui.dialog) return;
      if (e.altKey && !ctrl && (e.key === "ArrowLeft" || e.key === "ArrowRight") && ws.active) return run(() => ws.travel(e.key === "ArrowLeft" ? -1 : 1));
      if (!ctrl) {
        // The webview must not reload or open its own search bar.
        if (e.key === "F5" || e.key === "F3" || e.key === "F7") e.preventDefault();
        return;
      }
      if (e.altKey) {
        if (key === "z") run(s.undoLayout);
        return;
      }
      if (e.shiftKey && key === "f") {
        if (!ws.active) return e.preventDefault();
        return run(() => {
          const picked = window.getSelection()?.toString().trim();
          showBottom("search");
          if (picked && picked.length < 200 && !picked.includes("\n")) void ws.searchAll(picked);
          requestAnimationFrame(() => requestAnimationFrame(() => document.querySelector<HTMLInputElement>("#global-search")?.focus()));
        });
      }
      switch (key) {
        case "o": return run(ws.openDialog);
        case "k": case "p": return run(() => ui.set({ palette: ui.palette ? null : "search" }));
        case "b": return run(() => s.setLayout({ sidebar: !s.layout.sidebar }));
        case "j": return run(toggleBottom);
        case "i": return run(() => s.setLayout({ inspector: !s.layout.inspector }));
        case "w": return run(() => ui.view === "explorer" && ws.closeTab());
        case "tab": return run(() => ws.cycleTab(e.shiftKey ? -1 : 1));
        case "\\": return run(() => ui.view === "explorer" && ws.split());
        case "r": case "u": case "g": case "s": return e.preventDefault();
        case "f": {
          const editor = (e.target as Element | null)?.closest?.(".monaco-editor");
          if (editor) return;
          e.preventDefault();
          const box = document.querySelector<HTMLInputElement>('main input[placeholder^="Filter"], main input[placeholder^="Search"], main input[placeholder^="Find"]');
          const code = document.querySelector<HTMLElement>("main .monaco-editor textarea, main .monaco-editor .native-edit-context");
          if (ui.view === "explorer" && code) {
            code.focus();
            code.dispatchEvent(new KeyboardEvent("keydown", { key: "f", code: "KeyF", keyCode: 70, ctrlKey: true, bubbles: true } as KeyboardEventInit));
          } else box?.focus();
        }
      }
    };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, []);
}
