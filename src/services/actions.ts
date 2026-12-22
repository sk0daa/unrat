import { dots, fileName, plural } from "@/lib/format";
import { api } from "@/services/api";
import { useSettings } from "@/stores/settings";
import { type BottomTab, type MenuItem, useUi } from "@/stores/ui";
import { useWorkspace } from "@/stores/workspace";
import type { ClassRow } from "@/types";

const ui = () => useUi.getState();
const ws = () => useWorkspace.getState();

export async function copy(text: string, what: string) {
  try {
    await navigator.clipboard.writeText(text);
    ui().toast(`${what} copied.`);
  } catch (e) {
    ui().fail("Could not copy", e);
  }
}

export async function editNote(target: string, label: string) {
  const { active, open, note } = ws();
  const existing = active ? open[active]?.annotations.notes.find((n) => n.target === target)?.body : "";
  const body = await ui().ask({
    title: `Note on ${label}`, confirm: "Save note",
    input: { label: "Notes stay on this computer. Clear the text to remove the note.", value: existing ?? "", multiline: true },
  });
  if (body !== null) await note(target, body.trim());
}

/** Writes recovered source as text, to a folder or one ZIP file. Nothing exported is ever compiled or run. */
export async function exportSources(classes: string[] | null, zip = false) {
  const { active, open } = ws();
  if (!active) return;
  const answer = await ui().ask({
    title: zip ? "Download source as ZIP" : classes ? "Export recovered source" : "Export all recovered source",
    body: zip
      ? "The ZIP holds the recovered source. If the code is obfuscated, it is cleaned up with readable names and decoded text, as far as that can be undone. Original names usually cannot be recovered. Nothing is compiled or run."
      : "Recovered source is a reconstruction, not the original code. A README in the export says so. Nothing is compiled or run.",
    acknowledge: `I am the author of ${open[active]!.summary.fileName}, or its licence or author permits me to export its source.`,
    ...(zip && !classes && { option: "Leave out bundled libraries and the copy from before the clean-up. The README lists what was left out." }),
    confirm: zip ? "Choose where to save" : "Choose folder",
  });
  if (answer === null) return;
  const name = open[active]!.summary.fileName.replace(/\.[^.]+$/, "");
  const target = zip ? await api.pickZip("Save source as ZIP", `${name}-source.zip`) : await api.pick("Export source to folder", true);
  if (!target) return;
  try {
    const r = await ui().job("Exporting source", (id) => api.exportSources(id, active, classes, target, !zip ? "folder" : answer === "on" ? "compact" : "zip"));
    ui().log("info", `Exported ${plural(r.written, "source file")} to ${r.path}. ${r.failed} could not be recovered.`);
    ui().toast(`${plural(r.written, "source file")} saved to ${fileName(r.path)}.${r.cleaned ? ` ${r.cleaned.toLocaleString("en-US")} cleaned up.` : zip ? " No obfuscation to undo." : ""}${r.failed ? ` ${r.failed} could not be recovered.` : ""}`);
  } catch (e) {
    ui().fail("Could not export source", e);
  }
}

export function classMenu(row: ClassRow): MenuItem[] {
  const { active, open, openClass, findReferences, showGraph, bookmark } = ws();
  const marked = active && open[active]?.annotations.bookmarks.some((b) => b.target === row.id && !b.member);
  return [
    { label: "Open source", hint: "Enter", run: () => openClass(row.id, { mode: "java" }) },
    { label: "Open bytecode", run: () => openClass(row.id, { mode: "bytecode" }) },
    { label: "Open to the side", run: () => openClass(row.id, { split: true }) },
    { label: "Show references", separated: true, run: () => void findReferences(row.name) },
    { label: "Focus in graph", run: () => showGraph("neighbourhood", row.id) },
    { label: "Copy class name", separated: true, run: () => void copy(dots(row.name), "Class name") },
    { label: marked ? "Remove bookmark" : "Bookmark", run: () => void bookmark(row.id, dots(row.name)) },
    { label: "Add investigation note", run: () => void editNote(row.id, dots(row.name)) },
    { label: "Export authorised source", separated: true, run: () => void exportSources([row.id]) },
  ];
}

export function showBottom(tab: BottomTab) {
  ui().set({ bottomTab: tab });
  if (!useSettings.getState().layout.bottom) useSettings.getState().setLayout({ bottom: true });
}

/** The analysis view already shows the findings table, so its bottom panel only opens for other tabs. */
export const bottomVisible = (view: string, tab: BottomTab, open: boolean) => open && !(view === "analysis" && tab === "findings");

export function toggleBottom() {
  const { layout, setLayout } = useSettings.getState();
  const { view, bottomTab } = ui();
  if (bottomVisible(view, bottomTab, layout.bottom)) setLayout({ bottom: false });
  else {
    if (view === "analysis" && bottomTab === "findings") ui().set({ bottomTab: "log" });
    setLayout({ bottom: true });
  }
}
