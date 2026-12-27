import { useEffect, useState } from "react";
import { Button, Checkbox, Facts } from "@/components/common/controls";
import { Page, Panel } from "@/components/common/Page";
import { cx } from "@/lib/cx";
import { bytes } from "@/lib/format";
import { api } from "@/services/api";
import { DEFAULT_LAYOUT, DEFAULTS, type Limits, useSettings } from "@/stores/settings";
import { useUi } from "@/stores/ui";

const ACCENTS: [string, string][] = [["#D5D5DD", "Graphite"], ["#7799CC", "Blue"], ["#64AD89", "Green"], ["#D9A453", "Amber"], ["#C78F9E", "Rose"], ["#A59BCB", "Violet"]];
const LIMITS: { key: keyof Limits; label: string; unit: string; fallback: number; min: number; max: number }[] = [
  { key: "archiveMb", label: "Largest file to open", unit: "MB", fallback: 4096, min: 1, max: 8192 },
  { key: "entryMb", label: "Largest single entry", unit: "MB", fallback: 512, min: 1, max: 1024 },
  { key: "expandedMb", label: "Total unpacked size", unit: "MB", fallback: 4096, min: 10, max: 16384 },
  { key: "nesting", label: "Nested archive depth", unit: "levels", fallback: 4, min: 0, max: 8 },
  { key: "analysisSeconds", label: "Analysis time", unit: "seconds", fallback: 600, min: 10, max: 3600 },
  { key: "decompileSeconds", label: "Source recovery per class", unit: "seconds", fallback: 45, min: 5, max: 300 },
  { key: "heapMb", label: "Engine memory", unit: "MB", fallback: 2048, min: 512, max: 8192 },
  { key: "quotaMb", label: "Storage for copies and source", unit: "MB", fallback: 2048, min: 100, max: 51200 },
];
const KEYS: [string, string][] = [
  ["Ctrl+O", "Open archive"], ["Ctrl+K", "Search and commands"], ["Ctrl+F", "Find in file"], ["Ctrl+Shift+F", "Search everywhere"], ["F12 or Ctrl+click", "Open definition"], ["Shift+F12", "Find references"],
  ["Alt+Left, Alt+Right", "Back and forward"], ["Ctrl+Tab", "Next tab"], ["Ctrl+W", "Close tab"], ["Ctrl+\\", "Split or join editors"], ["Ctrl+B", "Toggle explorer"], ["Ctrl+J", "Toggle bottom panel"], ["Ctrl+I", "Toggle inspector"], ["Ctrl+Alt+Z", "Undo layout change"], ["F11", "Full screen"], ["Escape", "Close menus and dialogs"],
];

function LimitField({ item }: { item: (typeof LIMITS)[number] }) {
  const { limits, update } = useSettings();
  const value = limits[item.key] ?? item.fallback;
  const [text, setText] = useState(String(value));
  useEffect(() => setText(String(value)), [value]);
  const commit = () => {
    const n = Math.min(item.max, Math.max(item.min, Math.round(Number(text))));
    if (!text.trim() || Number.isNaN(n)) setText(String(value));
    else {
      setText(String(n));
      update({ limits: { ...limits, [item.key]: n } });
    }
  };
  return (
    <label className="grid grid-cols-[1fr_96px_60px] items-center gap-3 text-xs">
      <span>{item.label}</span>
      <input className="field text-right tabular-nums" inputMode="numeric" value={text} onChange={(e) => setText(e.target.value)} onBlur={commit} onKeyDown={(e) => e.key === "Enter" && commit()} title={`${item.min} to ${item.max}`} />
      <span className="text-dim">{item.unit}</span>
    </label>
  );
}

export function SettingsView({ info }: { info: Awaited<ReturnType<typeof api.appInfo>> | null }) {
  const s = useSettings();
  const [usage, setUsage] = useState<Awaited<ReturnType<typeof api.usage>>>();
  const refresh = () => void api.usage().then(setUsage, () => undefined);
  useEffect(refresh, []);
  const clear = async () => {
    const ui = useUi.getState();
    if ((await ui.ask({ title: "Clear stored copies and source", confirm: "Clear", body: "UNRAT recreates these when needed. History, notes, reviews and quarantine are kept. An older investigation needs its original file to open again." })) === null) return;
    try {
      await api.clearCache();
      ui.toast("Stored copies and source cleared.");
    } catch (e) {
      ui.fail("Could not clear storage", e);
    }
    refresh();
  };
  const iso = info?.isolation;
  return (
    <Page title="Settings">
      <Panel title="Appearance">
        <div className="flex flex-col gap-3.5 text-xs">
          <div className="grid grid-cols-[1fr_auto] items-center gap-3"><span>Accent colour</span>
            <span className="flex gap-1.5" role="radiogroup" aria-label="Accent colour">{ACCENTS.map(([c, name]) => <button key={c} type="button" role="radio" aria-checked={s.accent.toLowerCase() === c.toLowerCase()} aria-label={name} data-tip={name} onClick={() => s.update({ accent: c })} className={cx("size-6 rounded border-2", s.accent.toLowerCase() === c.toLowerCase() ? "border-text" : "border-transparent")} style={{ background: c, backgroundClip: "padding-box" }} />)}</span></div>
          <label className="grid grid-cols-[1fr_96px_60px] items-center gap-3"><span>Code font size</span><input type="number" min={10} max={22} className="field text-right" value={s.fontSize} onChange={(e) => s.update({ fontSize: Number(e.target.value) })} /><span className="text-dim">px</span></label>
          <label className="grid grid-cols-[1fr_auto] items-center gap-3"><span>Motion</span><select className="field" value={s.motion} onChange={(e) => s.update({ motion: e.target.value as typeof s.motion })}><option value="system">Follow Windows</option><option value="reduced">Reduced</option><option value="full">Full</option></select></label>
          <Checkbox checked={s.minimap} onChange={(minimap) => s.update({ minimap })}>Show the minimap in the editor</Checkbox>
          <Checkbox checked={s.revealSensitive} onChange={(revealSensitive) => s.update({ revealSensitive })}>Show sensitive-looking strings in full. When off, tokens, webhook addresses and similar values are redacted in the strings view.</Checkbox>
          <Button className="self-start" onClick={() => s.setLayout(DEFAULT_LAYOUT)}>Reset panel layout</Button>
        </div>
      </Panel>
      <Panel title="Analysis limits" note="Limits protect against archives built to exhaust memory or disk. Content over a limit is reported as not analysed. Changes apply to the next file." aside={<Button variant="ghost" onClick={() => s.update({ limits: DEFAULTS.limits })}>Restore defaults</Button>}>
        <div className="grid gap-x-10 gap-y-2.5 md:grid-cols-2">{LIMITS.map((l) => <LimitField key={l.key} item={l} />)}</div>
      </Panel>
      <Panel title="Storage" aside={<Button onClick={() => void clear()}>Clear copies and source</Button>}>
        {usage && <Facts rows={[["Private copies of analysed files", bytes(usage.samples)], ["Recovered source", bytes(usage.sources)], ["Quarantine", bytes(usage.quarantine)]]} />}
      </Panel>
      <Panel title="Isolation">
        <div className="flex flex-col gap-2 text-xs">
          {info?.problem ? <p className="text-critical">{info.problem}</p> : iso && <Facts rows={[["Network access", iso.networkBlocked ? "Blocked" : <span key="n" className="text-critical">Not blocked</span>], ["Access to your files", iso.filesBlocked ? "Blocked" : <span key="f" className="text-critical">Not blocked</span>]]} />}
          <p className="max-w-[78ch] text-dim">Files are read in a separate process inside a Windows AppContainer. UNRAT tests both restrictions each time that process starts. Classes from inspected files are never loaded or run.</p>
        </div>
      </Panel>
      <Panel title="Keyboard shortcuts"><div className="grid gap-x-10 md:grid-cols-2">{KEYS.map(([k, l]) => <div key={k} className="flex justify-between gap-4 border-b border-line py-1.5 text-xs"><span>{l}</span><kbd className="font-sans text-dim">{k}</kbd></div>)}</div></Panel>
      <p className="text-xs text-dim">UNRAT {info?.version}, analysis engine {info?.engine}</p>
    </Page>
  );
}
