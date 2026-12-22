import { useVirtualizer } from "@tanstack/react-virtual";
import { ChevronLeft, ChevronRight } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { IconButton, Segmented } from "@/components/common/controls";
import { bytes, errorOf } from "@/lib/format";
import { api } from "@/services/api";
import { BASE_OPTIONS, languageOf, monaco } from "@/services/monaco";
import { useSettings } from "@/stores/settings";
import type { ResourceView } from "@/types";

/** Text is shown as plain text. HTML and scripts are never rendered or run. */
function TextPane({ text, language }: { text: string; language: string }) {
  const host = useRef<HTMLDivElement>(null);
  const fontSize = useSettings((s) => s.fontSize);
  useEffect(() => {
    const e = monaco.editor.create(host.current!, { ...BASE_OPTIONS, fontSize, value: text, language, minimap: { enabled: false }, wordWrap: "on" });
    return () => {
      e.getModel()?.dispose();
      e.dispose();
    };
  }, [text, language, fontSize]);
  return <div ref={host} className="h-full" />;
}

export function hexRows(data: Uint8Array, base: number): { offset: string; hex: string; text: string }[] {
  const rows = [];
  for (let i = 0; i < data.length; i += 16) {
    const part = data.subarray(i, i + 16);
    rows.push({
      offset: (base + i).toString(16).padStart(8, "0"),
      hex: [...part].map((b, n) => b.toString(16).padStart(2, "0") + (n === 7 ? " " : "")).join(" ").padEnd(48),
      text: [...part].map((b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : ".")).join(""),
    });
  }
  return rows;
}

function HexPane({ view, onPage }: { view: Extract<ResourceView, { mode: "hex" }>; onPage(offset: number): void }) {
  const rows = useMemo(() => hexRows(Uint8Array.from(atob(view.data), (c) => c.charCodeAt(0)), view.offset), [view]);
  const scroller = useRef<HTMLDivElement>(null);
  const virtual = useVirtualizer({ count: rows.length, getScrollElement: () => scroller.current, estimateSize: () => 20, overscan: 10 });
  const last = view.offset + rows.length * 16 >= view.size;
  return (
    <div className="flex h-full flex-col">
      <div className="flex h-8 shrink-0 items-center gap-2 border-b border-line px-3 text-2xs text-dim">
        <IconButton label="Previous page" disabled={view.offset === 0} onClick={() => onPage(Math.max(0, view.offset - view.page))}><ChevronLeft size={13} /></IconButton>
        <span className="tabular-nums">Bytes {view.offset.toLocaleString("en-US")} to {Math.min(view.size, view.offset + view.page).toLocaleString("en-US")} of {view.size.toLocaleString("en-US")}</span>
        <IconButton label="Next page" disabled={last} onClick={() => onPage(view.offset + view.page)}><ChevronRight size={13} /></IconButton>
      </div>
      <div ref={scroller} tabIndex={0} className="selectable min-h-0 flex-1 overflow-auto px-3 py-2 font-mono text-xs">
        <div className="relative" style={{ height: virtual.getTotalSize() }}>
          {virtual.getVirtualItems().map((v) => {
            const r = rows[v.index]!;
            return (
              <div key={v.key} className="absolute flex h-5 gap-6 whitespace-pre" style={{ transform: `translateY(${v.start}px)` }}>
                <span className="text-muted">{r.offset}</span><span>{r.hex}</span><span className="text-dim">{r.text}</span>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}

function ImagePane({ view }: { view: Extract<ResourceView, { mode: "image" }> }) {
  const scale = view.width && view.width <= 128 ? Math.max(1, Math.floor(320 / Math.max(view.width, view.height))) : 1;
  const type = view.data.startsWith("/9j") ? "image/jpeg" : view.data.startsWith("R0lG") ? "image/gif" : "image/png";
  return (
    <div className="flex h-full flex-col items-center justify-center gap-3 overflow-auto p-6">
      <img src={`data:${type};base64,${view.data}`} alt="" className="max-h-[80%] max-w-full border border-line object-contain" style={{ width: view.width * scale, imageRendering: scale > 1 ? "pixelated" : "auto" }} />
      <p className="text-xs tabular-nums text-dim">{view.width} × {view.height}, {bytes(view.size)}{scale > 1 && `, shown at ${scale}x`}</p>
    </div>
  );
}

export default function ResourceViewer({ session, id }: { session: string; id: string }) {
  const [hex, setHex] = useState(false);
  const [offset, setOffset] = useState(0);
  const [view, setView] = useState<ResourceView | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  useEffect(() => (setHex(false), setOffset(0), setView(null)), [session, id]);
  useEffect(() => {
    let live = true;
    setFailure(null);
    api.resource(session, id, offset, hex).then((v) => live && setView(v), (e) => live && setFailure(errorOf(e).message));
    return () => {
      live = false;
    };
  }, [session, id, offset, hex]);
  if (failure) return <p className="p-4 text-xs text-dim">{failure}</p>;
  if (!view || view.id !== id) return null;
  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex h-9 shrink-0 items-center gap-3 border-b border-line px-3 text-xs text-dim">
        <Segmented label="Preview mode" value={hex || view.mode === "hex" ? "hex" : "preview"} onChange={(v) => (setOffset(0), setHex(v === "hex"))} options={[{ value: "preview", label: "Preview" }, { value: "hex", label: "Hex" }]} />
        <span className="truncate">{view.kind}, {bytes(view.size)}</span>
        {view.mode === "text" && view.truncated && <span className="text-warning">Only the first part is shown.</span>}
      </div>
      <div className="min-h-0 flex-1">
        {view.mode === "text" && <TextPane text={view.text} language={languageOf(id, view.kind)} />}
        {view.mode === "image" && <ImagePane view={view} />}
        {view.mode === "hex" && <HexPane view={view} onPage={setOffset} />}
      </div>
    </div>
  );
}
