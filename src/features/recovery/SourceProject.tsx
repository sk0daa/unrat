import { useState } from "react";
import { Button } from "@/components/common/controls";
import { Panel } from "@/components/common/Page";
import { dots, plural } from "@/lib/format";
import { api } from "@/services/api";
import { useUi } from "@/stores/ui";
import { type Investigation, useWorkspace } from "@/stores/workspace";

const SHOWN = 200;

/** Compares the archive with a source project that the user trusts. Nothing in the project is built or run. */
export function SourceProject({ inv }: { inv: Investigation }) {
  const [busy, setBusy] = useState(false);
  const [text, setText] = useState("");
  const { patch, openClass, openProjectDiff } = useWorkspace.getState();
  const p = inv.project;
  const choose = async () => {
    const folder = await api.pick("Choose the source project", true);
    if (!folder) return;
    setBusy(true);
    try {
      patch({ project: await api.matchProject(inv.summary.sha256, folder) }, inv.summary.sha256);
    } catch (e) {
      useUi.getState().fail("Could not read the project", e);
    } finally {
      setBusy(false);
    }
  };
  const q = text.trim().toLowerCase();
  const pick = <T extends { name: string }>(list: T[]) => list.filter((c) => !q || dots(c.name).toLowerCase().includes(q));
  const missing = p ? pick(p.missing) : [];
  const matched = p ? pick(p.matched) : [];
  const row = "row-hover block w-full truncate rounded px-2 py-1 text-left font-mono text-2xs";
  return (
    <Panel title="Source project" note={p ? p.folder : "Compares this file with source code you trust, such as the project's own repository. The project is only read, never built."}
      aside={<Button disabled={busy} onClick={() => void choose()}>{p ? "Choose another folder" : "Choose project folder"}</Button>}>
      {!p ? <p className="text-xs text-dim">Classes without a source file are listed first, because added code often shows up there.</p> : !p.files ? <p className="text-xs text-warning">This folder has no Java or Kotlin files.</p> : (
        <div className="text-xs">
          <div className="mb-3 flex items-center gap-4 text-dim">
            <span>{plural(p.files, "source file")}. {plural(p.matched.length, "class", "classes")} matched, {p.missing.length} without a source file.</span>
            <input className="field ml-auto h-6 w-44" placeholder="Filter by name" aria-label="Filter classes" value={text} onChange={(e) => setText(e.target.value)} />
          </div>
          {p.truncated && <p className="mb-2 text-warning">The folder holds too many files to read them all, so some classes may be listed as missing by mistake.</p>}
          <div className="grid grid-cols-2 gap-4">
            <section className="min-w-0">
              <h3 className="label mb-1">Without a source file</h3>
              <p className="mb-1.5 text-dim">Generated code and classes declared inside another file also appear here.</p>
              <div className="max-h-64 overflow-auto">
                {missing.slice(0, SHOWN).map((c) => <button key={c.classId} type="button" title={dots(c.name)} className={row} onClick={() => openClass(c.classId, { mode: "java" })}>{dots(c.name)}</button>)}
                {!missing.length && <p className="text-dim">None</p>}
                {missing.length > SHOWN && <p className="px-2 py-1 text-dim">{missing.length - SHOWN} more. Filter by name to find them.</p>}
              </div>
            </section>
            <section className="min-w-0">
              <h3 className="label mb-1">Matched</h3>
              <p className="mb-1.5 text-dim">Opens side by side. Layout, names and comments differ even when the code is the same.</p>
              <div className="max-h-64 overflow-auto">
                {matched.slice(0, SHOWN).map((c) => <button key={c.classId} type="button" title={c.path} className={row} onClick={() => openProjectDiff(c.classId)}>{dots(c.name)}</button>)}
                {!matched.length && <p className="text-dim">None</p>}
                {matched.length > SHOWN && <p className="px-2 py-1 text-dim">{matched.length - SHOWN} more. Filter by name to find them.</p>}
              </div>
            </section>
          </div>
        </div>
      )}
    </Panel>
  );
}
