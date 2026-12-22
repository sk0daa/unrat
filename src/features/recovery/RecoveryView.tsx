import { useCallback, useEffect, useState } from "react";
import { Button } from "@/components/common/controls";
import { PriorityText, SeverityCounts } from "@/components/common/FileRow";
import { Page, Panel } from "@/components/common/Page";
import { quarantine, restore, rollback } from "@/features/recovery/flows";
import { SourceProject } from "@/features/recovery/SourceProject";
import { ReplaceForm, type ReplaceTarget, targetOf } from "@/features/recovery/ReplaceForm";
import { bytes, date, fileName, loaderNames, plural } from "@/lib/format";
import { exportSources } from "@/services/actions";
import { api } from "@/services/api";
import { useUi } from "@/stores/ui";
import { useInvestigation, useWorkspace } from "@/stores/workspace";
import type { Operation, RecoveryState, ScannedFile } from "@/types";

const KIND: Record<Operation["kind"], string> = { quarantine: "Quarantined", restore: "Restored", replace: "Replaced", rollback: "Replacement undone" };

function needsAttention(f: ScannedFile) {
  return !!f.error || f.previouslyQuarantined || (f.result && f.result.priority !== "low" && f.result.priority !== "unchecked") || f.result?.complete === false;
}

export function RecoveryView() {
  const inv = useInvestigation();
  const { openPath } = useWorkspace.getState();
  const [state, setState] = useState<RecoveryState>({ items: [], operations: [] });
  const [target, setTarget] = useState<ReplaceTarget | null>(null);
  const [folder, setFolder] = useState<string | null>(null);
  const [scan, setScan] = useState<{ folder: string; files: ScannedFile[]; total: number } | null>(null);
  const [onlyAttention, setOnlyAttention] = useState(false);
  const reload = useCallback(() => {
    api.recovery().then(setState, (e) => useUi.getState().fail("Could not read the recovery records", e));
  }, []);
  useEffect(() => {
    reload();
    api.defaultMods().then(setFolder, () => undefined);
  }, [reload]);

  const run = async (path: string) => {
    const ui = useUi.getState();
    try {
      const found = await ui.job("Scanning folder", (id) => api.scan(id, path));
      setScan({ folder: path, ...found });
    } catch (e) {
      ui.fail("Could not scan the folder", e);
    }
  };
  const choose = async () => {
    const path = await api.pick("Choose a mods folder", true);
    if (path) await run(path);
  };
  const isolate = async (path: string, sha: string) => {
    const next = await quarantine(path, sha);
    if (!next) return;
    setState(next);
    setScan((s) => s && { ...s, files: s.files.filter((f) => f.path !== path), total: s.total - 1 });
  };
  const held = state.items.filter((i) => i.status === "held");
  const file = inv?.summary;
  const present = file && !held.some((i) => i.sha256 === file.sha256 && i.originalPath === file.path);
  const files = (scan?.files ?? []).filter((f) => !onlyAttention || needsAttention(f) || f.sameContent.length || f.sameMod.length);

  return (
    <Page title="Recovery" intro="Isolate files, replace them with trusted copies and clean a mods folder. Every change asks first and is recorded.">
      {file && (
        <Panel title={file.fileName} note={present ? file.path : "This file is in quarantine."}>
          <div className="flex flex-wrap items-center gap-2">
            {present && <Button variant="danger" onClick={() => void isolate(file.path, file.sha256)}>Quarantine</Button>}
            {present && <Button onClick={() => setTarget(targetOf(file))}>Replace with trusted copy</Button>}
            <Button onClick={() => void exportSources(null, true)}>Download source as ZIP</Button>
            <Button onClick={() => void exportSources(null)}>Export source to folder</Button>
            <Button onClick={() => useUi.getState().set({ view: "reports" })}>Create report</Button>
          </div>
          <p className="mt-3 max-w-[78ch] text-xs text-dim">UNRAT does not cut classes out of a compiled mod or client. The remaining code usually still refers to them, so the result breaks, and the file would no longer match any published hash. Replacing the whole file is the reliable option.</p>
        </Panel>
      )}
      {inv && <SourceProject inv={inv} />}
      {target && <ReplaceForm target={target} onClose={() => setTarget(null)} onDone={(s) => (setState(s), setTarget(null), scan && void run(scan.folder))} />}
      <Panel title="Mods folder" note={scan ? scan.folder : "Finds duplicates, files you quarantined before and files that need review. Nothing moves until you choose it."}
        aside={<>{folder && !scan && <Button onClick={() => void run(folder)}>Scan default folder</Button>}{scan && <Button onClick={() => void run(scan.folder)}>Scan again</Button>}<Button onClick={() => void choose()}>Choose folder</Button></>}>
        {!scan ? <p className="text-xs text-dim">{folder ? <>Default folder: <span className="font-mono text-2xs">{folder}</span></> : "The default Minecraft launcher folder was not found. Choose the folder your launcher uses."}</p> : !scan.files.length ? <p className="text-xs text-dim">No mod files in this folder.</p> : (
          <>
            <div className="mb-2 flex items-center justify-between text-xs text-dim"><span>{plural(scan.files.length, "file")}, {scan.files.filter(needsAttention).length} to review{scan.files.length < scan.total && <span className="text-warning">. Stopped early: {scan.total - scan.files.length} not scanned.</span>}</span>
              <label className="flex items-center gap-2"><input type="checkbox" checked={onlyAttention} onChange={(e) => setOnlyAttention(e.target.checked)} />Only files to review and duplicates</label></div>
            <ul className="divide-y divide-line">
              {files.map((f) => {
                const m = f.result?.metadata.mods[0];
                const same = [["Identical to", f.sameContent], ["Same mod ID as", f.sameMod]] as const;
                return (
                  <li key={f.path} className="flex items-center gap-4 py-2 text-xs">
                    <div className="min-w-0 flex-[1.6]">
                      <p className="truncate text-sm" title={f.path}>{f.name}</p>
                      <p className="truncate text-dim">{m?.name && `${m.name} ${m.version ?? ""}, `}{loaderNames(f.result?.metadata.loaders)}{f.result?.metadata.loaders.length ? ", " : ""}{bytes(f.size)}</p>
                      {f.previouslyQuarantined && <p className="text-critical">You quarantined this exact file before.</p>}
                      {same.map(([label, paths]) => paths.length > 0 && <p key={label} className="truncate text-warning" title={paths.map(fileName).join("\n")}>{label} {paths.map(fileName).join(", ")}</p>)}
                      {f.result?.complete === false && <p className="text-warning">Incomplete results</p>}
                    </div>
                    <div className="min-w-0 flex-1">{f.error ? <span className="text-critical">{f.error}</span> : f.result && <><PriorityText priority={f.result.priority} />{f.result.priority !== "low" && <SeverityCounts counts={f.result.severities} />}</>}</div>
                    <Button onClick={() => void openPath(f.path)}>Investigate</Button>
                    {f.sha256 && f.result && <Button variant="ghost" onClick={() => (setTarget(targetOf({ ...f.result!, path: f.path })), document.querySelector("main")?.scrollTo?.(0, 0))}>Replace</Button>}
                    {f.sha256 && <Button variant="danger" onClick={() => void isolate(f.path, f.sha256!)}>Quarantine</Button>}
                  </li>
                );
              })}
            </ul>
          </>
        )}
      </Panel>
      <Panel title="Quarantine" note="Held files are stored scrambled, so the game and Windows cannot load them.">
        {!held.length ? <p className="text-xs text-dim">Quarantine is empty.</p> : (
          <ul className="divide-y divide-line">
            {held.map((i) => (
              <li key={i.id} className="flex items-center gap-4 py-2 text-xs">
                <div className="min-w-0 flex-1"><p className="truncate text-sm">{fileName(i.originalPath)}</p><p className="truncate text-dim" title={i.originalPath}>{i.originalPath}</p><p className="text-dim">{date(i.created)}, {bytes(i.size)}{i.reason && `. ${i.reason}`}</p></div>
                <Button onClick={() => void restore(i).then((s) => s && setState(s))}>Restore</Button>
              </li>
            ))}
          </ul>
        )}
      </Panel>
      <Panel title="Record of changes">
        {!state.operations.length ? <p className="text-xs text-dim">No files have been changed.</p> : (
          <ul className="divide-y divide-line">
            {state.operations.map((o) => (
              <li key={o.id} className="flex items-center gap-4 py-2 text-xs">
                <span className="w-32 shrink-0">{KIND[o.kind]}</span>
                <span className="min-w-0 flex-1"><span className="block truncate" title={o.details.path}>{o.details.path}</span>{o.details.basis && <span className="block truncate text-dim">{o.details.basis}{o.details.publisherHashVerified && ". Published hash verified."}</span>}</span>
                <span className="shrink-0 text-dim">{date(o.created)}</span>
                {o.kind === "replace" && o.status === "done" && <Button variant="ghost" onClick={() => void rollback(o.id, o.details.path ?? "file").then((s) => s && setState(s))}>Undo</Button>}
              </li>
            ))}
          </ul>
        )}
      </Panel>
    </Page>
  );
}
