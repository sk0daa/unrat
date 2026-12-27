import { Copy, Download, RotateCw } from "lucide-react";
import { useState } from "react";
import { Button, Facts, IconButton, Segmented } from "@/components/common/controls";
import { SeverityMark } from "@/components/common/Severity";
import { Contents } from "@/features/analysis/Contents";
import { Block, ClassRef } from "@/features/analysis/parts";
import { FindingsTable } from "@/components/findings/FindingsTable";
import { cx } from "@/lib/cx";
import { bytes, javaVersion, loaderNames, number, PRIORITY_LABEL, SEVERITIES, SEVERITY_LABEL } from "@/lib/format";
import { copy, exportSources } from "@/services/actions";
import { useUi } from "@/stores/ui";
import { type Investigation, useWorkspace } from "@/stores/workspace";
import type { Metadata, Summary } from "@/types";

function DeclaredMetadata({ meta, inv }: { meta: Metadata; inv: Investigation }) {
  return (
    <>
      {meta.mods.map((m) => (
        <div key={`${m.file}-${m.id}`} className="mb-4 last:mb-0">
          <Facts rows={[
            ["Name", m.name], [m.loader === "android" ? "Package" : m.loader === "windows" ? "Internal name" : "Mod ID", m.id], ["Version", m.version], ["Type", loaderNames([m.loader])], ["Minecraft", m.minecraft], ["Environment", m.environment],
            ["Authors", m.authors.join(", ")], ["Licence", m.license], ["Description", m.description], ["Declared in", <code key="f" className="font-mono text-2xs">{m.file}</code>],
            ["Dependencies", m.dependencies.length > 0 && <ul className="columns-[220px]">{m.dependencies.map((d) => <li key={d.kind + d.id} className="truncate">{d.id} <span className="text-dim">{d.range}{d.kind !== "required" && ` (${d.kind})`}</span></li>)}</ul>],
            ["Bundles", m.nested.length > 0 && m.nested.map((n) => <span key={n} className="block truncate font-mono text-2xs">{n}</span>)],
          ]} />
        </div>
      ))}
      {!meta.mods.length && <p className="text-xs text-dim">No mod or app information was found. This can be a plain library, a client JAR, a folder of programs or a file with its information removed.</p>}
      {meta.entrypoints.length > 0 && (
        <div className="mt-4">
          <h4 className="label mb-1.5">Entrypoints</h4>
          {meta.entrypoints.map((e, i) => <div key={i} className="grid grid-cols-[140px_minmax(0,1fr)] gap-3 py-0.5 text-xs"><span className="truncate text-dim">{e.key}</span><ClassRef name={e.className} member={e.member} id={e.classId ?? inv.byName.get(e.className)?.id} /></div>)}
        </div>
      )}
      {meta.mixins.map((m) => {
        const names = [...m.common, ...m.client, ...m.server];
        return (
          <details key={m.file} className="mt-4">
            <summary className="label">Mixins in <span className="font-mono">{m.file}</span> ({names.length})</summary>
            <div className="mt-1.5 columns-[260px]">
              {names.map((n) => {
                const full = `${m.pkg ? `${m.pkg}.` : ""}${n}`.replaceAll(".", "/");
                return <div key={n} className="truncate py-px"><ClassRef name={full} id={inv.byName.get(full)?.id} /></div>;
              })}
            </div>
          </details>
        );
      })}
      {meta.access.map((a) => <p key={a.file} className="mt-3 text-xs"><span className="text-dim">{a.type}:</span> {number(a.entries)} entries in <span className="font-mono text-2xs">{a.file}</span></p>)}
    </>
  );
}

function Details({ inv }: { inv: Investigation }) {
  const s = inv.summary;
  const versions = Object.entries(s.observed.classVersions).sort((a, b) => b[1] - a[1]);
  const apis = Object.entries(s.observed.api).filter(([, n]) => n > 0).sort((a, b) => b[1] - a[1]);
  const manifest = Object.entries(s.metadata.manifest);
  // A program that was opened by itself is described above.
  const nested = s.nested.filter((n) => n.id !== s.resources[0]?.id || n.id !== s.fileName);
  return (
    <div className="h-full overflow-auto px-6 pb-8">
      <div className="max-w-[960px]">
        <Contents inv={inv} />
        <Block title="Declared by the file" note="The author of the file wrote these values. They are not proof of origin or trust."><DeclaredMetadata meta={s.metadata} inv={inv} /></Block>
        <Block title="Observed in the code" note="UNRAT read these from the compiled code, independently of what the file says about itself.">
          <Facts rows={[
            ["Class versions", versions.map(([v, n]) => `${javaVersion(Number(v))}: ${number(n)}`).join(", ")],
            ["Instructions", s.counts.instructions > 0 && number(s.counts.instructions)],
            ["API use", apis.length > 0 ? <ul className="columns-[240px]">{apis.map(([k, n]) => <li key={k} className="truncate">{k} <span className="tabular-nums text-dim">{number(n)}</span></li>)}</ul> : "No tracked calls"],
          ]} />
        </Block>
        {nested.length > 0 && (
          <Block title="Files inside that hold files or code">
            {nested.map((n) => (
              <div key={n.id} className="grid grid-cols-[minmax(0,1fr)_80px_110px_minmax(120px,auto)] gap-3 py-0.5 text-xs">
                <span className="truncate font-mono text-2xs" title={n.id}>{n.id}</span><span className="tabular-nums text-dim">{bytes(n.size)}</span><span className="tabular-nums text-dim">{number(n.classes)} classes</span>
                <span className={n.error || !n.declared ? "text-warning" : "text-dim"}>{n.error ?? (n.declared ? "Declared in metadata" : "Not declared")}</span>
              </div>
            ))}
          </Block>
        )}
        {manifest.length > 0 && <Block title="Manifest"><div className="font-mono text-2xs"><Facts rows={manifest} /></div></Block>}
        <Block title="File">
          <Facts rows={[["Path", s.path], ["Size", bytes(s.size)], ["SHA-256", <span key="h" className="break-all font-mono text-2xs">{s.sha256}</span>], ["Engine", s.engine], ["Analysis time", `${(s.durationMs / 1000).toFixed(2)} s`]]} />
        </Block>
      </div>
    </div>
  );
}

/** What was opened, in a few words. */
function kindOf(s: Summary): string {
  const names = loaderNames(s.metadata.loaders);
  const vr = s.game?.headset.length ? (s.game.engine ? "VR game" : "for VR headsets") : s.game?.engine ? `${s.game.engine} game` : "";
  if (names) return [names, vr].filter(Boolean).join(", ");
  if (s.programs.length) return vr || (s.programs.length === 1 && s.programs[0]!.type) || "Programs";
  return vr || "No mod loader detected";
}

const priorityColor: Record<Summary["priority"], string> = { urgent: "text-critical", high: "text-critical", moderate: "text-warning", low: "text-dim", unchecked: "text-warning" };

export function AnalysisView({ inv }: { inv: Investigation }) {
  const [tab, setTab] = useState<"findings" | "details">("findings");
  const s = inv.summary;
  const c = s.counts;
  const mod = s.metadata.mods[0];
  const incomplete = !s.complete || c.failed > 0 || c.partial > 0;
  const coverage = c.classes ? Math.floor((1000 * c.parsed) / c.classes) / 10 : null;
  const reanalyse = async () => {
    const ui = useUi.getState();
    if (!s.path) return;
    await useWorkspace.getState().openPath(s.path);
    ui.set({ view: "analysis" });
  };
  const stats: [string, string][] = [
    ["Classes", number(c.classes)], ["Methods", number(c.methods)], ["Resources", number(c.resources)], ["Nested files", number(c.nested)],
    ["Read in full", number(c.parsed)], ["Read in part", number(c.partial)], ["Unreadable", number(c.failed)], ["Class coverage", coverage === null ? "None" : `${coverage}%`],
  ];
  return (
    <div className="flex h-full min-h-0 flex-col bg-app">
      <header className="shrink-0 border-b border-line px-6 pt-4">
        <div className="flex items-start justify-between gap-x-6">
          <div className="min-w-0 flex-1">
            <h1 className="selectable truncate text-lg">{mod?.name ?? s.fileName}{mod?.version && <span className="ml-2 text-sm font-normal text-dim">{mod.version}</span>}</h1>
            <p className="mt-0.5 flex flex-wrap items-center gap-x-3 text-xs text-dim">
              {mod?.name && <span>{s.fileName}</span>}
              <span>{kindOf(s)}</span><span className="tabular-nums">{bytes(s.size)}</span>
              <span className="flex items-center font-mono text-2xs">{s.sha256.slice(0, 16)}…{s.sha256.slice(-8)}<IconButton label="Copy SHA-256" className="size-5" onClick={() => void copy(s.sha256, "SHA-256")}><Copy size={11} /></IconButton></span>
            </p>
          </div>
          <div className="flex shrink-0 items-start gap-5">
            {s.classes.some((x) => x.language !== "native") && <Button icon={<Download size={13} />} onClick={() => void exportSources(null, true)}>Download source</Button>}
            <div className="text-right">
            <p className={cx("text-sm font-medium", priorityColor[s.priority])}>{PRIORITY_LABEL[s.priority]}</p>
            <p className="text-xs text-dim">{s.priority === "unchecked" ? "The rules had nothing to read" : s.complete ? "Analysis complete" : s.cancelled ? "Incomplete: cancelled" : "Incomplete results"}</p>
            </div>
          </div>
        </div>
        <dl className="mt-3 flex flex-wrap gap-x-7 gap-y-1.5 text-xs">
          {stats.map(([k, v]) => <div key={k} className="flex gap-1.5"><dt className="text-dim">{k}</dt><dd className="m-0 tabular-nums">{v}</dd></div>)}
        </dl>
        {incomplete && (
          <div className="mt-3 flex items-center gap-3 rounded border border-warning/35 bg-warning/8 px-3 py-2 text-xs">
            <span className="flex-1">{s.complete ? "Some classes could not be read in full, so they may contain behaviour that is not listed." : "These results are partial. Content that was not read may contain behaviour that is not listed."}</span>
            <Button variant="ghost" className="h-6" onClick={() => useUi.getState().set({ bottomTab: "errors" })}>Show errors</Button>
            {!s.complete && <Button className="h-6" icon={<RotateCw size={12} />} onClick={() => void reanalyse()}>Analyse again</Button>}
          </div>
        )}
        <div className="mt-3 flex flex-wrap items-center gap-x-5 gap-y-2 pb-3">
          <Segmented<"findings" | "details"> label="Section" value={tab} onChange={setTab} options={[{ value: "findings", label: "Findings", count: s.findings.length }, { value: "details", label: "Contents" }]} />
          <ul className="flex flex-wrap gap-x-4 gap-y-1 text-xs" aria-label="Findings by severity">
            {SEVERITIES.map((v) => <li key={v} className={cx("flex items-center gap-1.5", !s.severities[v] && "text-muted")}><SeverityMark severity={v} />{SEVERITY_LABEL[v]} <span className="tabular-nums">{s.severities[v] ?? 0}</span></li>)}
          </ul>
        </div>
      </header>
      <div className="min-h-0 flex-1">{tab === "findings" ? <FindingsTable inv={inv} /> : <Details inv={inv} />}</div>
      <p className="shrink-0 border-t border-line px-6 py-1.5 text-2xs text-dim">Static analysis shows what the code can do, not what it did. A file without findings is not proven safe.</p>
    </div>
  );
}
