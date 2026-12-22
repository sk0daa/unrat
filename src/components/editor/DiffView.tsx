import { useEffect, useRef, useState } from "react";
import { loadBytecode, loadSource } from "@/services/content";
import { api } from "@/services/api";
import { BASE_OPTIONS, documentModel, languageOf, monaco } from "@/services/monaco";
import { useSettings } from "@/stores/settings";
import type { Investigation, Tab } from "@/stores/workspace";
import { errorOf } from "@/lib/format";

/** Reference on the left, inspected file on the right. */
export default function DiffView({ inv, tab }: { inv: Investigation; tab: Tab }) {
  const host = useRef<HTMLDivElement>(null);
  const editor = useRef<monaco.editor.IStandaloneDiffEditor | null>(null);
  const [message, setMessage] = useState<string | null>("Loading comparison");
  const fontSize = useSettings((s) => s.fontSize);
  const comparison = inv.comparison;
  const project = inv.project;
  const session = inv.summary.sha256;

  useEffect(() => {
    const e = monaco.editor.createDiffEditor(host.current!, {
      ...BASE_OPTIONS, fontSize, renderSideBySide: true, useInlineViewWhenSpaceIsLimited: true, renderSideBySideInlineBreakpoint: 560,
      minimap: { enabled: false }, hideUnchangedRegions: { enabled: true }, originalEditable: false, ignoreTrimWhitespace: true,
    });
    editor.current = e;
    return () => {
      e.setModel(null);
      e.dispose();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  useEffect(() => editor.current?.updateOptions({ fontSize }), [fontSize]);

  useEffect(() => {
    if (tab.kind !== "project") return;
    let live = true;
    setMessage("Loading comparison");
    Promise.all([api.projectSource(session, tab.ref), loadSource(session, tab.ref)]).then(
      ([a, b]) => {
        if (!live) return;
        if (!b.text) return setMessage(`Source could not be recovered. ${b.error ?? ""}`);
        editor.current?.setModel({ original: documentModel(`${session}/project/${project?.folder}/${tab.ref}`, a, "java"), modified: documentModel(`${session}/project-recovered/${tab.ref}`, b.text, "java") });
        setMessage(null);
      },
      (e) => live && setMessage(errorOf(e).message),
    );
    return () => {
      live = false;
    };
  }, [tab.kind, tab.ref, session, project]);

  useEffect(() => {
    if (tab.kind === "project") return;
    if (!comparison) {
      setMessage("Run the comparison again to view this difference.");
      return;
    }
    let live = true;
    setMessage("Loading comparison");
    const cls = comparison.classes.find((c) => c.name === tab.ref);
    const res = comparison.resources.find((r) => r.path === tab.ref);
    const side = async (session: string, id: string | undefined, bytecode: boolean): Promise<string> => {
      if (!id) return "";
      if (cls) {
        if (bytecode) return (await loadBytecode(session, id)).text;
        const s = await loadSource(session, id);
        if (!s.text) throw new Error(s.error);
        return s.text;
      }
      const r = await api.resource(session, id);
      return r.mode === "text" ? r.text : `Binary content, ${r.size.toLocaleString("en-US")} bytes. Open each file to inspect it.`;
    };
    const both = (bytecode: boolean) =>
      Promise.all([side(comparison.referenceSha, (cls ?? res)?.referenceId, bytecode), side(comparison.subjectSha, (cls ?? res)?.subjectId, bytecode)]);
    // Both sides fall back together, since source and bytecode cannot be compared with each other.
    const wanted = tab.mode === "bytecode";
    both(wanted).catch(() => both(true)).then(
      ([a, b]) => {
        if (!live) return;
        const language = cls ? (wanted ? "jvm" : "java") : languageOf(tab.ref, res ? "" : "text");
        const key = `diff/${tab.mode}/${tab.ref}`;
        editor.current?.setModel({
          original: documentModel(`${comparison.referenceSha}/${key}`, a, language),
          modified: documentModel(`${comparison.subjectSha}/${key}`, b, language),
        });
        setMessage(null);
      },
      (e) => live && setMessage(errorOf(e).message),
    );
    return () => {
      live = false;
    };
  }, [comparison, tab.kind, tab.ref, tab.mode]);

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="grid h-7 shrink-0 grid-cols-2 border-b border-line text-2xs text-dim">
        <span className="flex items-center truncate px-3">{tab.kind === "project" ? `Project: ${project?.matched.find((m) => m.classId === tab.ref)?.path ?? ""}` : `Reference: ${inv.reference?.fileName ?? ""}`}</span>
        <span className="flex items-center truncate border-l border-line px-3">{tab.kind === "project" ? "Reconstructed from" : "Inspected:"} {inv.summary.fileName}</span>
      </div>
      <div className="relative min-h-0 flex-1">
        <div ref={host} className="h-full" />
        {message && <div className="absolute inset-0 flex items-center justify-center bg-editor text-xs text-dim">{message}</div>}
      </div>
    </div>
  );
}
