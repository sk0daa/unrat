import { useEffect, useState } from "react";
import { Button, Empty, Facts, Section } from "@/components/common/controls";
import { SeverityLabel, SeverityMark } from "@/components/common/Severity";
import { ClassIcon } from "@/components/explorer/ClassIcon";
import { REVIEW_LABEL } from "@/components/findings/FindingsTable";
import { cx } from "@/lib/cx";
import { bytes, dots, errorOf, javaVersion, packageName, plural, signature, simpleName } from "@/lib/format";
import { editNote } from "@/services/actions";
import { loadClass } from "@/services/content";
import { type Investigation, useWorkspace } from "@/stores/workspace";
import type { ClassDetail, Finding, ReviewState } from "@/types";

/** Turns a descriptor such as "Lcom/example/Name;" into a class name. */
const typeName = (d: string) => dots(d.replace(/^L|;$/g, ""));
const link = "max-w-full truncate text-left hover:text-text hover:underline underline-offset-2";

function ClassLink({ inv, name, id }: { inv: Investigation; name: string; id?: string }) {
  const row = id ? inv.classes.get(id) : inv.byName.get(name);
  if (!row) return <span className="block truncate text-muted" title={dots(name)}>{dots(name)}</span>;
  return <button type="button" title={dots(name)} className={cx("block", link)} onClick={() => useWorkspace.getState().openClass(row.id)}>{dots(name)}</button>;
}

function NoteSection({ inv, target, label }: { inv: Investigation; target: string; label: string }) {
  const note = inv.annotations.notes.find((n) => n.target === target);
  return (
    <Section title="Note" aside={<Button variant="ghost" className="h-5 px-1.5" onClick={() => void editNote(target, label)}>{note ? "Edit" : "Add"}</Button>}>
      {note ? <p className="selectable whitespace-pre-wrap text-xs">{note.body}</p> : <p className="text-xs text-muted">No note.</p>}
    </Section>
  );
}

function FindingList({ findings }: { findings: Finding[] }) {
  if (!findings.length) return null;
  return (
    <Section title="Findings">
      <ul className="flex flex-col gap-1">
        {findings.map((f) => (
          <li key={f.id}>
            <button type="button" className="flex w-full items-start gap-2 text-left text-xs hover:underline underline-offset-2" onClick={() => useWorkspace.getState().openFinding(f)}>
              <SeverityMark severity={f.severity} className="mt-1" />{f.title}
            </button>
          </li>
        ))}
      </ul>
    </Section>
  );
}

function ClassPanel({ inv, id }: { inv: Investigation; id: string }) {
  const [detail, setDetail] = useState<ClassDetail | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const [all, setAll] = useState(false);
  const session = inv.summary.sha256;
  useEffect(() => {
    let live = true;
    setDetail(null);
    setFailure(null);
    setAll(false);
    loadClass(session, id).then((d) => live && setDetail(d), (e) => live && setFailure(errorOf(e).message));
    return () => {
      live = false;
    };
  }, [session, id]);
  const row = inv.classes.get(id)!;
  const { openClass, findReferences, showGraph } = useWorkspace.getState();
  const findings = inv.summary.findings.filter((f) => f.classId === id || f.related.includes(id));
  const status = { ok: "Fully read", partial: "Partly read", failed: "Could not be read" }[row.status];
  const links = (items: ClassDetail["references"]) => (all ? items : items.slice(0, 12));
  return (
    <>
      <header className="border-b border-line px-3 py-3">
        <div className="flex items-center gap-2 text-sm"><ClassIcon kind={row.kind} /><span className="selectable truncate font-medium">{simpleName(row.name)}</span></div>
        <p className="selectable mt-1 break-all font-mono text-2xs text-dim">{dots(packageName(row.name)) || "Default package"}</p>
      </header>
      {failure && <p className="p-3 text-xs text-critical">{failure}</p>}
      {detail && (
        <>
          <Section title="Class">
            <Facts rows={[
              ["Kind", detail.kind], ["Modifiers", detail.access], ["Class version", detail.language === "java" && javaVersion(detail.major)], ["Source file", detail.sourceFile], ["Size", bytes(detail.size)],
              ["Extends", detail.superName && <ClassLink inv={inv} name={detail.superName} />],
              ["Implements", detail.interfaces.length > 0 && detail.interfaces.map((i) => <ClassLink key={i} inv={inv} name={i} />)],
              ["Annotations", detail.annotations.length > 0 && detail.annotations.map((a) => <span key={a} className="block truncate" title={typeName(a)}>{simpleName(typeName(a).replaceAll(".", "/"))}</span>)],
              ["Status", <span key="s" className={row.status === "ok" ? "" : "text-warning"}>{status}{detail.error && `. ${detail.error}`}</span>],
              ["Archive", row.archive],
            ]} />
          </Section>
          <FindingList findings={findings} />
          <Section title={`Methods (${detail.methods.length})`}>
            <ul className="max-h-64 overflow-auto font-mono text-2xs">
              {detail.methods.map((m) => (
                <li key={m.name + m.desc}>
                  <button type="button" title={`${m.access} ${m.name}${signature(m.desc)}`} className={cx("block w-full py-0.5 text-dim", link)} onClick={() => openClass(id, { target: { owner: row.name, member: m.name, desc: m.desc } })}>
                    <span className="text-text">{m.name}</span>{signature(m.desc)}
                  </button>
                </li>
              ))}
            </ul>
          </Section>
          {detail.fields.length > 0 && (
            <Section title={`Fields (${detail.fields.length})`}>
              <ul className="max-h-48 overflow-auto font-mono text-2xs">
                {detail.fields.map((f) => (
                  <li key={f.name + f.desc}>
                    <button type="button" className={cx("block w-full py-0.5", link)} onClick={() => openClass(id, { target: { owner: row.name, member: f.name, desc: f.desc } })}>
                      {f.name} <span className="text-dim">{signature(`(${f.desc})`).slice(1, -1)}</span>
                    </button>
                  </li>
                ))}
              </ul>
            </Section>
          )}
          <Section title={`Used by (${detail.referencedBy.length})`} aside={<Button variant="ghost" className="h-5 px-1.5" onClick={() => void findReferences(row.name)}>Find uses</Button>}>
            <div className="flex flex-col gap-0.5 font-mono text-2xs text-dim">{links(detail.referencedBy).map((r) => <ClassLink key={r.name} inv={inv} name={r.name} id={r.id} />)}</div>
          </Section>
          <Section title={`Uses (${detail.references.length})`} aside={<Button variant="ghost" className="h-5 px-1.5" onClick={() => showGraph("neighbourhood", id)}>Show in graph</Button>}>
            <div className="flex flex-col gap-0.5 font-mono text-2xs text-dim">{links(detail.references).map((r) => <ClassLink key={r.name} inv={inv} name={r.name} id={r.id} />)}</div>
            {!all && Math.max(detail.references.length, detail.referencedBy.length) > 12 && <Button variant="ghost" className="mt-1 h-6 px-0" onClick={() => setAll(true)}>Show all</Button>}
          </Section>
          <NoteSection inv={inv} target={id} label={dots(row.name)} />
          <Section title="SHA-256"><p className="selectable break-all font-mono text-2xs text-dim">{detail.sha256}</p></Section>
        </>
      )}
    </>
  );
}

function ResourcePanel({ inv, id }: { inv: Investigation; id: string }) {
  const r = inv.summary.resources.find((x) => x.id === id);
  if (!r) return <Empty title="Resource not found" />;
  const findings = inv.summary.findings.filter((f) => f.evidence.some((e) => e.targetId === id));
  return (
    <>
      <header className="border-b border-line px-3 py-3">
        <p className="truncate text-sm font-medium">{simpleName(r.path)}</p>
        <p className="selectable mt-1 break-all font-mono text-2xs text-dim">{r.path}</p>
      </header>
      <Section title="Resource">
        <Facts rows={[
          ["Content", r.kind], ["Extension", r.extension], ["Size", bytes(r.size)], ["Compressed", bytes(r.compressed)], ["Entropy", r.entropy > 0 && `${r.entropy.toFixed(2)} of 8 bits per byte`], ["Archive", r.archive],
          ["Type check", r.mismatch && <span className="text-warning">Content does not match the extension</span>],
        ]} />
      </Section>
      <FindingList findings={findings} />
      <NoteSection inv={inv} target={id} label={simpleName(r.path)} />
    </>
  );
}

function FindingPanel({ inv, finding }: { inv: Investigation; finding: Finding }) {
  const saved = inv.annotations.reviews.find((r) => r.finding === finding.id);
  const [note, setNote] = useState(saved?.note ?? "");
  useEffect(() => setNote(saved?.note ?? ""), [finding.id, saved?.note]);
  const { review, openFinding } = useWorkspace.getState();
  const state = saved?.state ?? "unreviewed";
  return (
    <>
      <header className="border-b border-line px-3 py-3 text-xs text-dim">
        <div className="flex items-center gap-2"><SeverityLabel severity={finding.severity} /><span>{finding.confidence.toLowerCase()} confidence</span></div>
        <h2 className="selectable mt-1.5 text-sm leading-snug text-text">{finding.title}</h2>
        {finding.className && <p className="mt-1 font-mono text-2xs"><ClassLink inv={inv} name={finding.className} id={finding.classId} /></p>}
      </header>
      <Section title="Evidence">
        <ul className="flex flex-col gap-1">
          {finding.evidence.map((e, i) => (
            <li key={i}>
              <button type="button" disabled={!e.targetId} onClick={() => openFinding(finding, e)} className="w-full rounded-sm border border-line bg-editor px-2 py-1.5 text-left !opacity-100 enabled:hover:border-line-strong">
                <span className="block break-words font-mono text-2xs">{e.text}</span>
                {(e.className || e.method) && (
                  <span className="mt-0.5 block truncate text-2xs text-dim">
                    {e.className && simpleName(e.className)}{e.method && `.${e.method}`}{e.offset !== undefined && `, offset ${e.offset}`}
                  </span>
                )}
              </button>
            </li>
          ))}
        </ul>
      </Section>
      <Section title="Why it matters"><p className="selectable text-xs leading-relaxed">{finding.explanation}</p></Section>
      <Section title="Legitimate uses"><p className="selectable text-xs leading-relaxed">{finding.legitimate}</p></Section>
      <Section title="What to check"><p className="selectable text-xs leading-relaxed">{finding.action}</p></Section>
      {finding.context.length > 0 && <Section title="Context"><ul className="flex flex-col gap-1 text-xs">{finding.context.map((c) => <li key={c} className="selectable">{c}</li>)}</ul></Section>}
      {finding.related.length > 0 && (
        <Section title="Related classes">
          <div className="flex flex-col gap-0.5 font-mono text-2xs text-dim">{finding.related.map((id) => <ClassLink key={id} inv={inv} id={id} name={inv.classes.get(id)?.name ?? id} />)}</div>
        </Section>
      )}
      <Section title="Review">
        <div className="flex flex-col gap-2">
          <select className="field" aria-label="Review state" value={state} onChange={(e) => void review(finding.id, e.target.value as ReviewState, note)}>
            {Object.entries(REVIEW_LABEL).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
          <textarea className="field" rows={3} placeholder="Your reasoning" aria-label="Review note" value={note} onChange={(e) => setNote(e.target.value)} onBlur={() => note !== (saved?.note ?? "") && void review(finding.id, state, note)} />
        </div>
      </Section>
    </>
  );
}

export function Inspector({ inv }: { inv: Investigation }) {
  const s = inv.selection;
  const finding = s?.type === "finding" ? inv.summary.findings.find((f) => f.id === s.id) : undefined;
  return (
    <aside aria-label="Inspector" className="h-full overflow-y-auto overflow-x-hidden bg-side">
      {s?.type === "class" && inv.classes.has(s.id) ? <ClassPanel inv={inv} id={s.id} />
        : s?.type === "resource" ? <ResourcePanel inv={inv} id={s.id} />
          : finding ? <FindingPanel inv={inv} finding={finding} />
            : <Empty title="Nothing selected">Select a class, resource or finding to see its details. {inv.summary.findings.length ? plural(inv.summary.findings.length, "finding") : "No findings"} in this file.</Empty>}
    </aside>
  );
}
