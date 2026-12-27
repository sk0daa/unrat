import { useEffect, useRef, useState } from "react";
import { importedClass, locateInBytecode, locateInSource, type Location, tokenAt } from "@/lib/locate";
import { CODE, dots, signature, simpleName } from "@/lib/format";
import { loadBytecode, loadSource } from "@/services/content";
import { BASE_OPTIONS, documentModel, monaco } from "@/services/monaco";
import { useSettings } from "@/stores/settings";
import { useUi } from "@/stores/ui";
import { type Reveal, type Tab, useWorkspace } from "@/stores/workspace";
import type { Bytecode, Source, Token } from "@/types";

type Document = { key: string; text: string; source?: Source; bytecode?: Bytecode; notice?: string; language?: string };

async function load(session: string, tab: Tab): Promise<Document> {
  const code = async (notice?: string): Promise<Document> => {
    const bytecode = await loadBytecode(session, tab.ref);
    return { key: `${session}/${tab.ref}.jvm`, text: bytecode.text, bytecode, notice };
  };
  const language = useWorkspace.getState().open[session]?.classes.get(tab.ref)?.language ?? "java";
  if (tab.mode === "bytecode" || language === "native") return code();
  const source = await loadSource(session, tab.ref).catch((e): Source => ({ unit: tab.ref, error: e?.message ?? String(e), tokens: [] }));
  if (!source.text) return code(`Source could not be recovered (${source.error ?? "no output"}). Showing ${CODE[language].exact ?? "what is known"}.`);
  return { key: `${session}/${source.unit}.java`, text: source.text, source, language: language === "dotnet" || language === "il2cpp" ? "csharp" : "java", notice: source.error };
}

const lineOf = (d: Document, r: Reveal): Location | null => {
  if (r.line !== undefined) return { line: r.line, precision: "exact" };
  if (d.source) return locateInSource(d.source, r.target);
  return d.bytecode ? locateInBytecode(d.bytecode, r.target) : null;
};

interface Props {
  session: string;
  tab: Tab;
  group: number;
  reveal: Reveal | null;
  onMember(member: string | null): void;
  onNotice(notice: string | null, evidenceHidden: boolean): void;
}

export default function CodeView({ session, tab, group, reveal, onMember, onNotice }: Props) {
  const host = useRef<HTMLDivElement>(null);
  const editor = useRef<monaco.editor.IStandaloneCodeEditor | null>(null);
  const marks = useRef<monaco.editor.IEditorDecorationsCollection | null>(null);
  const doc = useRef<Document | null>(null);
  const views = useRef(new Map<string, monaco.editor.ICodeEditorViewState | null>());
  const applied = useRef(0);
  const [shown, setShown] = useState<string | null>(null);
  const [slow, setSlow] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const fontSize = useSettings((s) => s.fontSize);
  const [wide, setWide] = useState(false);
  const minimap = useSettings((s) => s.minimap) && wide;
  const callbacks = useRef({ onMember, onNotice });
  callbacks.current = { onMember, onNotice };

  useEffect(() => {
    const e = monaco.editor.create(host.current!, { ...BASE_OPTIONS, model: null, fontSize, minimap: { enabled: false } });
    editor.current = e;
    marks.current = e.createDecorationsCollection();
    const hint = e.createDecorationsCollection();

    const symbol = (position: monaco.IPosition | null): Token | null => {
      const d = doc.current;
      const model = e.getModel();
      if (!d?.source || !model || !position) return null;
      const known = tokenAt(d.source.tokens, model.getOffsetAt(position));
      if (known) return known;
      const word = model.getWordAtPosition(position);
      const name = word && importedClass(d.text, word.word);
      return name ? [model.getOffsetAt({ lineNumber: position.lineNumber, column: word.startColumn }), word.word.length, "c", 0, name, null, null] : null;
    };
    const define = (t: Token | null) => {
      if (!t) return;
      const ws = useWorkspace.getState();
      const inv = ws.open[session];
      const row = inv?.byName.get(t[4]);
      if (!row) {
        useUi.getState().toast(`${dots(t[4])} is not part of this archive.`);
        return;
      }
      ws.openClass(row.id, { mode: "java", target: t[2] === "c" ? { owner: t[4] } : { owner: t[4], member: t[5], desc: t[6] } });
    };
    const references = (t: Token | null) => {
      if (t) void useWorkspace.getState().findReferences(t[4], t[2] === "c" ? null : t[5], t[2] === "c" ? null : t[6]);
      else useUi.getState().toast("Place the cursor on a class, method or field first.");
    };
    e.addAction({
      id: "unrat.definition", label: "Open definition", keybindings: [monaco.KeyCode.F12], contextMenuGroupId: "navigation", contextMenuOrder: 1,
      run: () => define(symbol(e.getPosition())),
    });
    e.addAction({
      id: "unrat.references", label: "Find references", keybindings: [monaco.KeyMod.Shift | monaco.KeyCode.F12], contextMenuGroupId: "navigation", contextMenuOrder: 2,
      run: () => references(symbol(e.getPosition())),
    });
    const subs = [
      e.onDidLayoutChange((i) => setWide(i.width > 560)),
      e.onMouseDown((ev) => {
        if (ev.event.ctrlKey && ev.event.leftButton && ev.target.position) define(symbol(ev.target.position));
      }),
      e.onMouseMove((ev) => {
        const t = ev.event.ctrlKey ? symbol(ev.target.position) : null;
        const model = e.getModel();
        if (!t || !model) {
          if (hint.length) hint.clear();
          return;
        }
        hint.set([{ range: monaco.Range.fromPositions(model.getPositionAt(t[0]), model.getPositionAt(t[0] + t[1])), options: { inlineClassName: "link-token" } }]);
      }),
      e.onDidFocusEditorWidget(() => {
        const inv = useWorkspace.getState().open[session];
        if (inv && inv.focus !== group) useWorkspace.getState().patch({ focus: group }, session);
      }),
      e.onDidChangeCursorPosition((ev) => {
        const d = doc.current;
        const model = e.getModel();
        if (!d?.source || !model) return callbacks.current.onMember(null);
        const offset = model.getOffsetAt(ev.position);
        let found: Token | null = null;
        for (const t of d.source.tokens) {
          if (t[0] > offset) break;
          if (t[3] === 1) found = t;
        }
        callbacks.current.onMember(found && found[2] !== "c" ? `${simpleName(found[4])}.${found[5]}${found[2] === "m" && found[6] ? signature(found[6]) : ""}` : null);
      }),
    ];
    return () => {
      subs.forEach((s) => s.dispose());
      e.dispose();
    };
    // The editor is created once per group. Later effects update it.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => editor.current?.updateOptions({ fontSize, minimap: { enabled: minimap, renderCharacters: false, maxColumn: 90 } }), [fontSize, minimap]);

  useEffect(() => {
    let live = true;
    setFailure(null);
    const timer = setTimeout(() => live && setSlow(true), 150);
    load(session, tab).then(
      (d) => {
        if (!live) return;
        const e = editor.current!;
        if (doc.current && doc.current.key !== d.key) views.current.set(doc.current.key, e.saveViewState());
        const changed = doc.current?.key !== d.key;
        doc.current = d;
        if (changed) {
          e.setModel(documentModel(d.key, d.text, d.language ?? "jvm"));
          marks.current?.clear();
          e.restoreViewState(views.current.get(d.key) ?? null);
        }
        callbacks.current.onNotice(d.notice ?? null, false);
        setShown(`${d.key}|${tab.id}|${tab.mode}`);
        setSlow(false);
        clearTimeout(timer);
      },
      (err) => {
        if (!live) return;
        clearTimeout(timer);
        setSlow(false);
        setFailure(err?.message ?? String(err));
      },
    );
    return () => {
      live = false;
      clearTimeout(timer);
      setSlow(false);
    };
  }, [session, tab.ref, tab.mode, tab.id]);

  useEffect(() => {
    const d = doc.current;
    const e = editor.current;
    if (!d || !e || !shown?.endsWith(`|${tab.id}|${tab.mode}`) || !reveal || reveal.tab !== tab.id || reveal.group !== group) return;
    const key = reveal.serial + (tab.mode === "java" ? 0 : 0.5);
    if (applied.current === key) return;
    applied.current = key;
    const at = lineOf(d, reveal);
    const evidence = !!reveal.finding;
    if (!at) {
      marks.current?.clear();
      callbacks.current.onNotice(evidence ? "This evidence could not be matched to recovered source." : (d.notice ?? null), evidence && tab.mode === "java");
      return;
    }
    const strong = evidence && at.precision === "exact";
    marks.current?.set([{
      range: new monaco.Range(at.line, 1, at.line, 1),
      options: {
        isWholeLine: true, className: strong ? "evidence-line" : "context-line", linesDecorationsClassName: strong ? "evidence-bar" : "context-bar",
        overviewRuler: { color: strong ? "#D9A453" : "#55555E", position: monaco.editor.OverviewRulerLane.Full },
      },
    }]);
    e.setPosition({ lineNumber: at.line, column: 1 });
    e.revealLineInCenter(at.line, monaco.editor.ScrollType.Immediate);
    e.focus();
    if (evidence && !strong && reveal.target.member && d.source)
      callbacks.current.onNotice("The evidence is in the marked method. Its exact line cannot be mapped to recovered source.", true);
  }, [shown, reveal, tab.id, tab.mode, group]);

  return (
    <div className="relative h-full min-h-0">
      <div ref={host} className="h-full" />
      {(slow || failure) && (
        <div className="absolute inset-0 flex items-center justify-center bg-editor text-xs text-dim">
          {failure ?? (tab.mode === "java" ? "Recovering source" : "Reading code")}
        </div>
      )}
    </div>
  );
}
