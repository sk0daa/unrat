import * as monaco from "monaco-editor/editor/editor.api";
import EditorWorker from "monaco-editor/editor/editor.worker?worker";
import "monaco-editor/features/bracketMatching/register";
import "monaco-editor/features/caretOperations/register";
import "monaco-editor/features/clipboard/register";
import "monaco-editor/features/codeEditor/register";
import "monaco-editor/features/codicon/register";
import "monaco-editor/features/contextmenu/register";
import "monaco-editor/features/cursorUndo/register";
import "monaco-editor/features/diffEditor/register";
import "monaco-editor/features/find/register";
import "monaco-editor/features/folding/register";
import "monaco-editor/features/hover/register";
import "monaco-editor/features/longLinesHelper/register";
import "monaco-editor/features/smartSelect/register";
import "monaco-editor/features/stickyScroll/register";
import "monaco-editor/features/unicodeHighlighter/register";
import "monaco-editor/features/wordHighlighter/register";
import "monaco-editor/features/wordOperations/register";
import "monaco-editor/languages/definitions/bat/register";
import "monaco-editor/languages/definitions/csharp/register";
import "monaco-editor/languages/definitions/ini/register";
import "monaco-editor/languages/definitions/java/register";
import "monaco-editor/languages/definitions/javascript/register";
import "monaco-editor/languages/definitions/lua/register";
import "monaco-editor/languages/definitions/powershell/register";
import "monaco-editor/languages/definitions/python/register";
import "monaco-editor/languages/definitions/xml/register";

self.MonacoEnvironment = { getWorker: () => new EditorWorker() };

monaco.languages.register({ id: "jvm" });
monaco.languages.setMonarchTokensProvider("jvm", {
  defaultToken: "",
  tokenizer: {
    root: [
      [/^\s*\/\/.*$/, "comment"],
      [/"(?:[^"\\]|\\.)*"?/, "string"],
      [/^\s*\d+(?=[:\s])/, "number"],
      [/\bL\d+\b/, "type"],
      [/\b(?:public|private|protected|static|final|abstract|synchronized|native|synthetic|bridge|volatile|transient|class|interface|enum|record|extends|implements|try|catch|throws|varargs|strict|module|deprecated)\b/, "keyword"],
      [/\b(?:invoke\w+|get(?:static|field)|put(?:static|field)|new|checkcast|instanceof|(?:multi)?a?newarray)\b/, "type.identifier"],
      [/-?\b\d+(?:\.\d+)?\b/, "number"],
    ],
  },
});
monaco.languages.register({ id: "json" });
monaco.languages.setMonarchTokensProvider("json", {
  tokenizer: {
    root: [
      [/"(?:[^"\\]|\\.)*"(?=\s*:)/, "type.identifier"],
      [/"(?:[^"\\]|\\.)*"?/, "string"],
      [/\b(?:true|false|null)\b/, "keyword"],
      [/-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/, "number"],
      [/\/\/.*$/, "comment"],
      [/[{}[\]]/, "@brackets"],
    ],
  },
});
monaco.languages.setLanguageConfiguration("json", { brackets: [["{", "}"], ["[", "]"]] });

monaco.editor.defineTheme("unrat", {
  base: "vs-dark",
  inherit: true,
  rules: [
    { token: "", foreground: "d6d6dc" },
    { token: "comment", foreground: "6f6f7a", fontStyle: "italic" },
    { token: "keyword", foreground: "8ea2cc" },
    { token: "string", foreground: "9db89f" },
    { token: "number", foreground: "c9a987" },
    { token: "type", foreground: "c8c8d4" },
    { token: "type.identifier", foreground: "c8c8d4" },
    { token: "annotation", foreground: "b7a88d" },
    { token: "tag", foreground: "8ea2cc" },
    { token: "attribute.name", foreground: "c8c8d4" },
    { token: "attribute.value", foreground: "9db89f" },
    { token: "metatag", foreground: "8ea2cc" },
    { token: "key", foreground: "c8c8d4" },
  ],
  colors: {
    "editor.background": "#0C0C0F",
    "editor.foreground": "#D6D6DC",
    "editorGutter.background": "#0C0C0F",
    "editorLineNumber.foreground": "#4A4A53",
    "editorLineNumber.activeForeground": "#9999A3",
    "editor.lineHighlightBackground": "#131316",
    "editor.lineHighlightBorder": "#00000000",
    "editor.selectionBackground": "#33333C",
    "editor.inactiveSelectionBackground": "#26262C",
    "editor.wordHighlightBackground": "#26262C",
    "editor.wordHighlightStrongBackground": "#2D2D35",
    "editor.findMatchBackground": "#D9A45355",
    "editor.findMatchHighlightBackground": "#D9A45328",
    "editorIndentGuide.background1": "#1D1D21",
    "editorIndentGuide.activeBackground1": "#37373D",
    ...Object.fromEntries([1, 2, 3, 4, 5, 6].map((n) => [`editorBracketHighlight.foreground${n}`, "#9999A3"])),
    "editorBracketMatch.background": "#26262C",
    "editorBracketMatch.border": "#37373D",
    "editorWidget.background": "#19191D",
    "editorWidget.border": "#37373D",
    "editorHoverWidget.background": "#19191D",
    "editorHoverWidget.border": "#37373D",
    "editorStickyScroll.background": "#101013",
    "editorStickyScroll.border": "#252529",
    "editorStickyScrollHover.background": "#19191D",
    "editorOverviewRuler.border": "#00000000",
    "input.background": "#0C0C0F",
    "input.border": "#252529",
    "focusBorder": "#55555E",
    "menu.background": "#19191D",
    "menu.border": "#37373D",
    "menu.selectionBackground": "#252529",
    "scrollbar.shadow": "#00000000",
    "scrollbarSlider.background": "#2C2C3299",
    "scrollbarSlider.hoverBackground": "#37373DCC",
    "scrollbarSlider.activeBackground": "#45454D",
    "minimap.background": "#0C0C0F",
    "diffEditor.insertedTextBackground": "#64AD8933",
    "diffEditor.removedTextBackground": "#E05B6233",
    "diffEditor.insertedLineBackground": "#64AD891A",
    "diffEditor.removedLineBackground": "#E05B621A",
    "diffEditor.border": "#252529",
    "diffEditor.diagonalFill": "#1D1D21",
    "diffEditor.unchangedRegionBackground": "#131316",
  },
});

/** Options shared by every read-only editor. Links stay inert because their targets come from untrusted files. */
export const BASE_OPTIONS = {
  theme: "unrat",
  readOnly: true,
  domReadOnly: true,
  links: false,
  automaticLayout: true,
  fontFamily: '"JetBrains Mono Variable", Consolas, monospace',
  fontLigatures: false,
  scrollBeyondLastLine: false,
  renderWhitespace: "none",
  smoothScrolling: false,
  folding: true,
  showFoldingControls: "mouseover",
  guides: { indentation: true, bracketPairs: false },
  bracketPairColorization: { enabled: false },
  padding: { top: 8, bottom: 8 },
  glyphMargin: false,
  lineDecorationsWidth: 14,
  lineNumbersMinChars: 4,
  fixedOverflowWidgets: true,
  occurrencesHighlight: "singleFile",
  scrollbar: { verticalScrollbarSize: 10, horizontalScrollbarSize: 10, useShadows: false },
  overviewRulerBorder: false,
  unicodeHighlight: { nonBasicASCII: false, invisibleCharacters: true, ambiguousCharacters: true },
  quickSuggestions: false,
  contextmenu: true,
} satisfies monaco.editor.IStandaloneEditorConstructionOptions;

const MAX_MODELS = 40;

/** Reuses the model for a document, and drops old ones that no editor shows. */
export function documentModel(key: string, text: string, language: string): monaco.editor.ITextModel {
  const uri = monaco.Uri.from({ scheme: "unrat", path: `/${key}` });
  const known = monaco.editor.getModel(uri);
  if (known) return known;
  const models = monaco.editor.getModels();
  for (const m of models.slice(0, Math.max(0, models.length - MAX_MODELS))) if (!m.isAttachedToEditor()) m.dispose();
  return monaco.editor.createModel(text, language, uri);
}

const SCRIPTS: Record<string, string> = { java: "java", cs: "csharp", js: "javascript", mjs: "javascript", cjs: "javascript", py: "python", pyw: "python", lua: "lua", ps1: "powershell", psm1: "powershell", bat: "bat", cmd: "bat" };

export function languageOf(path: string, kind: string): string {
  if (/\.(json|json5|mcmeta|accesswidener\.json)$/i.test(path) || kind === "json") return "json";
  if (/\.(toml|properties|cfg|ini|conf|lang|mf)$/i.test(path) || kind === "manifest") return "ini";
  if (/\.(xml|html?|svg|fxml)$/i.test(path)) return "xml";
  const script = SCRIPTS[/\.(\w+)$/.exec(path.toLowerCase())?.[1] ?? ""];
  if (script) return script;
  return "plaintext";
}

void document.fonts?.ready.then(() => monaco.editor.remeasureFonts());

export { monaco };
