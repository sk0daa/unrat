import type { ReactNode } from "react";
import { Block, ClassRef } from "@/features/analysis/parts";
import { Facts } from "@/components/common/controls";
import { cx } from "@/lib/cx";
import { bytes, number, plural } from "@/lib/format";
import type { Investigation } from "@/stores/workspace";
import type { AndroidApp, FileSignature, Game, Program } from "@/types";

const ANDROID: Record<number, string> = { 21: "5", 22: "5.1", 23: "6", 24: "7", 25: "7.1", 26: "8", 27: "8.1", 28: "9", 29: "10", 30: "11", 31: "12", 32: "12L", 33: "13", 34: "14", 35: "15", 36: "16" };
const android = (sdk?: number) => (sdk ? (ANDROID[sdk] ? `Android ${ANDROID[sdk]}` : `Android API ${sdk}`) : null);

const SIGNED: Record<string, string> = { valid: "Unchanged since it was signed", broken: "Does not match the content", missing: "Not signed", unchecked: "Not checked" };

function signatureRows(s?: FileSignature): [string, ReactNode][] {
  if (!s) return [];
  return [
    ["Signature", <span key="s" className={cx((s.state === "broken" || s.debug) && "text-warning")}>{SIGNED[s.state] ?? s.state}{s.debug && ", with a public test key"}{s.selfMade && ", with a certificate the signer made themselves"}</span>],
    ["Signed by", s.signer],
    ["Vouched for by", s.issuer],
    ["Certificate", s.fingerprint && <span className="break-all font-mono text-2xs">{s.fingerprint}</span>],
    ["", <span key="d" className="text-dim">{s.detail}</span>],
  ];
}

const capital = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

function More({ title, count, children }: { title: string; count: number; children: ReactNode }) {
  if (!count) return null;
  return <details className="mt-3"><summary className="label">{title} ({number(count)})</summary><div className="mt-1.5">{children}</div></details>;
}

const names = (list: string[]) => <ul className="columns-[260px] font-mono text-2xs">{list.map((x, i) => <li key={i} className="truncate py-px" title={x}>{x}</li>)}</ul>;

const LEVELS: [AndroidApp["permissions"][number]["level"], string][] = [["sensitive", "Sensitive"], ["notable", "Worth a look"], ["other", "Made up by apps or devices"], ["ordinary", "Ordinary"]];

function App({ app, inv }: { app: AndroidApp; inv: Investigation }) {
  const starts = app.components.filter((c) => c.starts && c.enabled);
  const find = (name: string) => {
    const path = name.replaceAll(".", "/");
    return inv.byName.get(path)?.id;
  };
  return (
    <>
      <Block title={app.archive ? `Android app in ${app.archive}` : app.split ? `Part of an Android app: ${app.split}` : "Android app"}>
        <Facts rows={[
          ["Name", app.label], ["Package", app.packageName && <code className="font-mono text-2xs">{app.packageName}</code>], ["Version", app.version], ["Needs", android(app.minSdk) && `${android(app.minSdk)} or newer`],
          ["Made for", android(app.targetSdk)], ["Runs first", app.application && <ClassRef name={app.application.replaceAll(".", "/")} id={find(app.application)} />],
          ...signatureRows(app.signature),
        ]} />
        {app.split && <p className="mt-2 max-w-[75ch] text-xs text-dim">The app was split into several packages. Put all of them into one ZIP file and open that to see it as a whole.</p>}
        <More title="Activities, services and other parts" count={app.components.length}>
          {app.components.map((c, i) => <div key={i} className="grid grid-cols-[90px_minmax(0,1fr)_auto] gap-3 py-0.5 text-xs"><span className="text-dim">{c.type}</span><ClassRef name={c.name.replaceAll(".", "/")} id={find(c.name)} /><span className="text-dim">{c.exported && "Open to other apps"}</span></div>)}
        </More>
        <More title="Device features" count={app.features.length}>{names(app.features)}</More>
        <More title="Settings in the manifest" count={Object.keys(app.meta).length}><div className="font-mono text-2xs"><Facts rows={Object.entries(app.meta)} /></div></More>
      </Block>
      {!app.split && (
        <Block title="What it asks for" note="Android asks before it grants most sensitive permissions. The app receives ordinary ones without asking.">
          {!app.permissions.length && <p className="text-xs text-dim">No permissions.</p>}
          {LEVELS.map(([level, title]) => {
            const list = app.permissions.filter((p) => p.level === level);
            return !!list.length && (
              <div key={level} className="mt-3 first:mt-0">
                <h4 className={cx("label mb-1", level === "sensitive" && "text-warning")}>{title}</h4>
                {list.map((p) => <div key={p.name} className="grid grid-cols-[minmax(0,1fr)_minmax(0,1fr)] gap-3 py-0.5 text-xs"><span>{p.title}</span><span className="truncate font-mono text-2xs text-dim" title={p.name}>{p.name}</span></div>)}
              </div>
            );
          })}
        </Block>
      )}
      {starts.length > 0 && (
        <Block title="Starts by itself" note="Android runs these parts without you opening the app.">
          {starts.map((c, i) => <div key={i} className="grid grid-cols-[220px_minmax(0,1fr)] gap-3 py-0.5 text-xs"><span>{c.starts}</span><ClassRef name={c.name.replaceAll(".", "/")} id={find(c.name)} /></div>)}
        </Block>
      )}
    </>
  );
}

const BACKEND: Record<string, string> = { Mono: "C# that can be read here", IL2CPP: "C# compiled to machine code. Names and texts can be read, but not what the functions do" };

function GameBlock({ game }: { game: Game }) {
  return (
    <Block title={game.headset.length ? (game.engine ? "VR game" : "Made for VR") : "Game"}>
      <Facts rows={[
        ["Engine", game.engine && `${game.engine}${game.version ? ` ${game.version}` : ""}`], ["Game code", game.backend && (BACKEND[game.backend] ?? game.backend)], ["VR", game.headset.join(", ")],
        ["Names read", game.classes > 0 && `${plural(game.classes, "class", "classes")}, ${plural(game.functions, "function")}, ${plural(game.texts, "text")}`],
        ["Left out", game.libraryTypes > 0 && `${plural(game.libraryTypes, "class", "classes")} that come with Unity and .NET`],
        ["Mod loaders", game.loaders.length > 0 && <span className="text-warning">{game.loaders.join(", ")}</span>],
      ]} />
      {game.notes.map((n) => <p key={n} className="mt-2 max-w-[75ch] text-xs text-dim">{n}.</p>)}
      <More title="Parts of the game code" count={game.assemblies.length}>{names(game.assemblies)}</More>
    </Block>
  );
}

function ProgramFacts({ p }: { p: Program }) {
  return (
    <>
      <Facts rows={[
        ["Type", capital(p.type)], ["Made for", p.architecture], ["Known as", p.component && `${p.component} (going by the file name)`], ["Product", p.version.ProductName], ["Description", p.version.FileDescription], ["Company", p.version.CompanyName && `${p.version.CompanyName} (claimed, not proven)`],
        ["Version", p.version.FileVersion], ["Built with", p.built.join(", ")], [".NET", p.runtime], ["Packed", p.packed && <span className="text-warning">{p.packed}. Most of the code only appears while it runs, so it was not inspected</span>],
        ["Rights", p.administrator && <span className="text-warning">Asks for administrator rights when it starts</span>], ["Starts early", p.early && "Code runs before the normal start of the program"], ["Attached data", p.attached > 0 && bytes(p.attached)],
        ...signatureRows(p.signature),
      ]} />
      {p.notes.map((n) => <p key={n} className="mt-2 max-w-[75ch] text-xs text-dim">{n}.</p>)}
      <More title="Functions used from Windows and other libraries" count={p.imports}>
        {p.libraries.map((l) => <details key={l.name} className="py-0.5"><summary className="text-xs"><span className="font-mono text-2xs">{l.name}</span>{l.functions > 0 && <span className="text-dim"> {number(l.functions)}</span>}</summary><div className="py-1 pl-4">{names(l.names)}</div></details>)}
      </More>
      <More title="Offered to other programs" count={p.exports}>{names(p.exported)}</More>
      <More title=".NET libraries it uses" count={p.references.length}>{names(p.references)}</More>
      <More title="Sections" count={p.sections.length}>
        {p.sections.map((s, i) => <div key={i} className="grid grid-cols-[140px_90px_minmax(0,1fr)] gap-3 py-0.5 text-xs"><span className="truncate font-mono text-2xs">{s.name}</span><span className="tabular-nums text-dim">{bytes(s.size)}</span><span className="text-dim">Entropy {s.entropy.toFixed(2)} of 8{s.executable && ", holds code"}</span></div>)}
      </More>
    </>
  );
}

function Programs({ programs, root }: { programs: Program[]; root: string }) {
  const own = programs.find((p) => p.id === root);
  const rest = programs.filter((p) => p !== own);
  return (
    <>
      {own && <Block title={own.format === "windows" ? "Windows program" : "Native library"}><ProgramFacts p={own} /></Block>}
      {rest.length > 0 && (
        <Block title={own ? "Programs inside" : "Programs and compiled libraries"} note="Names of known components can be forged.">
          {rest.slice(0, 300).map((p) => (
            <details key={p.id} className="border-b border-line py-1 last:border-b-0">
              <summary className="text-xs"><span className="inline-grid w-[calc(100%-20px)] grid-cols-[minmax(0,1fr)_170px_180px] gap-3 align-top"><span className="truncate font-mono text-2xs" title={p.id}>{p.id}</span><span className="truncate text-dim">{capital(p.type)}</span><span className={cx("truncate", p.packed || p.signature?.state === "broken" ? "text-warning" : "text-dim")}>{p.packed ? `Packed with ${p.packed}` : p.signature?.state === "broken" ? "Broken signature" : (p.component ?? p.signature?.signer ?? "")}</span></span></summary>
              <div className="py-2 pl-4"><ProgramFacts p={p} /></div>
            </details>
          ))}
          {rest.length > 300 && <p className="mt-2 text-xs text-dim">{number(rest.length - 300)} more are in the explorer.</p>}
        </Block>
      )}
    </>
  );
}

export function Contents({ inv }: { inv: Investigation }) {
  const { apps, game, programs, resources } = inv.summary;
  return (
    <>
      {game && <GameBlock game={game} />}
      {apps.map((a) => <App key={a.archive} app={a} inv={inv} />)}
      {programs.length > 0 && <Programs programs={programs} root={resources[0]?.id ?? ""} />}
    </>
  );
}
