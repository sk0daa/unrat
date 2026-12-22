import { useEffect, useState } from "react";
import { Button, Checkbox } from "@/components/common/controls";
import { Panel } from "@/components/common/Page";
import { bytes, fileName, loaderNames, plural } from "@/lib/format";
import { api } from "@/services/api";
import { useUi } from "@/stores/ui";
import type { RecoveryState, Summary } from "@/types";

export interface ReplaceTarget {
  path: string;
  sha256: string;
  size: number;
  mod?: string;
  modId?: string;
  version?: string;
  loaders: string[];
}

export const targetOf = (s: { path: string; sha256: string; size: number; metadata: Summary["metadata"] }): ReplaceTarget => {
  const m = s.metadata.mods[0];
  return { path: s.path, sha256: s.sha256, size: s.size, mod: m?.name, modId: m?.id, version: m?.version, loaders: s.metadata.loaders };
};

export function ReplaceForm({ target, onDone, onClose }: { target: ReplaceTarget; onDone(state: RecoveryState): void; onClose(): void }) {
  const [trusted, setTrusted] = useState<Summary | null>(null);
  const [basis, setBasis] = useState("");
  const [published, setPublished] = useState("");
  const [sure, setSure] = useState(false);
  const [busy, setBusy] = useState(false);
  useEffect(() => (setTrusted(null), setSure(false), setPublished("")), [target.path]);
  const t = trusted && targetOf(trusted);
  const hash = published.trim().toLowerCase();
  const badHash = !!hash && !/^[0-9a-f]{64}$/.test(hash);
  const wrongHash = !!hash && !badHash && !!trusted && hash !== trusted.sha256;
  const rows: [string, string, string, boolean][] = t
    ? [
        ["Name", target.mod ?? "Unknown", t.mod ?? "Unknown", target.mod !== t.mod], ["Mod ID", target.modId ?? "Unknown", t.modId ?? "Unknown", target.modId !== t.modId], ["Version", target.version ?? "Unknown", t.version ?? "Unknown", target.version !== t.version],
        ["Loader", loaderNames(target.loaders) || "None", loaderNames(t.loaders) || "None", target.loaders.join() !== t.loaders.join()], ["Size", bytes(target.size), bytes(t.size), false],
      ]
    : [];
  const elevated = trusted ? trusted.severities.CRITICAL + trusted.severities.HIGH : 0;
  const pick = async () => {
    const path = await api.pick("Choose the trusted replacement");
    if (!path) return;
    const ui = useUi.getState();
    setBusy(true);
    try {
      setTrusted(await ui.job("Analysing the replacement", (id) => api.open(id, path)));
    } catch (e) {
      ui.fail("Could not open the replacement", e);
    } finally {
      setBusy(false);
    }
  };
  const run = async () => {
    if (!trusted) return;
    const ui = useUi.getState();
    setBusy(true);
    try {
      const state = await api.replace({ target: target.path, targetSha256: target.sha256, trusted: trusted.path, trustedSha256: trusted.sha256, basis: basis.trim(), published: hash || null });
      ui.log("info", `Replaced ${target.path} with ${trusted.fileName} (${trusted.sha256}).`);
      ui.toast(`${fileName(target.path)} was replaced. The original is in quarantine.`);
      onDone(state);
    } catch (e) {
      ui.fail("Could not replace the file", e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Panel title="Replace with a trusted copy" note="The original is kept in quarantine so that you can undo this." aside={<Button variant="ghost" onClick={onClose}>Close</Button>}>
      <div className="flex flex-col gap-3 text-xs">
        <p className="selectable break-all font-mono text-2xs text-dim">{target.path}</p>
        <div className="flex items-center gap-3"><Button disabled={busy} onClick={() => void pick()}>{trusted ? "Choose another file" : "Choose trusted file"}</Button>{trusted && <span className="truncate">{trusted.path}</span>}</div>
        {trusted && (
          <>
            <table className="w-full table-fixed text-left"><thead><tr className="text-2xs text-dim"><th className="w-28 py-1 font-normal" /><th className="font-normal">Current file</th><th className="font-normal">Replacement</th></tr></thead>
              <tbody>{rows.map(([k, a, b, differs]) => <tr key={k} className="border-t border-line"><td className="py-1 text-dim">{k}</td><td className="truncate pr-3">{a}</td><td className={differs ? "truncate text-warning" : "truncate"}>{b}</td></tr>)}</tbody></table>
            <p className="selectable break-all font-mono text-2xs text-dim">Replacement SHA-256: {trusted.sha256}</p>
            {elevated > 0 && <p className="text-critical">The replacement has {plural(elevated, "finding")} of high severity or above. Review it before you use it.</p>}
            <label className="flex flex-col gap-1 text-dim">Hash published by the author (optional, SHA-256)<input className="field font-mono" spellCheck={false} value={published} onChange={(e) => setPublished(e.target.value)} /></label>
            {badHash && <p className="text-warning">A SHA-256 hash has 64 characters, 0 to 9 and a to f.</p>}
            {wrongHash && <p className="text-critical">The replacement does not match the published hash. Do not use it.</p>}
            {hash && !badHash && !wrongHash && <p className="text-success">The replacement matches the published hash.</p>}
            <label className="flex flex-col gap-1 text-dim">Why do you trust the replacement?<input className="field" value={basis} onChange={(e) => setBasis(e.target.value)} placeholder="For example: downloaded from the author's official page" /></label>
            <Checkbox checked={sure} onChange={setSure}>Replace the current file with this copy.</Checkbox>
            <Button variant="primary" className="self-start" disabled={busy || !sure || !basis.trim() || badHash || wrongHash} onClick={() => void run()}>Replace file</Button>
          </>
        )}
      </div>
    </Panel>
  );
}
