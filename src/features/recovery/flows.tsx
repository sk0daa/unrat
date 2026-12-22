import { fileName } from "@/lib/format";
import { api } from "@/services/api";
import { useUi } from "@/stores/ui";
import type { QuarantineItem, RecoveryState } from "@/types";

/** Asks before moving a file. Returns null when nothing changed. */
export async function quarantine(path: string, sha256: string): Promise<RecoveryState | null> {
  const ui = useUi.getState();
  const reason = await ui.ask({
    title: `Quarantine ${fileName(path)}`, danger: true, confirm: "Quarantine",
    body: (
      <>
        <p>The file moves out of its folder into UNRAT's quarantine and is stored so that it cannot run. You can restore it later.</p>
        <p className="selectable break-all font-mono text-2xs">{path}</p>
        <p>This stops the file from loading again. It does not undo anything it may already have done. If you ran it and it looks harmful, change your passwords and sign out of all sessions from another device.</p>
      </>
    ),
    input: { label: "Reason (optional)", value: "" },
  });
  if (reason === null) return null;
  try {
    const state = await api.quarantine(path, sha256, reason.trim());
    ui.log("info", `Quarantined ${path}.`);
    ui.toast(`${fileName(path)} is in quarantine.`);
    return state;
  } catch (e) {
    ui.fail("Could not quarantine the file", e);
    return null;
  }
}

export async function restore(item: QuarantineItem): Promise<RecoveryState | null> {
  const ui = useUi.getState();
  const answer = await ui.ask({
    title: `Restore ${fileName(item.originalPath)}`, danger: true, confirm: "Restore",
    body: <><p>The file goes back to its original folder and can be loaded by the game or run again.</p><p className="selectable break-all font-mono text-2xs">{item.originalPath}</p>{item.reason && <p>Reason for quarantine: {item.reason}</p>}</>,
    acknowledge: "I have reviewed this file and want it back in place.",
  });
  if (answer === null) return null;
  try {
    const state = await api.restore(item.id);
    ui.log("info", `Restored ${item.originalPath}.`);
    ui.toast(`${fileName(item.originalPath)} was restored.`);
    return state;
  } catch (e) {
    ui.fail("Could not restore the file", e);
    return null;
  }
}

export async function rollback(operation: string, path: string): Promise<RecoveryState | null> {
  const ui = useUi.getState();
  const answer = await ui.ask({ title: `Undo the replacement of ${fileName(path)}`, danger: true, confirm: "Undo replacement", body: "The original file comes back from quarantine and the replacement is removed." });
  if (answer === null) return null;
  try {
    const state = await api.rollback(operation);
    ui.toast("The original file is back in place.");
    return state;
  } catch (e) {
    ui.fail("Could not undo the replacement", e);
    return null;
  }
}
