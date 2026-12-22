import { useState } from "react";
import { Button, Empty } from "@/components/common/controls";
import { Page } from "@/components/common/Page";
import { HistoryList } from "@/features/history/HistoryList";
import { useHistory } from "@/hooks/useHistory";
import { api } from "@/services/api";
import { useUi } from "@/stores/ui";

export function HistoryView() {
  const { items, reload } = useHistory();
  const [text, setText] = useState("");
  const forget = async (sha: string | null, name: string) => {
    const ui = useUi.getState();
    const answer = await ui.ask({
      title: sha ? `Remove ${name} from history` : "Clear all history", danger: true, confirm: sha ? "Remove" : "Clear history",
      body: "This deletes the saved results, reviews, notes, bookmarks and private copy kept by UNRAT. The original file and quarantined files are not touched.",
    });
    if (answer === null) return;
    try {
      await api.forget(sha);
    } catch (e) {
      ui.fail("Could not clear the history", e);
    }
    reload();
  };
  const q = text.trim().toLowerCase();
  const shown = (items ?? []).filter((h) => !q || `${h.fileName} ${h.overview.mod ?? ""} ${h.sha256}`.toLowerCase().includes(q));
  return (
    <Page title="History" intro="Files analysed on this computer, with their reviews, notes and bookmarks." actions={!!items?.length && <Button variant="danger" onClick={() => void forget(null, "")}>Clear history</Button>}>
      {items?.length === 0 ? <div className="h-64"><Empty title="No investigations yet">Files you open appear here.</Empty></div> : items && (
        <>
          <input className="field w-72" placeholder="Filter by name or hash" aria-label="Filter history" value={text} onChange={(e) => setText(e.target.value)} />
          {shown.length ? <HistoryList items={shown} onForget={(h) => void forget(h.sha256, h.fileName)} /> : <p className="text-xs text-dim">Nothing matches.</p>}
        </>
      )}
    </Page>
  );
}
