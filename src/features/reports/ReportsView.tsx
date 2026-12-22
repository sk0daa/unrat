import { useState } from "react";
import { Button, Checkbox } from "@/components/common/controls";
import { Page, Panel } from "@/components/common/Page";
import { fileName, plural } from "@/lib/format";
import { api, type ReportOptions } from "@/services/api";
import { useUi } from "@/stores/ui";
import type { Investigation } from "@/stores/workspace";

export function ReportsView({ inv }: { inv: Investigation }) {
  const [o, setO] = useState<ReportOptions>({ includePaths: false, includeNotes: true, includeInformational: true, includeComparison: true, includeRecovery: true });
  const [busy, setBusy] = useState(false);
  const set = (k: keyof ReportOptions) => (v: boolean) => setO({ ...o, [k]: v });
  const save = async (format: "html" | "json" | "pdf") => {
    const ui = useUi.getState();
    setBusy(true);
    try {
      const path = await api.saveReport(inv.summary.sha256, format, o);
      if (path) {
        ui.log("info", `Report saved to ${path}.`);
        ui.toast(`${fileName(path)} saved.`);
      }
    } catch (e) {
      ui.fail("Could not save the report", e);
    } finally {
      setBusy(false);
    }
  };
  const s = inv.summary;
  return (
    <Page title="Report" intro={`Save the results for ${s.fileName}. Reports are written to a place you choose and are never uploaded.`}>
      <Panel title="Contents">
        <div className="flex flex-col gap-2.5">
          <p className="text-xs text-dim">Always included: file name, SHA-256, metadata, coverage and limits of the analysis, and {plural(s.findings.length, "finding")} with evidence and review state. Sensitive-looking values stay redacted.</p>
          <Checkbox checked={o.includeInformational} onChange={set("includeInformational")}>Informational findings</Checkbox>
          <Checkbox checked={o.includeNotes} onChange={set("includeNotes")}>Your notes</Checkbox>
          <Checkbox checked={o.includeComparison && !!(inv.comparison || inv.project)} disabled={!inv.comparison && !inv.project} onChange={set("includeComparison")}>Comparison with {[inv.comparison && inv.reference?.fileName, inv.project && "a source project"].filter(Boolean).join(" and ") || "a trusted reference (none was made)"}</Checkbox>
          <Checkbox checked={o.includeRecovery} onChange={set("includeRecovery")}>Quarantine and replacement record for this file</Checkbox>
          <Checkbox checked={o.includePaths} onChange={set("includePaths")}>Folder paths on this computer. They can contain your Windows user name.</Checkbox>
        </div>
      </Panel>
      <Panel title="Save as">
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="primary" disabled={busy} onClick={() => void save("html")}>Save HTML</Button>
          <Button disabled={busy} onClick={() => void save("pdf")}>Save PDF</Button>
          <Button disabled={busy} onClick={() => void save("json")}>Save JSON</Button>
        </div>
      </Panel>
    </Page>
  );
}
