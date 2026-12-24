import { useEffect, useRef, useState } from "react";
import { MenuItem, Stack, TextField, Typography } from "@mui/material";

import { generateReport, getReportRun, reportDownloadHref, type ReportFormat, type ReportProjection } from "../../../modules/reporting/api";
import { M3Button } from "../../../ui-kit/M3Widgets";

const EXPORT_FORMATS: readonly ReportFormat[] = ["XLSX", "CSV", "PDF"];

/**
 * The files of one stored run go through the Reports pipeline (ACC-01, EXP-01): one masking pass, the stored artefact, the
 * audited download.
 */
export function ExportBar({ templateId, label, runId, rawAllowed, disabled, errorText }: {
  readonly templateId: "ACC-01" | "EXP-01"; readonly label: string; readonly runId: string; readonly rawAllowed: boolean;
  readonly disabled: boolean; readonly errorText: (err: unknown) => string;
}) {
  const [projection, setProjection] = useState<ReportProjection>("MASKED");
  const [state, setState] = useState<{ readonly text: string; readonly error?: boolean; readonly href?: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const alive = useRef(true);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);

  const make = async (format: ReportFormat) => {
    setBusy(true); setState({ text: `Building the ${format} file…` });
    try {
      let report = await generateReport({ template_id: templateId, access_run_id: runId, projection: rawAllowed ? projection : "MASKED", format });
      for (let attempt = 0; (report.state === "QUEUED" || report.state === "RUNNING") && attempt < 60 && alive.current; attempt++) {
        await new Promise(resolve => setTimeout(resolve, 1000));
        report = await getReportRun(report.run_id);
      }
      if (!alive.current) return;
      setState(report.state === "SUCCEEDED" && report.downloadable
        ? { text: `The ${format} file is ready.`, href: reportDownloadHref(report.run_id) }
        : report.state === "FAILED"
          ? { text: `The ${format} file could not be built${report.error_code ? `: ${report.error_code}` : ""}.`, error: true }
          : { text: `The ${format} file is still being built; it will be under Reports, History.` });
    } catch (e) {
      if (alive.current) setState({ text: errorText(e), error: true });
    } finally {
      if (alive.current) setBusy(false);
    }
  };

  return (
    <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap data-export-bar>
      <Typography variant="body2">{label}</Typography>
      {EXPORT_FORMATS.map(f => <M3Button key={f} emphasis="tonal" disabled={busy || disabled} onClick={() => make(f)}>{f}</M3Button>)}
      {rawAllowed
        ? <TextField label="File names and addresses" select size="small" value={projection} sx={{ minWidth: 220 }}
            onChange={e => setProjection(e.target.value as ReportProjection)}>
            <MenuItem value="MASKED">Masked (for sharing)</MenuItem>
            <MenuItem value="RAW">RAW (restricted)</MenuItem>
          </TextField>
        : <Typography variant="caption">Exported files are masked for this account.</Typography>}
      {disabled && <Typography variant="caption">Export is offered when the run has ended.</Typography>}
      {state && <Typography variant="body2" role={state.error ? "alert" : "status"}>{state.text}{" "}
        {state.href && <a href={state.href}>Download</a>}</Typography>}
    </Stack>
  );
}
