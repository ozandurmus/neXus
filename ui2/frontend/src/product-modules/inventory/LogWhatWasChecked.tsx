import { useState } from "react";
import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import Stack from "@mui/material/Stack";
import Typography from "@mui/material/Typography";

import type { LogCoverageAnswer, LogFindingsAnswer } from "../../auth/adminApi";
import { m3 } from "../../theme/m3Theme";
import { DataTable, type DataColumn } from "../../ui-kit/DataTable";
import { StatusChip } from "../../ui-kit/M3Widgets";
import type { Tone } from "../../ui-kit/tone";
import { sourceLabel } from "./DeviceLogsPanel";
import { checkedSources, historyWords, logRetentionNote, patternCheckLine, silentDayCount, type CheckedSource, type SourceReadState } from "./logFindingsModel";

/**
 * Device > Logs > Findings > "What was checked" (design 7.4 "Coverage is shown, never hidden", amendment 2026-12-23): one
 * table for the whole period, one row per log source, closed until asked for. The headline above already says what was not
 * read; this is where each source says why, in the server's own sentences.
 */

const STATE_TONES: Readonly<Record<SourceReadState, Tone>> = {
  "Read": "ok", "Partly read": "warn", "Not read": "unknown", "Not analysed yet": "unknown",
};

const COLUMNS: ReadonlyArray<DataColumn<CheckedSource>> = [
  { key: "source", header: "Source", width: 105, mono: true, wrap: true, render: (r) => r.name, title: (r) => r.sourceKey },
  { key: "what", header: "What it is", width: 150, wrap: true, render: (r) => r.what },
  { key: "state", header: "Read", width: 130, render: (r) => <StatusChip tone={STATE_TONES[r.state]} label={r.state} dense />, title: (r) => r.stateWords },
  { key: "windows", header: "Windows", width: 90, render: (r) => `${r.windowsRead} of ${r.windowsRecorded} read` },
  { key: "last", header: "Last log", width: 105, mono: true, wrap: true, render: (r) => r.lastLog ?? "UNKNOWN" },
  {
    key: "reason", header: "Reason", wrap: true,
    render: (r) => r.reasons.map((reason) => <Box key={reason} data-testid="log-checked-reason">{reason}</Box>),
  },
];

export function LogWhatWasChecked({ findings, coverage, kept }: {
  readonly findings: LogFindingsAnswer; readonly coverage: LogCoverageAnswer; readonly kept: string | null | undefined;
}) {
  const [open, setOpen] = useState(false);
  const rows = checkedSources(coverage, sourceLabel);
  const silent = silentDayCount(coverage.summary);
  const silentList = coverage.summary.silent_day_list ?? [];
  const history = historyWords(coverage.summary);
  const patterns = patternCheckLine(findings.p2_status ?? coverage.p2_status);
  return (
    <Box data-testid="log-what-was-checked">
      <Button size="small" onClick={() => setOpen((v) => !v)} aria-expanded={open} aria-controls="log-what-was-checked-region"
        sx={{ textTransform: "none", px: 0.5, fontWeight: 650 }}>
        {`${open ? "▾" : "▸"} What was checked`}
      </Button>
      {open && (
        <Stack id="log-what-was-checked-region" spacing={0.75} sx={{ mt: 0.5 }}>
          <DataTable ariaLabel="Log sources checked in the last days" testId="log-checked-table" columns={COLUMNS} rows={rows}
            rowKey={(r) => r.sourceKey} emptyText="No log has been recorded for this device in these days, so nothing was checked." />
          {silent > 0 && (
            <Typography data-testid="log-findings-silent-days" variant="body2">
              {`${silent} day(s) with no collection record for any source${silentList.length > 0 ? `: ${silentList.join(", ")}` : ""}.`}
            </Typography>
          )}
          {history && (
            <Typography variant="caption" sx={{ color: m3.onSurfaceVar }} title={coverage.summary.history_days_counts}>
              {`Still learning what is normal (${history}).`}
            </Typography>
          )}
          <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
            {findings.layers.includes("B")
              ? "Checks: error severity and hardware messages, and unusual message patterns (new, rare, sudden rise, gone quiet)."
              : "Checks: error severity and hardware messages."}
          </Typography>
          {patterns && <Typography data-testid="log-findings-pattern-check" variant="caption" sx={{ color: m3.onSurfaceVar }}>{patterns}</Typography>}
          <Typography data-testid="log-findings-kept" variant="caption" sx={{ color: m3.onSurfaceVar }}>{logRetentionNote(kept)}</Typography>
        </Stack>
      )}
    </Box>
  );
}
