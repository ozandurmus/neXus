import { Alert, Box, Stack, Table, TableBody, TableCell, TableContainer, TableHead, TableRow, Typography } from "@mui/material";
import type { ReportDocumentView, ReportPlaneAsOf } from "../../auth/adminApi";
import { StatusChip } from "../../ui-kit/M3Widgets";
import { formatStamp } from "../../ui-kit/time";
import type { Tone } from "../../ui-kit/tone";
import { m3 } from "../../theme/m3Theme";

/** Shared by the Reports screen and its design preview: the rendering of one projected report document. */

export const FRAMEWORK_LABELS: Readonly<Record<string, string>> = {
  ALL: "All frameworks", CIS: "CIS Benchmark", NIST_800_53: "NIST SP 800-53", PCI_DSS: "PCI-DSS v4.0.1",
  FINANCIAL_BASELINE: "Financial Baseline",
};

/** One report parameter as a named value; ZM-01's opaque ids stay ids, RPT-02's framework keeps its label. */
export function parameterLabel(key: string, value: string): string {
  if (key === "policy_id") return `policy ${value}`;
  if (key === "access_run_id") return `Tufin run ${value.slice(0, 8)}`;
  if (key === "source_addresses") return `sources ${value}`;
  if (key === "entries_not_run") return `${value} entries not run`;
  if (key === "outcome") return `outcome ${value}`;
  if (key === "include_blocks_appendix") return value === "true" ? "blocks appendix" : `blocks appendix ${value}`;
  return `${key} ${FRAMEWORK_LABELS[value] ?? value}`;
}

/** The parameters of a run on one line: a `from`/`to` pair reads as one range ("2026-11-01 to 2026-11-05"), the rest as named values. */
export function parametersSummary(parameters: Readonly<Record<string, string>>): string {
  // `label_ids` is the stored choice; `labels` beside it says the same in words.
  const { from, to, label_ids: _ids, ...rest } = parameters;
  const range = from && to ? [`${from} to ${to}`] : [from ? `from ${from}` : null, to ? `until ${to}` : null].filter((x): x is string => x !== null);
  return [...range, ...Object.entries(rest).map(([k, v]) => parameterLabel(k, v))].join(" · ");
}

export function toneOf(word: string): Tone {
  const w = word.toUpperCase();
  if (["OK", "HEALTHY", "READY", "CURRENT", "SUCCEEDED", "RESOLVED", "COLLECTED"].includes(w)) return "ok";
  if (["BAD", "AT RISK", "NOT_READY", "FAILED", "NO ARCHIVE", "CRITICAL", "EXPIRED", "EXPLOITED", "MISSING", "NO READ", "UNREGISTERED", "OUT_OF_COMPLIANCE"].includes(w)) return "bad";
  if (["WARN", "STALE", "OPEN", "HIGH", "WITHIN 30 DAYS", "WITHIN 90 DAYS", "CRITICAL_HIGH", "NOT ACTIVE", "STORED",
    "OBSERVED_PARTIAL", "STALE_SNAPSHOT", "DRIFTED", "AMBIGUOUS", "KEPT_INVALIDATED", "SUBMITTED", "REJECTED"].includes(w)) return "warn";
  if (["UNKNOWN", "NOT_EVALUATED", "NOT_COLLECTED", "VERSION_UNKNOWN", "NOT_COVERED"].includes(w)) return "unknown";
  return "neutral";
}

/** "3 of 5 devices · newest … · oldest … · 1 stale": one plane's data age and coverage, never a bare timestamp. */
export function planeLine(p: ReportPlaneAsOf): string {
  return `${p.plane}: ${p.covered} of ${p.total} ${p.unit} with evidence · newest ${formatStamp(p.newest)} · oldest ${formatStamp(p.oldest)}`
    + (p.stale > 0 ? ` · ${p.stale} stale` : "");
}

function samePlanes(a: readonly ReportPlaneAsOf[], b: readonly ReportPlaneAsOf[]): boolean {
  const key = (p: ReportPlaneAsOf) => JSON.stringify([p.plane, p.newest, p.oldest, p.covered, p.total, p.stale, p.unit]);
  const other = new Set(b.map(key));
  return a.length === b.length && a.every(p => other.has(key(p)));
}

/** A section's own data age. "stale" is the server's per-plane stale count (the one `planeLine` prints), never computed here. */
function SectionDataAsOf({ planes, report }: { readonly planes: readonly ReportPlaneAsOf[]; readonly report: readonly ReportPlaneAsOf[] }) {
  if (planes.length === 0) return <Typography variant="caption" data-section-as-of="none">Data as of: not recorded for this section</Typography>;
  const same = samePlanes(planes, report);
  return (
    <Box data-section-as-of={same ? "report" : "own"}>
      <Stack direction="row" spacing={1} alignItems="center">
        <Typography variant="caption">{same ? "Data as of: same as the whole report" : "Data as of"}</Typography>
        {planes.some(p => p.stale > 0) && <StatusChip tone={toneOf("STALE")} label="stale" dense />}
      </Stack>
      {!same && planes.map(p => <Typography key={p.plane} variant="body2" data-plane={p.plane}>{planeLine(p)}</Typography>)}
    </Box>
  );
}

/** The on-screen report: the same projected document the PDF, XLSX and CSV files are rendered from. */
export function ReportDocumentPanel({ doc }: { readonly doc: ReportDocumentView }) {
  return (
    <Stack spacing={2} data-report-document={doc.template_id}>
      <Box>
        <Stack direction="row" spacing={1} alignItems="center">
          <Typography variant="h5">{doc.template_id} · {doc.title}</Typography>
          <StatusChip tone={doc.projection === "RAW" ? "warn" : "neutral"}
            label={doc.projection === "RAW" ? "RAW - restricted" : "MASKED"} dense />
        </Stack>
        <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>{doc.question}</Typography>
        <Typography variant="caption">Generated {formatStamp(doc.generated_at)} · {Object.entries(doc.parameters)
          .map(([k, v]) => parameterLabel(k, v)).join(" · ")}</Typography>
      </Box>
      <Box>
        <Typography variant="subtitle2">Data as of</Typography>
        {doc.data_as_of.map(p => <Typography key={p.plane} variant="body2" data-plane={p.plane}>{planeLine(p)}</Typography>)}
      </Box>
      {doc.notices.map((n, i) => <Alert key={i} severity="warning">{n}</Alert>)}
      {doc.sections.map(s => (
        <Box key={s.id} data-report-section={s.id} sx={{ display: "flex", flexDirection: "column", gap: 1 }}>
          <Typography variant="h6">{s.title}</Typography>
          <SectionDataAsOf planes={s.data_as_of} report={doc.data_as_of} />
          {s.kpis.length > 0 && <Stack direction="row" sx={{ flexWrap: "wrap", gap: 1 }}>
            {s.kpis.map(k => <Box key={k.label} sx={{ p: 1.5, border: `1px solid ${m3.outlineVar}`, borderRadius: 2, minWidth: 160 }}>
              <Typography variant="h6">{k.value}</Typography>
              <Typography variant="caption">{k.label}</Typography>
              {k.tone !== "INFO" && <Box><StatusChip tone={toneOf(k.tone)} label={k.tone} dense /></Box>}
            </Box>)}
          </Stack>}
          {s.tables.map(t => (
            <TableContainer key={t.id}>
              <Typography variant="subtitle2">{t.title}</Typography>
              <Table size="small" aria-label={t.title}>
                <TableHead><TableRow>{t.columns.map(c => <TableCell key={c.key}>{c.label}</TableCell>)}</TableRow></TableHead>
                <TableBody>
                  {t.rows.map((row, i) => <TableRow key={i}>{row.map((cell, j) => <TableCell key={j}>
                    {cell.kind === "STATUS" ? <StatusChip tone={toneOf(cell.text)} label={cell.text} dense />
                      : cell.kind === "TIMESTAMP" ? formatStamp(cell.text === "UNKNOWN" ? null : cell.text) : cell.text}
                  </TableCell>)}</TableRow>)}
                  {t.rows.length === 0 && <TableRow><TableCell colSpan={t.columns.length}>{t.empty_text ?? "None."}</TableCell></TableRow>}
                </TableBody>
              </Table>
            </TableContainer>
          ))}
          {s.notes.map((n, i) => <Typography key={i} variant="caption">{n}</Typography>)}
        </Box>
      ))}
    </Stack>
  );
}
