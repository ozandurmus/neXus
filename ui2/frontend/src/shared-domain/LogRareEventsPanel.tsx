import { Fragment, useState } from "react";
import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import MenuItem from "@mui/material/MenuItem";
import Stack from "@mui/material/Stack";
import Table from "@mui/material/Table";
import TableBody from "@mui/material/TableBody";
import TableCell from "@mui/material/TableCell";
import TableHead from "@mui/material/TableHead";
import TableRow from "@mui/material/TableRow";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import {
  getLogRareTemplate, getLogRareTemplates, getLogSuppressions, responsesAreMasked, type LogRareAnswer, type LogRareTemplate, type LogRareTemplateDetail,
  type LogSuppressionsAnswer,
} from "../auth/adminApi";
import { systemLogSourceLabel as sourceLabel } from "../ui-kit/presenters";
import { downloadText } from "../ui-kit/csv";
import { LogFleetSuppressControl } from "./LogFleetSuppressControl";
import { LogTemplateExamples } from "./LogTemplateExamples";
import { exportTitle, rareEventsCsv, rareEventsFileName } from "./logFindingsCsv";
import { suppressedUntilByDevice, suppressedWord } from "./logSuppressionModel";
import {
  devicesLine, evidenceAge, firstSeenWord, moreWord, scoreWord, stateTone, stateWord, trendTone, trendWord,
} from "./logRareEventsModel";
import { M3Button, StatusChip } from "../ui-kit/M3Widgets";
import { describeApiError } from "../ui-kit/apiErrorText";
import { RestrictedPanel, StatePanel, isRestricted } from "../ui-kit/States";
import { useFetchOnMount } from "../ui-kit/useFetchOnMount";
import { MONO, m3 } from "../theme/m3Theme";

const DAY_CHOICES = [1, 3, 7, 14, 28] as const;

/**
 * One template's detail: devices (capped, pseudonyms for aiview), per-day counts and the findings that cite it. The suppression list
 * is read once per open detail: it gives each listed device its "suppressed until" word and says whether this session may suppress
 * (the server's `may_write`; a failed read means "not offered" and "suppression state UNKNOWN", never "may write" or "not suppressed").
 * Suppressing is not offered to the masked (aiview) persona, which sees the words only. A suppressed template stays listed and counted.
 */
function TemplateDetail({ templateId, days }: { readonly templateId: string; readonly days: number }) {
  const { data, error } = useFetchOnMount(() => getLogRareTemplate(templateId, days), describeApiError);
  const suppressions = useFetchOnMount<LogSuppressionsAnswer>(() => getLogSuppressions(), describeApiError);
  const readable = suppressions.data !== null && suppressions.error === null;
  const until = readable && suppressions.data ? suppressedUntilByDevice(suppressions.data.suppressions, templateId, Date.now()) : null;
  const mayWrite = readable && suppressions.data?.may_write === true && !responsesAreMasked();
  if (error) return <Typography role="alert" variant="body2" sx={{ color: m3.error }}>{error}</Typography>;
  if (!data) return <Typography role="status" variant="body2">Loading the template…</Typography>;
  const t: LogRareTemplateDetail | null = data.template;
  if (!t) return <Typography variant="body2">{data.summary}</Typography>;
  return (
    <Stack spacing={1} data-testid={`rare-detail-${templateId}`}>
      <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
        {t.rare === null
          ? `Rarity UNKNOWN: ${t.rare_reason === "NOT_CARRIED_IN_WINDOW" ? "no device carried the template in the window" : "not enough coverage"}`
          : t.rare ? `Rare: ${t.other_devices} other device(s) of ${t.cohort_devices} carried it` : `Not rare: ${t.other_devices} other devices of ${t.cohort_devices} carried it`}
      </Typography>
      <Box>
        <Typography variant="caption" sx={{ fontWeight: 600, display: "block" }}>
          {`Devices that carried it (${t.devices_total})`}
        </Typography>
        <Stack direction="row" spacing={0.75} flexWrap="wrap" useFlexGap data-testid="rare-devices">
          {t.device_list.map((d) => {
            const word = until ? suppressedWord(d, until) : null;
            return (
              <Stack key={d.device_id} direction="row" spacing={0.5} alignItems="center" data-testid={`rare-device-${d.device_id}`}>
                <StatusChip tone="neutral" dense label={d.hostname ?? d.device_id} title={d.device_id} />
                {word && <Typography variant="caption" sx={{ color: m3.onSurfaceVar }} data-testid="rare-device-suppressed">{word}</Typography>}
              </Stack>
            );
          })}
          {t.devices_more > 0 && <Typography variant="caption" data-testid="rare-devices-more">{t.devices_more_text ?? `+${t.devices_more} more`}</Typography>}
        </Stack>
        {suppressions.error && (
          <Typography variant="caption" sx={{ color: m3.onSurfaceVar }} data-testid="rare-suppression-unknown">suppression state UNKNOWN</Typography>
        )}
        {mayWrite && <Box sx={{ mt: 0.75 }}><LogFleetSuppressControl template={t} onDone={suppressions.refresh} /></Box>}
      </Box>
      <Box>
        <Typography variant="caption" sx={{ fontWeight: 600, display: "block" }}>Lines per device-local day (lines counted, devices that counted them)</Typography>
        <Stack direction="row" spacing={1.5} flexWrap="wrap" useFlexGap data-testid="rare-daily">
          {t.daily.map((d) => (
            <Typography key={d.day} variant="caption" sx={{ fontFamily: MONO }} title={d.indexed ? "indexed day" : "no indexed chunk this day (UNKNOWN, not zero)"}>
              {`${d.day.slice(5)}: ${d.indexed || d.lines > 0 ? `${d.lines} / ${d.devices}` : "UNKNOWN"}`}
            </Typography>
          ))}
        </Stack>
      </Box>
      <Box data-testid="rare-example">
        <Typography variant="caption" sx={{ fontWeight: 600, display: "block" }}>
          Example lines (up to 3 devices; masked view, first line only; nothing is read until you ask)
        </Typography>
        <LogTemplateExamples examples={t.examples} state={t.examples_state} />
      </Box>
      <Box>
        <Typography variant="caption" sx={{ fontWeight: 600, display: "block" }}>
          {`Findings that cite it (${t.findings_total}${t.findings_total_is_lower_bound ? " or more" : ""}); the lines are read in the masked log viewer`}
        </Typography>
        {t.findings.length === 0 && <Typography variant="caption">No layer B finding cites this template in the window.</Typography>}
        {t.findings.map((f) => (
          <Typography key={f.finding_id} variant="caption" sx={{ display: "block", fontFamily: MONO }}>
            {`${f.severity} score ${f.score.toFixed(1)} · ${f.review_state} · ${f.hostname ?? f.device_id} · ${f.window_day} · ${f.finding_id}`}
          </Typography>
        ))}
        {t.findings_more > 0 && <Typography variant="caption">{t.findings_more_text ?? `+${t.findings_more} more`}</Typography>}
      </Box>
    </Stack>
  );
}

function RareRow({ t, days }: { readonly t: LogRareTemplate; readonly days: number }) {
  const [open, setOpen] = useState(false);
  return (
    <Fragment>
      <TableRow data-testid={`rare-row-${t.template_id}`}>
        <TableCell sx={{ maxWidth: 360 }}>
          <Typography sx={{ fontFamily: MONO, fontSize: 12.5, overflowWrap: "anywhere" }} data-testid="rare-template-text">
            {t.template_text ?? "UNKNOWN (not in the frozen catalog or the provisional forms)"}
          </Typography>
          <Typography variant="caption" sx={{ color: m3.onSurfaceVar, fontFamily: MONO }}>{t.template_id}</Typography>
        </TableCell>
        <TableCell>{sourceLabel(t.source_key)}</TableCell>
        <TableCell>
          <Typography variant="body2">{`S ${t.severity_weight.toFixed(2)}`}</Typography>
          <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{`${t.template_class} · ${t.provenance}`}</Typography>
        </TableCell>
        <TableCell>
          <Button size="small" onClick={() => setOpen((v) => !v)} aria-expanded={open} aria-label={`${open ? "Hide" : "Show"} devices of ${t.template_id}`}
            sx={{ textTransform: "none", px: 0.5 }}>
            {devicesLine(t)}
          </Button>
        </TableCell>
        <TableCell>{firstSeenWord(t)}</TableCell>
        <TableCell><StatusChip tone={trendTone(t.trend)} dense label={t.trend} title={trendWord(t.trend)} /></TableCell>
        <TableCell>{scoreWord(t.max_score)}</TableCell>
      </TableRow>
      {open && (
        <TableRow>
          <TableCell colSpan={7} sx={{ bgcolor: m3.scLow }}>
            <TemplateDetail templateId={t.template_id} days={days} />
          </TableCell>
        </TableRow>
      )}
    </Fragment>
  );
}

/**
 * Administration > Notifications and logging > Rare log events (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md sections 9 and 10;
 * `GET /api/v2/log-templates`, CLI `log-templates` / `log-template`). The templates that only a few devices carried in the last
 * days, by their highest layer B score. The list acts on nothing (a template's line is read only through the masked viewer); the one action is in a
 * template's detail: suppressing it on the devices the detail lists, offered to a session the server lets write (design section 7.3).
 *
 *  - Every figure says what it counts (see the counts line) and the age of the evidence is the frozen catalog version and the
 *    newest indexed day.
 *  - A state that cannot judge (P2 off, no frozen catalog, not enough coverage) says why and is never "nothing rare".
 *  - Device names are pseudonyms for the aiview persona (the server masks them).
 */
export function LogRareEventsPanel() {
  const [days, setDays] = useState<number>(7);
  const [source, setSource] = useState("");
  return <RareEvents key={`${days}|${source}`} days={days} source={source} onDays={setDays} onSource={setSource} />;
}

function RareEvents({ days, source, onDays, onSource }: {
  readonly days: number; readonly source: string; readonly onDays: (d: number) => void; readonly onSource: (s: string) => void;
}) {
  const { data, error, rawError, refresh } = useFetchOnMount<LogRareAnswer>(() => getLogRareTemplates(days, source), describeApiError);
  const masked = responsesAreMasked();
  // The file is built from the answer on screen; a state that cannot judge has no rows and no export (an empty file would read as "nothing found").
  const exportable = data !== null && data.state === "OK" && data.templates.length > 0;
  const exportRows = () => {
    if (data && exportable) downloadText(rareEventsFileName(data, source), rareEventsCsv(data, { masked }));
  };
  if (rawError && isRestricted(rawError)) {
    return <RestrictedPanel area="Rare log events" role="Operator" nextStep="Reading the log detection answers needs the Operator role or above." />;
  }
  return (
    <Stack spacing={2} sx={{ maxWidth: 1100 }} data-testid="log-rare-events-panel">
      <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>
        Log templates that only a few devices carried in the last days: a new vendor message, a failing update service or a one-off hardware state. Nothing here changes a device; a security administrator can suppress a template on the devices its detail lists.
      </Typography>
      <Stack direction="row" spacing={1.5} alignItems="center" flexWrap="wrap" useFlexGap>
        <TextField select size="small" label="Window" value={days} onChange={(e) => onDays(Number(e.target.value))} sx={{ minWidth: 150 }}
          inputProps={{ "data-testid": "rare-days" }}>
          {DAY_CHOICES.map((d) => <MenuItem key={d} value={d}>{`last ${d} day${d === 1 ? "" : "s"}`}</MenuItem>)}
        </TextField>
        <TextField select size="small" label="Source" value={source} onChange={(e) => onSource(e.target.value)} sx={{ minWidth: 190 }}
          inputProps={{ "data-testid": "rare-source" }}>
          <MenuItem value="">all analysed sources</MenuItem>
          <MenuItem value="cp_messages">{sourceLabel("cp_messages")}</MenuItem>
          <MenuItem value="pan_system">{sourceLabel("pan_system")}</MenuItem>
        </TextField>
        <M3Button emphasis="outlined" onClick={refresh}>Refresh</M3Button>
        <Button variant="outlined" size="small" disabled={!exportable} onClick={exportRows} data-testid="rare-export"
          title={data && exportable ? exportTitle(data) : "Nothing to export: the answer has no rows"} sx={{ textTransform: "none" }}>
          Export shown rows as CSV
        </Button>
        {masked && <StatusChip tone="neutral" dense label="Masked view: device names are pseudonyms" />}
      </Stack>
      {error && !data && (
        <StatePanel variant="error" title="Rare log events could not be read" body={error}
          action={<M3Button emphasis="outlined" onClick={refresh}>Retry</M3Button>} />
      )}
      {!data && !error && <Typography role="status" sx={{ p: 2 }}>Loading rare log events…</Typography>}
      {data && (
        <Stack spacing={1.5}>
          <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
            <Box data-testid="rare-state"><StatusChip tone={stateTone(data.state)} label={data.state} /></Box>
            <Typography variant="body2" data-testid="rare-summary">{data.summary}</Typography>
          </Stack>
          {data.state !== "OK" && <Typography variant="body2" data-testid="rare-state-word">{stateWord(data.state)}</Typography>}
          <Typography variant="caption" sx={{ color: m3.onSurfaceVar }} data-testid="rare-evidence-age">
            {`Evidence: ${evidenceAge(data)}; window ${data.window.from} to ${data.window.to} (${data.time_basis.toLowerCase().replace("_", "-")} days); P2 switch ${data.p2_enabled ? "on" : "off"}.`}
          </Typography>
          <Typography variant="caption" sx={{ color: m3.onSurfaceVar }} data-testid="rare-counts">{data.counts}</Typography>
          <Stack spacing={0.25} data-testid="rare-coverage">
            {data.coverage.map((c) => (
              <Typography key={c.source_key} variant="caption" sx={{ fontFamily: MONO }}>
                {`${sourceLabel(c.source_key)}: ${c.cohort_devices} devices with at least ${c.device_days_needed} indexed days (${c.cohort_devices_needed} needed), ${c.indexed_days} indexed days in the window · ${c.judged ? "judged" : "NOT judged"}`}
              </Typography>
            ))}
          </Stack>
          {data.state === "OK" && data.templates.length > 0 && (
            <Table size="small" data-testid="rare-table">
              <TableHead>
                <TableRow>
                  <TableCell>Template (vocabulary form)</TableCell>
                  <TableCell>Source</TableCell>
                  <TableCell>S and class</TableCell>
                  <TableCell>Devices (carried it, of the cohort)</TableCell>
                  <TableCell>First seen in the fleet</TableCell>
                  <TableCell>Trend</TableCell>
                  <TableCell>Highest score</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {data.templates.map((t) => <RareRow key={`${t.template_id}|${days}`} t={t} days={days} />)}
              </TableBody>
            </Table>
          )}
          {moreWord(data) && <Typography variant="body2" data-testid="rare-more">{`${moreWord(data)} (${data.shown} of ${data.total} shown)`}</Typography>}
        </Stack>
      )}
    </Stack>
  );
}
