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

import { getLogSuppressions, responsesAreMasked, type LogSuppressionsAnswer } from "../auth/adminApi";
import { getLogFleetFindings, type LogFleetFinding, type LogFleetFindingsAnswer } from "../auth/logFleetFindingsApi";
import { systemLogSourceLabel as sourceLabel } from "../ui-kit/presenters";
import { downloadText } from "../ui-kit/csv";
import { exportTitle, fleetFindingsCsv, fleetFindingsFileName } from "./logFindingsCsv";
import { evidenceAge, scoreWord, stateTone, stateWord } from "./logRareEventsModel";
import { M3Button, StatusChip } from "../ui-kit/M3Widgets";
import { describeApiError } from "../ui-kit/apiErrorText";
import { RestrictedPanel, StatePanel, isRestricted } from "../ui-kit/States";
import { useFetchOnMount } from "../ui-kit/useFetchOnMount";
import { LogFleetSuppressControl } from "./LogFleetSuppressControl";
import { suppressedUntilByDevice, suppressedWord } from "./logSuppressionModel";
import { MONO, m3 } from "../theme/m3Theme";

const VENDOR_WORDS: Record<string, string> = { check_point: "Check Point", palo_alto: "Palo Alto" };

/** "3 of 20 gateways": what the device count counts (n devices of the vendor that first counted it, of the source's cohort). */
export function gatewaysLine(f: Pick<LogFleetFinding, "devices" | "cohort_devices">): string {
  return `on ${f.devices} of ${f.cohort_devices} gateways`;
}

/** The days with counted lines, newest last: "11-18: 12 lines / 3 devices". */
export function trendLine(f: Pick<LogFleetFinding, "trend">): string {
  const days = f.trend.filter((d) => d.lines > 0);
  return days.length === 0 ? "UNKNOWN (no counted day)" : days.map((d) => `${d.day.slice(5)}: ${d.lines} lines / ${d.devices} devices`).join(" · ");
}

/**
 * The expanded row: the devices that first counted the template, each with the closed word of an active suppression that names it.
 * The suppression list is read when the row opens; whether this session may suppress is the server's `may_write` (a failed read
 * only means the action is not offered, and the devices then say "suppression state UNKNOWN", never "not suppressed").
 */
function FleetDetail({ f, masked }: { readonly f: LogFleetFinding; readonly masked: boolean }) {
  const suppressions = useFetchOnMount<LogSuppressionsAnswer>(() => getLogSuppressions(), describeApiError);
  const readable = suppressions.data !== null && suppressions.error === null;
  const until = readable && suppressions.data ? suppressedUntilByDevice(suppressions.data.suppressions, f.template_id, Date.now()) : null;
  const mayWrite = readable && suppressions.data?.may_write === true && !masked;
  return (
    <Stack spacing={1} data-testid={`fleet-detail-${f.template_id}`}>
      <Typography variant="caption" data-testid="fleet-models">
        {`Models of the ${f.devices} devices: ${f.models.map((m) => `${m.model} ${m.devices}`).join(", ")}`}
      </Typography>
      <Typography variant="caption" sx={{ fontWeight: 600, display: "block" }}>
        {`Devices that first counted it in the window (${f.devices_total})`}
      </Typography>
      <Stack direction="row" spacing={0.75} flexWrap="wrap" useFlexGap alignItems="center" data-testid="fleet-devices">
        {f.device_list.map((d) => {
          const word = until ? suppressedWord(d, until) : null;
          return (
            <Stack key={d.device_id} direction="row" spacing={0.5} alignItems="center" data-testid={`fleet-device-${d.device_id}`}>
              <StatusChip tone="neutral" dense label={`${d.hostname ?? d.device_id} · ${d.first_day}`} title={`${d.device_id} · ${d.model}`} />
              {word && <Typography variant="caption" sx={{ color: m3.onSurfaceVar }} data-testid="fleet-device-suppressed">{word}</Typography>}
            </Stack>
          );
        })}
        {f.devices_more > 0 && <Typography variant="caption" data-testid="fleet-devices-more">{f.devices_more_text ?? `+${f.devices_more} more`}</Typography>}
      </Stack>
      {suppressions.error && (
        <Typography variant="caption" sx={{ color: m3.onSurfaceVar }} data-testid="fleet-suppression-unknown">suppression state UNKNOWN</Typography>
      )}
      {mayWrite && <LogFleetSuppressControl template={f} onDone={suppressions.refresh} />}
    </Stack>
  );
}

function FleetRow({ f, masked }: { readonly f: LogFleetFinding; readonly masked: boolean }) {
  const [open, setOpen] = useState(false);
  return (
    <Fragment>
      <TableRow data-testid={`fleet-row-${f.template_id}`}>
        <TableCell sx={{ maxWidth: 360 }}>
          <Typography sx={{ fontFamily: MONO, fontSize: 12.5, overflowWrap: "anywhere" }} data-testid="fleet-template-text">
            {f.template_text ?? "UNKNOWN (not in the frozen catalog or the provisional forms)"}
          </Typography>
          <Typography variant="caption" sx={{ color: m3.onSurfaceVar, fontFamily: MONO }}>{f.template_id}</Typography>
        </TableCell>
        <TableCell>
          <Typography variant="body2">{VENDOR_WORDS[f.vendor] ?? f.vendor}</Typography>
          <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{sourceLabel(f.source_key)}</Typography>
        </TableCell>
        <TableCell>
          <Typography variant="body2">{`S ${f.severity_weight.toFixed(2)}`}</Typography>
          <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{`${f.template_class} · ${f.provenance}`}</Typography>
        </TableCell>
        <TableCell>
          <Button size="small" onClick={() => setOpen((v) => !v)} aria-expanded={open} aria-label={`${open ? "Hide" : "Show"} devices of ${f.template_id}`}
            sx={{ textTransform: "none", px: 0.5 }}>
            {gatewaysLine(f)}
          </Button>
        </TableCell>
        <TableCell>{f.first_day === f.last_day ? f.first_day : `${f.first_day} to ${f.last_day}`}</TableCell>
        <TableCell><Typography variant="caption" sx={{ fontFamily: MONO }} data-testid="fleet-trend">{trendLine(f)}</Typography></TableCell>
        <TableCell>{scoreWord(f.max_score)}</TableCell>
      </TableRow>
      {open && (
        <TableRow>
          <TableCell colSpan={7} sx={{ bgcolor: m3.scLow }}>
            <FleetDetail f={f} masked={masked} />
          </TableCell>
        </TableRow>
      )}
    </Fragment>
  );
}

/**
 * Administration > Notifications and logging > Fleet log findings (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md sections 3.4 and 9;
 * `GET /api/v2/log-templates/fleet-findings`). The same new template first counted on several devices of one vendor in one
 * window, as one finding next to the rare events. The only action is the suppression of the template on the listed devices
 * (section 7.3), offered to a session the server says may write and never to the aiview persona; no log line is shown.
 *
 *  - The threshold is PROVISIONAL (PO 2026-12-01) and says so; every figure says what it counts.
 *  - A state that cannot judge, or a source that could not be judged, says why and is never "no finding".
 *  - Devices that could not be counted (vendor not confirmed) are reported as UNKNOWN, never dropped silently.
 *  - Device names are pseudonyms for the aiview persona (the server masks them).
 */
export function LogFleetFindingsPanel() {
  const [source, setSource] = useState("");
  return <FleetFindings key={source} source={source} onSource={setSource} />;
}

function FleetFindings({ source, onSource }: { readonly source: string; readonly onSource: (s: string) => void }) {
  const { data, error, rawError, refresh } = useFetchOnMount<LogFleetFindingsAnswer>(() => getLogFleetFindings(source), describeApiError);
  const masked = responsesAreMasked();
  // The file is built from the answer on screen; a state that cannot judge has no rows and no export (an empty file would read as "no finding").
  const exportable = data !== null && data.state === "OK" && data.fleet_findings.length > 0;
  const exportRows = () => {
    if (data && exportable) downloadText(fleetFindingsFileName(new Date(), source), fleetFindingsCsv(data, { masked }));
  };
  if (rawError && isRestricted(rawError)) {
    return <RestrictedPanel area="Fleet log findings" role="Operator" nextStep="Reading the log detection answers needs the Operator role or above." />;
  }
  return (
    <Stack spacing={2} sx={{ maxWidth: 1100 }} data-testid="log-fleet-findings-panel">
      <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>
        One finding when the same new log template appears on several devices of one vendor in one window, such as a vendor update service failing everywhere. The only action is suppressing the template on the listed devices, offered to a writer only.
      </Typography>
      <Stack direction="row" spacing={1.5} alignItems="center" flexWrap="wrap" useFlexGap>
        <TextField select size="small" label="Source" value={source} onChange={(e) => onSource(e.target.value)} sx={{ minWidth: 190 }}
          inputProps={{ "data-testid": "fleet-source" }}>
          <MenuItem value="">all analysed sources</MenuItem>
          <MenuItem value="cp_messages">{sourceLabel("cp_messages")}</MenuItem>
          <MenuItem value="pan_system">{sourceLabel("pan_system")}</MenuItem>
        </TextField>
        <M3Button emphasis="outlined" onClick={refresh}>Refresh</M3Button>
        <Button variant="outlined" size="small" disabled={!exportable} onClick={exportRows} data-testid="fleet-export"
          title={data && exportable ? exportTitle(data) : "Nothing to export: the answer has no rows"} sx={{ textTransform: "none" }}>
          Export shown rows as CSV
        </Button>
        {masked && <StatusChip tone="neutral" dense label="Masked view: device names are pseudonyms" />}
      </Stack>
      <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap data-testid="fleet-threshold">
        <StatusChip tone="warn" label="PROVISIONAL" title="The threshold is provisional until the 2026-12-09 shadow review" />
        <Typography variant="body2">
          {data?.threshold.label ?? "3 devices, 24 h, one vendor; PO 2026-12-01; revisited at the 2026-12-09 shadow review"}
        </Typography>
      </Stack>
      <Typography variant="caption" sx={{ color: m3.onSurfaceVar }} data-testid="fleet-window-note">
        {data?.threshold.window_note ?? "The data is per device-local day, so within 24 hours is read as the same or the neighbouring day."}
      </Typography>
      {error && !data && (
        <StatePanel variant="error" title="Fleet log findings could not be read" body={error}
          action={<M3Button emphasis="outlined" onClick={refresh}>Retry</M3Button>} />
      )}
      {!data && !error && <Typography role="status" sx={{ p: 2 }}>Loading fleet log findings…</Typography>}
      {data && (
        <Stack spacing={1.5}>
          <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
            <Box data-testid="fleet-state"><StatusChip tone={stateTone(data.state)} label={data.state} /></Box>
            <Typography variant="body2" data-testid="fleet-summary">{data.summary}</Typography>
          </Stack>
          {data.state !== "OK" && <Typography variant="body2" data-testid="fleet-state-word">{stateWord(data.state)}</Typography>}
          <Typography variant="caption" sx={{ color: m3.onSurfaceVar }} data-testid="fleet-evidence-age">
            {`Evidence: ${evidenceAge(data)}; window ${data.window.from} to ${data.window.to} (${data.time_basis.toLowerCase().replace("_", "-")} days); P2 switch ${data.p2_enabled ? "on" : "off"}.`}
          </Typography>
          <Typography variant="caption" sx={{ color: m3.onSurfaceVar }} data-testid="fleet-counts">{data.counts}</Typography>
          <Stack spacing={0.25} data-testid="fleet-coverage">
            {data.coverage.map((c) => (
              <Typography key={c.source_key} variant="caption" sx={{ fontFamily: MONO }}>
                {`${sourceLabel(c.source_key)}: ${c.cohort_devices} devices with at least ${c.device_days_needed} indexed days (${c.cohort_devices_needed} needed), ${c.indexed_days} indexed days in the window · ${c.judged ? "judged" : "NOT judged"}`}
              </Typography>
            ))}
          </Stack>
          <Stack spacing={0.25} data-testid="fleet-not-counted">
            {data.state === "OK" ? (
              <>
                <Typography variant="caption" data-testid="fleet-unknown">{data.unknown_text}</Typography>
                {(data.learning_devices ?? 0) > 0 && <Typography variant="caption" data-testid="fleet-learning">{data.learning_text}</Typography>}
              </>
            ) : (
              <Typography variant="caption" data-testid="fleet-not-evaluated">
                {`Devices not counted: not evaluated (state ${data.state}); no device count is available.`}
              </Typography>
            )}
          </Stack>
          {data.state === "OK" && data.fleet_findings.length > 0 && (
            <Table size="small" data-testid="fleet-table">
              <TableHead>
                <TableRow>
                  <TableCell>Template (vocabulary form)</TableCell>
                  <TableCell>Vendor and source</TableCell>
                  <TableCell>S and class</TableCell>
                  <TableCell>Devices that first counted it, of the cohort</TableCell>
                  <TableCell>First counted</TableCell>
                  <TableCell>Trend (days with counts)</TableCell>
                  <TableCell>Highest score</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {data.fleet_findings.map((f) => <FleetRow key={`${f.source_key}|${f.template_id}`} f={f} masked={masked} />)}
              </TableBody>
            </Table>
          )}
          {data.more > 0 && <Typography variant="body2" data-testid="fleet-more">{`${data.more_text ?? `+${data.more} more`} (${data.shown} of ${data.total} shown)`}</Typography>}
        </Stack>
      )}
    </Stack>
  );
}
