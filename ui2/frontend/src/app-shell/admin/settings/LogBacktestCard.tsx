import { useCallback, useEffect, useRef, useState } from "react";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import CardContent from "@mui/material/CardContent";
import Stack from "@mui/material/Stack";
import Table from "@mui/material/Table";
import TableBody from "@mui/material/TableBody";
import TableCell from "@mui/material/TableCell";
import TableHead from "@mui/material/TableHead";
import TableRow from "@mui/material/TableRow";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import type { ApiError } from "../../../auth/adminApi";
import { M3Button, StatusChip } from "../../../ui-kit/M3Widgets";
import { RestrictedPanel, StatePanel, isRestricted } from "../../../ui-kit/States";
import { MONO, m3 } from "../../../theme/m3Theme";
import { BACKTEST_DEFAULT_DAYS, BACKTEST_MAX_DAYS, getLogBacktest, type BacktestVendor, type LogBacktestAnswer } from "./logBacktestApi";
import {
  DIFFERENT_EVIDENCE_SENTENCE, UNKNOWN_WORD, budgetVerdict, capped, distText, hasDifference, layerCLine, parseDays, truncationSentence, vendorLabel,
} from "./logBacktestModel";

const FLEET_DAY_ROWS = 10;

function errorOf(err: unknown): { readonly message: string; readonly code: string | null } {
  const e = err as ApiError | undefined;
  const body = (e?.body ?? {}) as { message?: string; code?: string; error?: string };
  const code = body.code ?? body.error ?? null;
  if (typeof body.message === "string") return { message: body.message, code };
  return { message: `request failed${e?.status ? ` (status ${e.status})` : ""}`, code };
}

function Distributions({ vendors }: { readonly vendors: readonly BacktestVendor[] }) {
  return (
    <Stack spacing={0.5}>
      <Typography variant="subtitle2">Findings per device-day and per device-week</Typography>
      <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
        A device-day is one device and one source on one day with stored evidence counts. A device-week is a device with at least one
        replayed device-day in a 7-day week that was fully replayed. Layer B is replayed; layer A is stored, not replayed; layer C
        cards are derived from the stored layer A rows and are not findings.
      </Typography>
      <Table size="small" data-testid="backtest-distribution">
        <TableHead>
          <TableRow>
            <TableCell>Vendor and layer</TableCell>
            <TableCell>Per device-day, all severities</TableCell>
            <TableCell>Per device-day, ATTENTION or higher</TableCell>
            <TableCell>Per device-week, all severities</TableCell>
            <TableCell>Per device-week, ATTENTION or higher</TableCell>
          </TableRow>
        </TableHead>
        <TableBody>
          {vendors.flatMap((v) => {
            const b = v.layer_b;
            const a = v.layer_a;
            const key = v.vendor;
            const rows = [
              (
                <TableRow key={`${key}-b`} data-testid={`backtest-row-${key}-b`}>
                  <TableCell>{`${vendorLabel(key)}: layer B, replayed (${v.device_days_evaluated} device-days)`}</TableCell>
                  <TableCell>{distText(b?.per_device_day_all_severities, "device-day")}</TableCell>
                  <TableCell>{distText(b?.per_device_day_attention_or_higher, "device-day")}</TableCell>
                  <TableCell>{distText(b?.per_device_week_all_severities, "device-week")}</TableCell>
                  <TableCell>{distText(b?.per_device_week_attention_or_higher, "device-week")}</TableCell>
                </TableRow>
              ),
              (
                <TableRow key={`${key}-a`} data-testid={`backtest-row-${key}-a`}>
                  <TableCell>
                    {`${vendorLabel(key)}: layer A, stored, not replayed`}
                    {a && a.device_days_unknown > 0 ? ` (${a.device_days_unknown} device-days ${UNKNOWN_WORD}: coverage not evaluated)` : ""}
                  </TableCell>
                  <TableCell>{distText(a?.per_device_day_all_severities, "device-day")}</TableCell>
                  <TableCell>{distText(a?.per_device_day_attention_or_higher, "device-day")}</TableCell>
                  <TableCell>{distText(a?.per_device_week_all_severities, "device-week")}</TableCell>
                  <TableCell>{distText(a?.per_device_week_attention_or_higher, "device-week")}</TableCell>
                </TableRow>
              ),
            ];
            return rows;
          })}
        </TableBody>
      </Table>
      {vendors.map((v) => {
        const line = layerCLine(v.layer_c);
        return line ? (
          <Typography key={`${v.vendor}-c`} variant="body2" data-testid={`backtest-layer-c-${v.vendor}`}>
            {`${vendorLabel(v.vendor)}: ${line}`}
          </Typography>
        ) : null;
      })}
    </Stack>
  );
}

function Comparison({ vendors }: { readonly vendors: readonly BacktestVendor[] }) {
  const shown = vendors.filter((v) => v.comparison);
  const differs = shown.some(hasDifference);
  return (
    <Stack spacing={0.5} data-testid="backtest-comparison">
      <Typography variant="subtitle2">Replay against the stored layer B findings</Typography>
      <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
        Each figure counts layer B findings by finding id: SAME has the same id and severity in both; REPLAY_ONLY only the replay gives it;
        STORED_ONLY is only stored; SEVERITY_DIFFERS has the same id and another severity.
      </Typography>
      <Table size="small">
        <TableHead>
          <TableRow>
            <TableCell>Vendor</TableCell>
            <TableCell align="right">SAME</TableCell>
            <TableCell align="right">REPLAY_ONLY</TableCell>
            <TableCell align="right">STORED_ONLY</TableCell>
            <TableCell align="right">SEVERITY_DIFFERS</TableCell>
            <TableCell>Device-days</TableCell>
          </TableRow>
        </TableHead>
        <TableBody>
          {shown.map((v) => {
            const c = v.comparison!;
            const none = c.device_days_not_compared > 0;
            return (
              <TableRow key={v.vendor} data-testid={`backtest-comparison-${v.vendor}`}>
                <TableCell>{vendorLabel(v.vendor)}</TableCell>
                <TableCell align="right" sx={{ fontFamily: MONO }}>{c.SAME}</TableCell>
                <TableCell align="right" sx={{ fontFamily: MONO }}>{c.REPLAY_ONLY}</TableCell>
                <TableCell align="right" sx={{ fontFamily: MONO }}>{c.STORED_ONLY}</TableCell>
                <TableCell align="right" sx={{ fontFamily: MONO }}>{c.SEVERITY_DIFFERS}</TableCell>
                <TableCell>
                  {`${c.device_days_identical} identical, ${c.device_days_differing} differing`}
                  {none ? `, ${c.device_days_not_compared} ${UNKNOWN_WORD} (stored findings not fully read)` : ""}
                </TableCell>
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
      {differs && (
        <Typography variant="body2" data-testid="backtest-different-evidence">{DIFFERENT_EVIDENCE_SENTENCE}</Typography>
      )}
      {shown.some((v) => (v.catalog_training_overlap_device_days ?? 0) > 0) && (
        <Typography variant="caption" sx={{ color: m3.onSurfaceVar }} data-testid="backtest-overlap">
          {`${shown.reduce((n, v) => n + (v.catalog_training_overlap_device_days ?? 0), 0)} device-days lie inside the catalog's own training window; the inputs read from the catalog itself may have seen those days.`}
        </Typography>
      )}
    </Stack>
  );
}

function Budget({ answer }: { readonly answer: LogBacktestAnswer }) {
  const b = answer.budget;
  if (!b) return null;
  const verdict = budgetVerdict(answer);
  const days = answer.fleet_days ?? [];
  const shownDays = days.slice(-FLEET_DAY_ROWS);
  const withCards = shownDays.some((d) => d.layer_c_cards !== undefined);
  return (
    <Stack spacing={0.75} data-testid="backtest-budget">
      <Typography variant="subtitle2">{`Alert budget (${b.status})`}</Typography>
      <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{b.counts}</Typography>
      <Typography variant="body2" data-testid="backtest-budget-numbers">
        {`Budget: median at most ${b.median_device_week} and 95th percentile at most ${b.p95_device_week} per device-week; at most ${b.fleet_day} per fleet day.`}
      </Typography>
      <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
        <StatusChip tone={verdict.tone} dense label={verdict.tone === "unknown" ? UNKNOWN_WORD : verdict.tone === "warn" ? "over budget" : "within budget"} />
        <Typography variant="body2" data-testid="backtest-budget-verdict">{`The replayed window is ${verdict.word}.`}</Typography>
      </Stack>
      <Typography variant="body2" data-testid="backtest-budget-observed">
        {`Observed: ${distText(b.device_week_observed, "device-week")}; busiest fleet day ${b.max_fleet_day_observed ?? UNKNOWN_WORD}.`}
      </Typography>
      <Typography variant="body2" data-testid="backtest-days-over">
        {b.fleet_days_over_budget.length
          ? `Fleet days over the budget (${b.fleet_days_over_budget.length}): ${capped(b.fleet_days_over_budget, 10)}`
          : "No fully replayed fleet day is over the budget."}
      </Typography>
      {b.weeks_over_budget.length > 0 && (
        <Typography variant="body2" data-testid="backtest-weeks-over">
          {`Weeks over the budget (${b.weeks_over_budget.length}): ${capped(b.weeks_over_budget.map((w) => `${w.from} to ${w.to} (median ${w.median_device_week}, p95 ${w.p95_device_week})`), 4)}`}
        </Typography>
      )}
      {shownDays.length > 0 && (
        <Table size="small" data-testid="backtest-fleet-days">
          <TableHead>
            <TableRow>
              <TableCell>Day</TableCell>
              <TableCell align="right">Layer B replayed (all severities)</TableCell>
              <TableCell align="right">Layer A stored (all severities)</TableCell>
              <TableCell align="right">ATTENTION or higher (A and B)</TableCell>
              {withCards && <TableCell align="right">Layer C cards (derived, not in the budget)</TableCell>}
            </TableRow>
          </TableHead>
          <TableBody>
            {shownDays.map((d) => (
              <TableRow key={d.day} data-testid={`backtest-day-${d.day}`}>
                <TableCell>{d.day}</TableCell>
                <TableCell align="right" sx={{ fontFamily: MONO }}>{d.complete ? d.layer_b_replayed : UNKNOWN_WORD}</TableCell>
                <TableCell align="right" sx={{ fontFamily: MONO }}>{d.complete ? d.layer_a_stored : UNKNOWN_WORD}</TableCell>
                <TableCell align="right" sx={{ fontFamily: MONO }}>{d.complete ? d.attention_or_higher : UNKNOWN_WORD}</TableCell>
                {withCards && (
                  <TableCell align="right" sx={{ fontFamily: MONO }} data-testid={`backtest-day-c-${d.day}`}>
                    {d.complete && d.layer_c_cards !== null && d.layer_c_cards !== undefined ? d.layer_c_cards : UNKNOWN_WORD}
                  </TableCell>
                )}
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      {days.length > shownDays.length && (
        <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{`+${days.length - shownDays.length} more days (the newest ${FLEET_DAY_ROWS} are shown)`}</Typography>
      )}
    </Stack>
  );
}

/**
 * The Replay check card on the "Log detection phases" screen (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md sections 6.2 and 6.3;
 * `GET /api/v2/log-findings/backtest`). A Run button replays layer B over the last N complete days of stored evidence without
 * storing anything, then shows per vendor the findings per device-day and per device-week against the PROVISIONAL alert budget and
 * whether the replay reproduces the stored layer B findings. The run is bounded; a truncated run says so. UNKNOWN is never shown as 0.
 * Operation Admin and Security Admin only. Nothing runs until the button is pressed.
 */
export function LogBacktestCard() {
  const [daysText, setDaysText] = useState(String(BACKTEST_DEFAULT_DAYS));
  const [answer, setAnswer] = useState<LogBacktestAnswer | null>(null);
  const [restricted, setRestricted] = useState(false);
  const [error, setError] = useState<{ message: string; code: string | null } | null>(null);
  const [busy, setBusy] = useState(false);
  const seqRef = useRef(0);
  const days = parseDays(daysText);

  useEffect(() => () => { seqRef.current += 1; }, []);

  const run = useCallback(() => {
    if (days === null) return;
    const seq = ++seqRef.current;
    setBusy(true);
    setError(null);
    getLogBacktest(days)
      .then((res) => {
        if (seqRef.current !== seq) return;
        setRestricted(false);
        setAnswer(res);
      })
      .catch((err) => {
        if (seqRef.current !== seq) return;
        if (isRestricted(err)) {
          setRestricted(true);
          return;
        }
        setError(errorOf(err));
      })
      .finally(() => {
        if (seqRef.current === seq) setBusy(false);
      });
  }, [days]);

  if (restricted) {
    return (
      <Box data-testid="log-backtest-card">
        <RestrictedPanel area="Replay check" role="Operation Admin"
          nextStep="Running the replay needs the Operation Admin or Security Admin role." />
      </Box>
    );
  }

  const truncation = answer ? truncationSentence(answer) : null;
  return (
    <Card variant="outlined" data-testid="log-backtest-card">
      <CardContent>
        <Stack spacing={2}>
          <Typography variant="h6" component="h3">Replay check</Typography>
          <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>
            Replays layer B over the last days of stored evidence and compares the result with the stored findings. Nothing is stored,
            changed or deleted. It is a heavy read: it is bounded in time and says so when it is cut short.
          </Typography>
          <Stack direction="row" spacing={1.5} alignItems="center" flexWrap="wrap" useFlexGap>
            <TextField size="small" label="Days to replay" value={daysText} onChange={(e) => setDaysText(e.target.value)}
              error={days === null} sx={{ width: 160 }}
              helperText={days === null ? `A whole number from 1 to ${BACKTEST_MAX_DAYS}` : `1 to ${BACKTEST_MAX_DAYS}`}
              inputProps={{ inputMode: "numeric", "aria-label": "Days to replay", "data-testid": "backtest-days" }} />
            <M3Button emphasis="filled" disabled={busy || days === null} onClick={run}>{busy ? "Replaying…" : "Run replay"}</M3Button>
          </Stack>
          {error && (
            <StatePanel variant="error" announce="status" title="The replay could not be run" body={error.message} code={error.code} />
          )}
          {answer && answer.status === "NOT_EVALUABLE" && (
            <Typography variant="body2" data-testid="backtest-not-evaluable">
              {`Not evaluable (${answer.reason ?? UNKNOWN_WORD}): ${answer.reason_text ?? "the replay has nothing to compare."} No figure below is 0; there are none.`}
            </Typography>
          )}
          {answer && answer.status === "OK" && (
            <Stack spacing={2} data-testid="backtest-result">
              <Typography variant="body2" data-testid="backtest-counts">
                {`${answer.window_from} to ${answer.window_to} (${answer.days_requested} days), catalog ${answer.catalog_version ?? UNKNOWN_WORD}: `
                  + `${answer.device_days_evaluated ?? UNKNOWN_WORD} of ${answer.device_days_total ?? UNKNOWN_WORD} device-days replayed, `
                  + `${answer.days_complete ?? UNKNOWN_WORD} days fully replayed. ${answer.counts}.`}
              </Typography>
              {truncation && (
                <StatePanel variant="error" announce="status" title="The replay is truncated" body={truncation} />
              )}
              {(answer.device_days_failed ?? 0) > 0 && (
                <Typography variant="body2" data-testid="backtest-failed">
                  {`${answer.device_days_failed} device-days could not be replayed; their days show ${UNKNOWN_WORD}.`}
                </Typography>
              )}
              <Distributions vendors={(answer.vendors ?? []).filter((v) => v.layer_b !== null)} />
              <Comparison vendors={answer.vendors ?? []} />
              <Budget answer={answer} />
            </Stack>
          )}
        </Stack>
      </CardContent>
    </Card>
  );
}
