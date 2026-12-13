import { useEffect, useState } from "react";
import { Alert, Box, Button, MenuItem, Table, TableBody, TableCell, TableHead, TableRow, TextField, Typography } from "@mui/material";
import { getRuleUsageLedgerCalendar, type RuleUsageLedgerCalendar as Calendar, type RuleUsageLedgerCalendarDay, type RuleUsageLedgerGatewayWord } from "../../auth/adminApi";
import { downloadText, toCsv } from "../../ui-kit/csv";
import { plural } from "../../ui-kit/plural";
import { m3 } from "../../theme/m3Theme";
import { policyFailureText } from "./PolicyRuleViewer";
import { ruleUsageLedgerCalendarCsv, ruleUsageLedgerCalendarFileName } from "./ruleUsageLedgerCalendarCsv";

export const CALENDAR_DAY_CHOICES = [35, 60, 90] as const;
/** Gateways drawn in the grid; the rest is "+N more gateways". */
export const CALENDAR_MAX_GATEWAYS = 50;

/** One closed word, said as text and as a mark: colour never carries the meaning alone. UNKNOWN is deliberately not drawn like COVERED or like "no traffic". */
export const CALENDAR_WORDS: Readonly<Record<RuleUsageLedgerGatewayWord, { readonly label: string; readonly mark: string; readonly meaning: string }>> = {
  COVERED: { label: "Covered", mark: "✓", meaning: "at least one uploaded log of that day names this gateway." },
  UNKNOWN: { label: "Unknown", mark: "?", meaning: "the day has an upload, but no row of it names this gateway. The log platform may not have received its traffic. This is not \"covered\" and not \"no traffic\"." },
  NO_UPLOAD: { label: "No upload", mark: "–", meaning: "no log was uploaded for that day, so nothing is known about any gateway." },
};
const WORD_STYLE: Readonly<Record<RuleUsageLedgerGatewayWord, { background: string; color: string; border: string }>> = {
  COVERED: { background: m3.sc, color: m3.onSurface, border: `1px solid ${m3.outline}` },
  UNKNOWN: { background: "transparent", color: m3.onSurface, border: `2px dashed ${m3.outline}` },
  NO_UPLOAD: { background: "transparent", color: m3.onSurfaceVar, border: `1px dotted ${m3.outlineVar}` },
};

export const percent = (ratio: number) => `${(ratio * 100).toLocaleString("en-US", { maximumFractionDigits: 2 })} %`;
/** The ratio line under a day header: the two counts and their quotient, or why there is none. */
export function ratioLine(day: RuleUsageLedgerCalendarDay): string {
  if (day.dayState === "NO_UPLOAD") return "no upload";
  if (day.unattributableRatio === null) return "no rows read";
  return `${day.unattributableRows.toLocaleString("en-US")} of ${plural(day.rows, "row")} unattributable · ${percent(day.unattributableRatio)}`;
}

/**
 * Day calendar per gateway of the rule object usage ledger (amendment section 13), under the Daily uploads panel: for each enrolled gateway of
 * the policy and each of the last days, whether the uploaded logs covered the gateway. Read-only. Under each day the measured share of rows that
 * named no rule of the policy (decision D9); a day is marked DEGRADED only against an installation setting, and none exists yet.
 */
export function RuleUsageLedgerCalendar({ policy }: { policy: string }) {
  const [days, setDays] = useState<number>(CALENDAR_DAY_CHOICES[0]);
  const [data, setData] = useState<Calendar | null>(null), [failure, setFailure] = useState("");
  useEffect(() => {
    let active = true; setData(null); setFailure("");
    if (!policy) return;
    getRuleUsageLedgerCalendar(policy, days).then(answer => { if (active) setData(answer); })
      .catch(reason => { if (active) setFailure(policyFailureText(reason, "The gateway calendar could not be read.")); });
    return () => { active = false; };
  }, [policy, days]);
  if (!policy) return null;
  // The instant is taken once, at the click; the builder and the file name never read the clock. The file is made from the answer on screen.
  const onExport = () => {
    if (!data) return;
    const exportedAt = new Date();
    downloadText(ruleUsageLedgerCalendarFileName(policy, exportedAt), toCsv(ruleUsageLedgerCalendarCsv(data, { policyId: policy, exportedAt })));
  };

  const shown = data ? data.gateways.slice(0, CALENDAR_MAX_GATEWAYS) : [];
  const more = data ? data.moreGateways + Math.max(0, data.gateways.length - CALENDAR_MAX_GATEWAYS) : 0;
  return <Box role="region" aria-label="Gateway day calendar" data-ledger-calendar sx={{ my: 3, p: 2, border: `1px solid ${m3.outlineVar}`, borderRadius: 2 }}>
    <Typography variant="h6">Gateway day calendar</Typography>
    <Typography variant="body2">For each enrolled gateway of this policy and each ledger day: whether the uploaded logs of that day named the gateway. Days are cut in the ledger time zone{data ? ` (${data.timezone})` : ""}, newest first.</Typography>
    <TextField select size="small" label="Days shown" value={days} sx={{ mt: 1, minWidth: 140 }} onChange={e => setDays(Number(e.target.value))}>
      {CALENDAR_DAY_CHOICES.map(n => <MenuItem key={n} value={n}>{n} days</MenuItem>)}
    </TextField>
    {failure && <Alert severity="error" sx={{ mt: 1 }}>{failure}</Alert>}
    {!data && !failure && <Typography role="status" sx={{ mt: 1 }}>Reading the gateway calendar…</Typography>}
    {data && data.daysHeld === 0 && <Typography sx={{ mt: 1 }} data-calendar-empty>No day is held for this policy yet.</Typography>}
    {data && data.daysHeld > 0 && <Box sx={{ mt: 1 }}>
      <Button size="small" variant="outlined" onClick={onExport} aria-label="Export the gateway day calendar as CSV" data-calendar-export>Export CSV</Button>
    </Box>}
    {data && data.daysHeld > 0 && data.gateways.length === 0 && <Typography sx={{ mt: 1 }} data-calendar-no-gateways>This policy has no enrolled gateway, so no day can cover one.</Typography>}
    {data && data.daysHeld > 0 && shown.length > 0 && <>
      <Typography sx={{ mt: 1 }} data-calendar-held>{plural(data.daysHeld, "day")} held within the last {data.daysRequested} days · {plural(data.gatewayCount, "enrolled gateway")}</Typography>
      <Box sx={{ overflow: "auto", mt: 1 }}>
        <Table size="small" aria-label="Gateway coverage by day" sx={{ width: "max-content" }}>
          <TableHead><TableRow>
            <TableCell sx={{ position: "sticky", left: 0, background: m3.surface, zIndex: 1 }}>Gateway</TableCell>
            {data.ledgerDays.map(day => <TableCell key={day.ledgerDay} data-calendar-day={day.ledgerDay} sx={{ minWidth: 112, verticalAlign: "top" }}>
              <div>{day.ledgerDay}</div>
              {day.open && <Typography variant="caption" display="block">day not ended</Typography>}
              {day.sealed && <Typography variant="caption" display="block">sealed</Typography>}
              <Typography variant="caption" display="block" data-calendar-ratio sx={{ whiteSpace: "normal" }}>{ratioLine(day)}</Typography>
              {day.dayQuality === "DEGRADED" && <Typography variant="caption" display="block" data-calendar-degraded><strong>DEGRADED</strong></Typography>}
            </TableCell>)}
          </TableRow></TableHead>
          <TableBody>{shown.map((gateway, index) => <TableRow key={gateway.deviceId} data-calendar-gateway={gateway.deviceId}>
            <TableCell component="th" scope="row" sx={{ position: "sticky", left: 0, background: m3.surface, zIndex: 1 }}>{gateway.name || gateway.deviceId}</TableCell>
            {data.ledgerDays.map(day => {
              const word = day.gatewayWords[index] ?? "UNKNOWN", known = CALENDAR_WORDS[word];
              // A word this screen does not know is shown as UNKNOWN, never as covered.
              const said = known ?? CALENDAR_WORDS.UNKNOWN;
              return <TableCell key={day.ledgerDay} data-calendar-cell={known ? word : "UNKNOWN"} title={`${gateway.name || gateway.deviceId}, ${day.ledgerDay}: ${said.label}`}
                sx={{ textAlign: "center", ...WORD_STYLE[known ? word : "UNKNOWN"] }}>
                <span aria-hidden="true">{said.mark} </span>{said.label}
              </TableCell>;
            })}
          </TableRow>)}</TableBody>
        </Table>
      </Box>
      {more > 0 && <Typography variant="body2" data-calendar-more>+{more} more {more === 1 ? "gateway" : "gateways"} not shown.</Typography>}
      <Box component="dl" data-calendar-legend sx={{ mt: 1.5, mb: 0 }} aria-label="Legend">
        {(Object.keys(CALENDAR_WORDS) as RuleUsageLedgerGatewayWord[]).map(word => <Box key={word} sx={{ display: "flex", gap: 1 }}>
          <Typography component="dt" variant="body2" sx={{ minWidth: 96 }}><strong>{CALENDAR_WORDS[word].mark} {CALENDAR_WORDS[word].label}</strong></Typography>
          <Typography component="dd" variant="body2" sx={{ m: 0 }}>{CALENDAR_WORDS[word].meaning}</Typography>
        </Box>)}
      </Box>
      <Typography variant="caption" display="block" sx={{ mt: 1 }} data-calendar-ratio-note>
        Under each day: the rows read from that day's uploads that named no rule of this policy, as a count and its share of all rows read.
        {data.degradedAboveRatio === null ? " No limit is set for this share, so no day is marked degraded." : ` A day above ${percent(data.degradedAboveRatio)} is marked DEGRADED.`}
      </Typography>
    </>}
  </Box>;
}
