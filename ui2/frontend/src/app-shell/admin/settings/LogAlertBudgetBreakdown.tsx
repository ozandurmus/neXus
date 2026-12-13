import Box from "@mui/material/Box";
import Stack from "@mui/material/Stack";
import Table from "@mui/material/Table";
import TableBody from "@mui/material/TableBody";
import TableCell from "@mui/material/TableCell";
import TableHead from "@mui/material/TableHead";
import TableRow from "@mui/material/TableRow";
import Typography from "@mui/material/Typography";

import { StatusChip } from "../../../ui-kit/M3Widgets";
import type { LogAlertBudgetAnswer, LogBudgetCardCount, LogBudgetLayer, LogBudgetSpread, LogBudgetVendor } from "./logBudgetApi";

/** Words for the states the server may answer; a vendor or layer that cannot be counted is never shown as 0. */
const NOT_EVALUABLE = "NOT_EVALUABLE";

function sentence(text: string): string {
  const t = text.trim();
  return t.length ? t.charAt(0).toUpperCase() + t.slice(1) : t;
}

function num(value: number | null | undefined): string {
  return value === null || value === undefined ? NOT_EVALUABLE : String(value);
}

/** Most card ids listed under the layer line; the rest print as "+N more". */
const CARD_LINES_CAP = 10;

function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? "" : "s"}`;
}

/** A layer's count: layer C counts cards (never 0 when it could not be read); layers A and B count findings. */
function layerText(l: LogBudgetLayer): string {
  if (l.layer === "C" && typeof l.findings === "number") {
    if (l.state === "COUNTED") return plural(l.findings, "card");
    if (l.state === "PARTIAL") return `at least ${plural(l.findings, "card")} (read limit reached)`;
  }
  return l.findings === null || l.findings === undefined ? l.state : String(l.findings);
}

/** One line per card id, its severities in the order the server sent them: "card.memory.dimm: 3 ATTENTION, 1 CRITICAL". */
function cardLines(byCard: readonly LogBudgetCardCount[], partial: boolean): { readonly lines: string[]; readonly more: number } {
  const grouped = new Map<string, string[]>();
  for (const c of byCard) grouped.set(c.card_id, [...(grouped.get(c.card_id) ?? []), `${partial ? "at least " : ""}${c.cards} ${c.severity}`]);
  const all = Array.from(grouped, ([id, parts]) => `${id}: ${parts.join(", ")}`);
  return { lines: all.slice(0, CARD_LINES_CAP), more: Math.max(0, all.length - CARD_LINES_CAP) };
}

function spreadCells(spread: LogBudgetSpread | undefined) {
  return [spread?.median, spread?.p90, spread?.max].map((v, i) => (
    <TableCell key={i} align="right">{num(v)}</TableCell>
  ));
}

function VendorRow({ v }: { readonly v: LogBudgetVendor }) {
  const evaluable = v.state === "EVALUABLE";
  return (
    <TableRow data-testid={`log-alert-budget-vendor-${v.vendor}`} data-state={v.state}>
      <TableCell>
        <Stack direction="row" spacing={1} alignItems="center">
          <span>{v.vendor === "UNKNOWN" ? "UNKNOWN" : v.label}</span>
          {!evaluable && <StatusChip tone="unknown" label={NOT_EVALUABLE} dense />}
        </Stack>
      </TableCell>
      <TableCell align="right">{v.devices_with_coverage}</TableCell>
      <TableCell align="right">{v.findings}</TableCell>
      <TableCell align="right">{v.share_percent === null || v.share_percent === undefined ? "no findings" : `${v.share_percent.toFixed(1)} %`}</TableCell>
      {spreadCells(evaluable ? v.per_device_day : undefined)}
      {spreadCells(evaluable ? v.per_device_week : undefined)}
    </TableRow>
  );
}

/** The bars of the per-day series; the budget is a line across them and a day over it is marked with a word, not only a colour. */
function DayBars({ answer }: { readonly answer: LogAlertBudgetAnswer }) {
  const days = answer.fleet_per_day ?? [];
  if (days.length === 0) return null;
  const limit = answer.budget.fleet_day;
  const top = Math.max(limit, ...days.map((d) => d.findings), 1);
  const height = 72;
  const first = days[0]?.day;
  const last = days[days.length - 1]?.day;
  return (
    <Stack spacing={0.5} data-testid="log-alert-budget-days">
      <Box sx={{ position: "relative", height, display: "flex", alignItems: "flex-end", gap: "2px", borderBottom: 1, borderColor: "divider" }}>
        {days.map((d) => (
          <Box
            key={d.day}
            data-testid={`log-alert-budget-day-${d.day}`}
            data-over={d.over_budget ? "true" : "false"}
            title={`${d.day}: ${d.findings} findings${d.over_budget ? ` (over the fleet-day budget of ${limit})` : ""}`}
            sx={{
              flex: 1,
              minWidth: 2,
              height: `${Math.max(d.findings > 0 ? 2 : 0, (d.findings / top) * height)}px`,
              bgcolor: d.over_budget ? "warning.main" : "text.disabled",
              borderRadius: "1px 1px 0 0",
            }}
          />
        ))}
        <Box
          data-testid="log-alert-budget-day-limit"
          sx={{ position: "absolute", left: 0, right: 0, bottom: `${(limit / top) * height}px`, borderTop: "1px dashed", borderColor: "text.secondary" }}
        />
      </Box>
      <Stack direction="row" justifyContent="space-between">
        <Typography variant="caption" color="text.secondary">{first}</Typography>
        <Typography variant="caption" color="text.secondary">{`dashed line: fleet-day budget of ${limit}`}</Typography>
        <Typography variant="caption" color="text.secondary">{last}</Typography>
      </Stack>
    </Stack>
  );
}

/**
 * Where the findings of the window come from (design section 6.2 item 2): per vendor, layer, kind and severity and per day.
 * Display only. An older server answers none of these keys: then one sentence says so and nothing is invented.
 */
export function LogAlertBudgetBreakdown({ answer }: { readonly answer: LogAlertBudgetAnswer }) {
  if (!answer.by_vendor) {
    return (
      <Typography variant="caption" color="text.secondary" data-testid="log-alert-budget-no-breakdown">
        This server does not report the breakdown by vendor, layer and kind
      </Typography>
    );
  }
  const days = answer.breakdown_window_days;
  const over = answer.days_over_budget ?? [];
  const limit = answer.budget.fleet_day;
  const other = answer.other_kinds ?? null;
  const kinds = answer.by_kind ?? [];
  const layerC = (answer.by_layer ?? []).find((l) => l.layer === "C");
  const cards = layerC && (layerC.state === "COUNTED" || layerC.state === "PARTIAL")
    ? cardLines(answer.by_card ?? [], layerC.state === "PARTIAL")
    : { lines: [], more: 0 };
  return (
    <Stack spacing={1.5} data-testid="log-alert-budget-breakdown">
      <Typography variant="subtitle2" component="h4">
        {`Where the findings come from: last ${days ?? "?"} days${answer.breakdown_since && answer.breakdown_until ? ` (${answer.breakdown_since} to ${answer.breakdown_until})` : ""}`}
      </Typography>
      {answer.by_vendor_counts && (
        <Typography variant="caption" color="text.secondary" data-testid="log-alert-budget-vendor-counts">{sentence(answer.by_vendor_counts)}</Typography>
      )}
      <Box sx={{ overflowX: "auto" }}>
        <Table size="small" aria-label="Findings per vendor">
          <TableHead>
            <TableRow>
              <TableCell rowSpan={2}>Vendor</TableCell>
              <TableCell rowSpan={2} align="right">Devices with coverage</TableCell>
              <TableCell rowSpan={2} align="right">Findings</TableCell>
              <TableCell rowSpan={2} align="right">Share</TableCell>
              <TableCell colSpan={3} align="center">Per device-day</TableCell>
              <TableCell colSpan={3} align="center">Per device-week</TableCell>
            </TableRow>
            <TableRow>
              {["Median", "p90", "Max", "Median", "p90", "Max"].map((h, i) => <TableCell key={i} align="right">{h}</TableCell>)}
            </TableRow>
          </TableHead>
          <TableBody>
            {answer.by_vendor.map((v) => <VendorRow key={v.vendor} v={v} />)}
          </TableBody>
        </Table>
      </Box>

      <Typography variant="body2" data-testid="log-alert-budget-layers">
        {(answer.by_layer ?? []).map((l) => `Layer ${l.layer}: ${layerText(l)}`).join(" · ")}
        {answer.by_severity && answer.by_severity.length > 0
          ? ` · ${answer.by_severity.map((s) => `${s.severity}: ${s.findings}`).join(" · ")}`
          : ""}
      </Typography>
      {(cards.lines.length > 0 || cards.more > 0) && (
        <Stack component="ul" spacing={0.25} sx={{ listStyle: "none", m: 0, p: 0 }} data-testid="log-alert-budget-cards">
          {cards.lines.map((line) => (
            <Typography key={line} component="li" variant="body2" data-testid="log-alert-budget-card-line">{line}</Typography>
          ))}
          {cards.more > 0 && (
            <Typography component="li" variant="body2" color="text.secondary" data-testid="log-alert-budget-cards-more">{`+${cards.more} more`}</Typography>
          )}
        </Stack>
      )}
      {answer.by_layer_counts && (
        <Typography variant="caption" color="text.secondary" data-testid="log-alert-budget-layer-counts">{sentence(answer.by_layer_counts)}</Typography>
      )}

      <Stack spacing={0.5}>
        <Typography variant="body2" sx={{ fontWeight: 600 }}>Top finding kinds</Typography>
        {kinds.length === 0 && <Typography variant="body2" color="text.secondary" data-testid="log-alert-budget-no-kinds">No findings of ATTENTION or higher in the window</Typography>}
        <Stack component="ul" spacing={0.25} sx={{ listStyle: "none", m: 0, p: 0 }} data-testid="log-alert-budget-kinds">
          {kinds.map((k) => (
            <Typography key={k.kind} component="li" variant="body2" data-testid={`log-alert-budget-kind-${k.kind}`}>
              {`${k.kind}: ${k.findings} (layer ${k.layer})`}
            </Typography>
          ))}
          {other && other.kinds > 0 && (
            <Typography component="li" variant="body2" color="text.secondary" data-testid="log-alert-budget-kinds-more">
              {`+${other.kinds} more: ${other.label}, ${other.findings} findings`}
            </Typography>
          )}
        </Stack>
        {answer.by_kind_counts && (
          <Typography variant="caption" color="text.secondary" data-testid="log-alert-budget-kind-counts">{sentence(answer.by_kind_counts)}</Typography>
        )}
      </Stack>

      <Stack spacing={0.5}>
        <Typography variant="body2" sx={{ fontWeight: 600 }}>Findings per day, whole fleet</Typography>
        <DayBars answer={answer} />
        <Typography variant="body2" data-testid="log-alert-budget-over-days">
          {over.length === 0
            ? `No day in the window is over the fleet-day budget of ${limit}`
            : `Days over the fleet-day budget of ${limit}: ${over.join(", ")}`}
        </Typography>
        {answer.fleet_per_day_counts && (
          <Typography variant="caption" color="text.secondary">{sentence(answer.fleet_per_day_counts)}</Typography>
        )}
      </Stack>
    </Stack>
  );
}
