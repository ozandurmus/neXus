import { useMemo } from "react";
import Box from "@mui/material/Box";
import Stack from "@mui/material/Stack";
import Tooltip from "@mui/material/Tooltip";
import Typography from "@mui/material/Typography";

import type { LogCoverageAnswer, LogFindingsAnswer } from "../../auth/adminApi";
import { MONO, m3 } from "../../theme/m3Theme";
import type { Tone } from "../../ui-kit/tone";
import { sourceLabel } from "./DeviceLogsPanel";
import { findingTitle } from "./logFindingsModel";
import { CARDS_INCOMPLETE_NOTE, TIMELINE_DAYS, buildTimeline, cardNamesByFinding, serverToday, type TimelineLane } from "./logFindingsTimelineModel";

/**
 * Device > Logs > Findings > timeline (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 9 "Device detail", 7.4,
 * amendment 2026-12-23). One compact line per device-local day of the last seven, newest first: the date, a 24-hour track
 * and the counts. The track draws findings as coloured bars and reboots as markers, on a plain background where logs were
 * read and a hatch where they were not. No word is written inside the track: the legend says it once, hover and keyboard
 * focus give the time span and the reason, and the counts at the right say in words when a day is not fully read. A day
 * with nothing found is one thin line. The two answers are the ones the panel already holds: nothing is fetched here.
 */

const TICKS: readonly (readonly [string, number])[] = [["00", 0], ["06", 25], ["12", 50], ["18", 75], ["24", 100]];
const ROW_PX = 14;
const THIN_PX = 10;
const COLUMNS = "88px minmax(0, 1fr) 200px";

/** The bar colour of a severity; the severity word is in the bar's title and in the day's counts, never colour alone. */
function barFill(tone: Tone): string {
  if (tone === "bad") return m3.error;
  if (tone === "warn") return m3.warning;
  return m3.neutralInk;
}

const FOCUS = { "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: 1 } } as const;
/** A stronger hatch than the chip's: it has to stand apart from the "read" fill on a bar 10 px high, in both themes. */
const HATCH = `repeating-linear-gradient(135deg, transparent 0 4px, ${m3.outline} 4px 5px)`;
const NOT_READ_LOOK = { bgcolor: m3.scLowest, backgroundImage: HATCH } as const;
const READ_LOOK = { bgcolor: m3.scHigh } as const;

/** Scrolls to the finding's card (anchored by its id); a no-op when the card is not on the page. */
export function scrollToFinding(findingId: string): void {
  document.getElementById(`log-finding-${findingId}`)?.scrollIntoView?.({ behavior: "smooth", block: "center" });
}

function Lane({ lane }: { readonly lane: TimelineLane }) {
  const thin = lane.bars.length === 0 && lane.boots.length === 0;
  const height = thin ? THIN_PX : lane.rows * ROW_PX + 4;
  return (
    <Box
      role="group"
      aria-label={`Timeline ${lane.day}`}
      data-testid="timeline-lane"
      data-day={lane.day}
      data-status={lane.status}
      sx={{ display: "grid", gridTemplateColumns: COLUMNS, columnGap: 1, alignItems: "center", py: 0.25, borderTop: `1px solid ${m3.outlineVar}` }}
    >
      <Typography sx={{ fontFamily: MONO, fontSize: 12 }}>{lane.day}</Typography>
      <Box sx={{ position: "relative", height }}>
        <Tooltip title={lane.note}>
          <Box data-testid="timeline-track" role="img" tabIndex={0} aria-label={lane.note}
            sx={{ position: "absolute", inset: 0, borderRadius: 0.5, border: `1px solid ${m3.outlineVar}`, ...NOT_READ_LOOK, ...FOCUS }} />
        </Tooltip>
        {lane.read.map((s) => (
          <Box key={s.key} data-testid="timeline-read" aria-hidden style={{ left: `${s.startPct}%`, width: `${s.widthPct}%` }}
            sx={{ position: "absolute", top: 1, bottom: 1, pointerEvents: "none", ...READ_LOOK }} />
        ))}
        {lane.unread.map((s) => (
          <Tooltip key={s.key} title={s.title}>
            <Box data-testid="timeline-unread" role="img" tabIndex={0} aria-label={s.title} style={{ left: `${s.startPct}%`, width: `${s.widthPct}%` }}
              sx={{ position: "absolute", top: 0, bottom: 0, boxSizing: "border-box", border: `1px dashed ${m3.outline}`, ...NOT_READ_LOOK, ...FOCUS }} />
          </Tooltip>
        ))}
        {lane.unplacedUnread && (
          <Tooltip title={lane.unplacedUnread}>
            <Box data-testid="timeline-unread-unplaced" role="img" tabIndex={0} aria-label={lane.unplacedUnread}
              sx={{ position: "absolute", left: 0, right: 0, bottom: 0, height: 5, borderTop: `1px dashed ${m3.outline}`, ...NOT_READ_LOOK, ...FOCUS }} />
          </Tooltip>
        )}
        {TICKS.slice(1, -1).map(([tick, pct]) => (
          <Box key={tick} aria-hidden sx={{ position: "absolute", top: 0, bottom: 0, left: `${pct}%`, borderLeft: `1px dotted ${m3.outline}`, opacity: 0.5, pointerEvents: "none" }} />
        ))}
        {lane.boots.map((b) => (
          <Tooltip key={b.key} title={`${b.label} (device-local)`}>
            <Box role="img" tabIndex={0} aria-label={b.label} data-testid="timeline-boot" style={{ left: `${b.pct}%` }}
              sx={{ position: "absolute", top: -1, bottom: -1, width: 3, ml: "-1px", bgcolor: m3.onSurface, zIndex: 1, ...FOCUS,
                "&::before": { content: '""', position: "absolute", top: 0, left: -3, borderLeft: "4px solid transparent", borderRight: "5px solid transparent", borderTop: `6px solid ${m3.onSurface}` } }} />
          </Tooltip>
        ))}
        {lane.bars.map((bar) => (
          <Tooltip key={bar.key} title={bar.title}>
            <Box
              component="button"
              type="button"
              aria-label={bar.title}
              data-testid="timeline-bar"
              data-finding={bar.findingId}
              data-severity={bar.severity}
              onClick={() => scrollToFinding(bar.findingId)}
              style={{
                left: `${bar.startPct}%`, width: `${bar.widthPct}%`, top: 2 + bar.row * ROW_PX,
                borderTopLeftRadius: bar.continuesBefore ? 0 : undefined, borderBottomLeftRadius: bar.continuesBefore ? 0 : undefined,
                borderTopRightRadius: bar.continuesAfter ? 0 : undefined, borderBottomRightRadius: bar.continuesAfter ? 0 : undefined,
              }}
              sx={{ position: "absolute", height: ROW_PX - 2, zIndex: 2, m: 0, p: 0, border: `1px solid ${m3.onSurface}`, borderRadius: 0.75, bgcolor: barFill(bar.tone), cursor: "pointer", ...FOCUS }}
            />
          </Tooltip>
        ))}
      </Box>
      <Typography data-testid="timeline-lane-counts" variant="caption" sx={{ color: m3.onSurfaceVar, fontWeight: lane.bars.length > 0 || lane.status !== "READ" ? 600 : 400 }}>
        {lane.counts}
      </Typography>
    </Box>
  );
}

function LegendItem({ label, swatch }: { readonly label: string; readonly swatch: object }) {
  return (
    <Stack direction="row" spacing={0.5} alignItems="center">
      <Box aria-hidden sx={{ width: 14, height: 10, borderRadius: 0.5, border: `1px solid ${m3.outlineVar}`, ...swatch }} />
      <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{label}</Typography>
    </Stack>
  );
}

function Legend() {
  return (
    <Stack direction="row" spacing={2} flexWrap="wrap" useFlexGap data-testid="timeline-legend" sx={{ mt: 0.25 }}>
      <LegendItem label="CRITICAL" swatch={{ bgcolor: m3.error }} />
      <LegendItem label="ATTENTION" swatch={{ bgcolor: m3.warning }} />
      <LegendItem label="other" swatch={{ bgcolor: m3.neutralInk }} />
      <LegendItem label="reboot" swatch={{ width: 3, bgcolor: m3.onSurface }} />
      <LegendItem label="logs read" swatch={READ_LOOK} />
      <LegendItem label="not read, or no log line" swatch={NOT_READ_LOOK} />
    </Stack>
  );
}

export interface LogFindingsTimelineProps {
  readonly findings: LogFindingsAnswer;
  readonly coverage: LogCoverageAnswer;
  /** The server's device-local "today" (yyyy-MM-dd); defaults to the clock read in the server's zone. */
  readonly today?: string;
}

export function LogFindingsTimeline({ findings, coverage, today }: LogFindingsTimelineProps) {
  const day = today ?? serverToday();
  const cardNames = useMemo(() => cardNamesByFinding(findings.cards, findings.cards_complete), [findings.cards, findings.cards_complete]);
  const timeline = useMemo(
    () => buildTimeline(findings.findings, coverage, findingTitle, day, cardNames, sourceLabel),
    [findings.findings, coverage, day, cardNames],
  );
  const basis = coverage.time_basis === "DEVICE_LOCAL" ? "Times are device-local." : `Time basis: ${coverage.time_basis}.`;
  const notes: { readonly id: string; readonly text: string }[] = [];
  if (!timeline.bootsReported) notes.push({ id: "timeline-boots-unknown", text: "Reboots: UNKNOWN (this server does not report them), so none is drawn." });
  if (timeline.bootsTruncated) notes.push({ id: "timeline-boot-truncated", text: "Only the newest reboots are drawn; older ones are not (+ more)." });
  if (timeline.outside > 0) notes.push({ id: "timeline-outside", text: `+${timeline.outside} more outside the ${TIMELINE_DAYS} days shown (not drawn).` });
  if (timeline.unplaced > 0) notes.push({ id: "timeline-unplaced", text: `${timeline.unplaced} item${timeline.unplaced === 1 ? "" : "s"} with an unreadable time ${timeline.unplaced === 1 ? "is" : "are"} not drawn.` });
  if (cardNames.incomplete) notes.push({ id: "timeline-cards-incomplete", text: CARDS_INCOMPLETE_NOTE });
  return (
    <Box data-testid="log-findings-timeline">
      <Typography component="h4" sx={{ fontSize: 14, fontWeight: 650 }}>{`Timeline: last ${TIMELINE_DAYS} days`}</Typography>
      <Typography data-testid="timeline-caption" variant="caption" sx={{ display: "block", color: m3.onSurfaceVar }}>
        {`${basis} Point at or tab to a mark for its time and reason.`}
      </Typography>
      <Legend />
      {timeline.someUnknown && (
        <Typography data-testid="timeline-unknown-note" variant="caption" sx={{ display: "block", fontWeight: 600 }}>
          Some days are not fully read: a quiet day there does not mean nothing happened.
        </Typography>
      )}
      <Box sx={{ display: "grid", gridTemplateColumns: COLUMNS, columnGap: 1, mt: 0.5 }}>
        <span />
        <Box aria-hidden sx={{ position: "relative", height: 16 }}>
          {TICKS.map(([tick, pct]) => (
            <Typography
              key={tick}
              variant="caption"
              sx={{ position: "absolute", left: `${pct}%`, transform: pct === 0 ? "none" : pct === 100 ? "translateX(-100%)" : "translateX(-50%)", fontFamily: MONO, fontSize: 11, color: m3.onSurfaceVar }}
            >
              {tick}
            </Typography>
          ))}
        </Box>
      </Box>
      {timeline.lanes.map((lane) => <Lane key={lane.day} lane={lane} />)}
      {notes.length > 0 && (
        <Box sx={{ borderTop: `1px solid ${m3.outlineVar}`, pt: 0.5 }}>
          {notes.map((n) => <Typography key={n.id} data-testid={n.id} variant="caption" sx={{ display: "block", color: m3.onSurfaceVar }}>{n.text}</Typography>)}
        </Box>
      )}
    </Box>
  );
}
