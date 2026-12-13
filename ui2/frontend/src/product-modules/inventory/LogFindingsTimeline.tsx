import { useMemo, useState } from "react";
import Box from "@mui/material/Box";
import Stack from "@mui/material/Stack";
import Typography from "@mui/material/Typography";

import type { LogCoverageAnswer, LogFindingsAnswer } from "../../auth/adminApi";
import { TONE_COLORS } from "../../ui-kit/tone";
import { MONO, m3 } from "../../theme/m3Theme";
import { sourceLabel } from "./DeviceLogsPanel";
import { findingTitle, severityTone } from "./logFindingsModel";
import { CARDS_INCOMPLETE_NOTE, TIMELINE_DAYS, buildTimeline, cardNamesByFinding, serverToday, type TimelineCell, type TimelineLane, type TimelineSource, type TimelineStretch } from "./logFindingsTimelineModel";

/**
 * Device > Logs > Findings > timeline (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 9 "Device detail", 7.4, 3.4 rule 1).
 * One lane per device-local day of the last seven, newest first: a 24-hour axis with the findings as bars and the stored
 * kern.boot anchors as markers, and under it the day's coverage windows, one sub-row per source: a window with a stored
 * line-time span is a stretch of the same axis (clipped to the day, drawn on both days across midnight); a window without
 * one is a cell labelled "clock position UNKNOWN", never placed on the axis. A day without a coverage row is UNKNOWN. UNKNOWN is a hatch
 * and a word, never only a colour; nothing here says a device is healthy. The two answers are the ones the panel already
 * holds: nothing is fetched here. Only a finding bar is clickable: it scrolls to the finding's card.
 */

const TICKS: readonly (readonly [string, number])[] = [["00", 0], ["06", 25], ["12", 50], ["18", 75], ["24", 100]];
const ROW_PX = 20;
const LABEL_PX = 150;

/** The hatch of an UNKNOWN stretch: diagonal strokes over the surface. */
const HATCH = `repeating-linear-gradient(135deg, ${m3.outline} 0, ${m3.outline} 1px, transparent 1px, transparent 6px)`;

/** Scrolls to the finding's card (anchored by its id); a no-op when the card is not on the page. */
export function scrollToFinding(findingId: string): void {
  document.getElementById(`log-finding-${findingId}`)?.scrollIntoView?.({ behavior: "smooth", block: "center" });
}

function WindowCell({ cell }: { readonly cell: TimelineCell }) {
  return (
    <Box
      data-testid="timeline-window"
      data-state={cell.state}
      data-evaluated={cell.evaluated ? "true" : "false"}
      data-hatched={cell.evaluated ? "false" : "true"}
      title={cell.title}
      aria-label={`${cell.text}: ${cell.title}`}
      style={cell.evaluated ? undefined : { backgroundImage: HATCH }}
      sx={{
        px: 0.75, py: 0.125, fontSize: 11, fontFamily: MONO, borderRadius: 0.75, color: m3.onSurface,
        bgcolor: cell.evaluated ? m3.scHigh : m3.scLow,
        border: `1px ${cell.evaluated ? "solid" : "dashed"} ${m3.outline}`, fontWeight: cell.evaluated ? 400 : 650,
      }}
    >
      {cell.text}
    </Box>
  );
}

function WindowStretch({ stretch }: { readonly stretch: TimelineStretch }) {
  return (
    <Box
      data-testid="timeline-window-stretch"
      data-state={stretch.state}
      data-evaluated={stretch.evaluated ? "true" : "false"}
      data-hatched={stretch.evaluated ? "false" : "true"}
      aria-label={stretch.title}
      title={stretch.title}
      style={{
        left: `${stretch.startPct}%`, width: `${stretch.widthPct}%`, top: 2 + stretch.row * ROW_PX,
        ...(stretch.evaluated ? {} : { backgroundImage: HATCH }),
        borderTopLeftRadius: stretch.continuesBefore ? 0 : undefined, borderBottomLeftRadius: stretch.continuesBefore ? 0 : undefined,
        borderTopRightRadius: stretch.continuesAfter ? 0 : undefined, borderBottomRightRadius: stretch.continuesAfter ? 0 : undefined,
      }}
      sx={{
        position: "absolute", height: ROW_PX - 3, px: 0.5, overflow: "hidden", whiteSpace: "nowrap", textOverflow: "ellipsis",
        fontFamily: MONO, fontSize: 11, lineHeight: `${ROW_PX - 5}px`, borderRadius: 0.75, color: m3.onSurface,
        bgcolor: stretch.evaluated ? m3.scHigh : m3.scLow, border: `1px ${stretch.evaluated ? "solid" : "dashed"} ${m3.outline}`,
        fontWeight: stretch.evaluated ? 400 : 650,
      }}
    >
      {stretch.text}
    </Box>
  );
}

function SourceRow({ source }: { readonly source: TimelineSource }) {
  return (
    <Box sx={{ mt: 0.5 }} data-testid="timeline-source-row">
      <Stack direction="row" spacing={0.5} alignItems="center" flexWrap="wrap" useFlexGap>
        <Typography variant="caption" sx={{ color: m3.onSurfaceVar, minWidth: 96 }}>{sourceLabel(source.sourceKey)}</Typography>
        {source.cells.length > 0 && (
          <Typography data-testid="timeline-clock-unknown" variant="caption" sx={{ color: m3.onSurfaceVar, fontWeight: 600 }}>
            clock position UNKNOWN:
          </Typography>
        )}
        {source.cells.map((cell) => <WindowCell key={cell.key} cell={cell} />)}
      </Stack>
      {source.stretches.length > 0 && (
        <Box
          data-testid="timeline-source-track"
          sx={{ position: "relative", mt: 0.25, height: source.stretchRows * ROW_PX + 4, border: `1px solid ${m3.outlineVar}`, borderRadius: 1, bgcolor: m3.scLow }}
        >
          {source.stretches.map((stretch) => <WindowStretch key={stretch.key} stretch={stretch} />)}
        </Box>
      )}
    </Box>
  );
}

function UnsupportedSummary({ sources }: { readonly sources: readonly TimelineSource[] }) {
  const [open, setOpen] = useState(false);
  const names = sources.map((s) => sourceLabel(s.sourceKey)).join(", ");
  return (
    <Box sx={{ mt: 0.5 }}>
      <Box
        component="button"
        type="button"
        data-testid="timeline-unsupported-toggle"
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        style={{ backgroundImage: HATCH }}
        sx={{
          m: 0, px: 0.75, py: 0.25, textAlign: "left", fontSize: 11, fontFamily: MONO, color: m3.onSurface, bgcolor: m3.scLow,
          border: `1px dashed ${m3.outline}`, borderRadius: 0.75, cursor: "pointer", fontWeight: 650,
          "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: 1 },
        }}
      >
        {`${open ? "▾" : "▸"} ${sources.length} ${sources.length === 1 ? "source" : "sources"} not analysed in P1 (UNSUPPORTED · UNKNOWN): ${names}`}
      </Box>
      {open && sources.map((s) => <SourceRow key={s.sourceKey} source={s} />)}
    </Box>
  );
}

function Lane({ lane }: { readonly lane: TimelineLane }) {
  const trackHeight = lane.rows * ROW_PX + 8;
  return (
    <Box
      role="group"
      aria-label={`Timeline ${lane.day}`}
      data-testid="timeline-lane"
      data-day={lane.day}
      data-has-coverage={lane.hasCoverage ? "true" : "false"}
      sx={{ display: "flex", gap: 1, py: 0.75, borderTop: `1px solid ${m3.outlineVar}` }}
    >
      <Box sx={{ width: LABEL_PX, flexShrink: 0 }}>
        <Typography sx={{ fontFamily: MONO, fontSize: 12.5, fontWeight: 650 }}>{lane.day}</Typography>
        <Typography data-testid="timeline-lane-summary" variant="caption" sx={{ display: "block", color: m3.onSurfaceVar }}>
          {lane.summary}
        </Typography>
        {lane.cards && lane.cards.length > 0 && (
          <Stack direction="row" spacing={0.5} flexWrap="wrap" useFlexGap sx={{ mt: 0.5 }}>
            {lane.cards.map((card) => {
              const colors = TONE_COLORS[severityTone(card.severity)];
              return (
                <Box
                  key={card.cardId}
                  component="span"
                  data-card-chip={card.cardId}
                  data-suppressed={card.suppressed ? "true" : "false"}
                  title={`Scenario card ${card.name}, severity ${card.severity}${card.suppressed ? ", suppressed (the card is still derived and counted)" : ""}`}
                  sx={{
                    px: 0.5, fontFamily: MONO, fontSize: 11, lineHeight: "16px", borderRadius: 0.75, bgcolor: colors.bg, color: colors.fg,
                    border: `1px ${card.suppressed ? "dashed" : "solid"} ${colors.fg}`, wordBreak: "break-all",
                  }}
                >
                  {card.text}
                </Box>
              );
            })}
          </Stack>
        )}
      </Box>
      <Box sx={{ flex: 1, minWidth: 0 }}>
        <Box
          data-testid="timeline-track"
          data-hatched={lane.hasCoverage ? "false" : "true"}
          style={lane.hasCoverage ? undefined : { backgroundImage: HATCH }}
          sx={{ position: "relative", height: trackHeight, border: `1px solid ${m3.outlineVar}`, borderRadius: 1, bgcolor: m3.scLow }}
        >
          {TICKS.slice(1, -1).map(([tick, pct]) => (
            <Box key={tick} aria-hidden sx={{ position: "absolute", top: 0, bottom: 0, left: `${pct}%`, borderLeft: `1px dotted ${m3.outlineVar}` }} />
          ))}
          {!lane.hasCoverage && (
            <Typography
              data-testid="timeline-no-coverage"
              variant="caption"
              sx={{ position: "absolute", right: 6, top: 2, px: 0.5, bgcolor: m3.scLow, color: m3.onSurfaceVar, fontWeight: 600 }}
            >
              no coverage (UNKNOWN)
            </Typography>
          )}
          {lane.boots.map((b) => (
            <Box
              key={b.key}
              role="img"
              aria-label={b.label}
              title={`${b.label} (device-local)`}
              data-testid="timeline-boot"
              sx={{ position: "absolute", top: 0, bottom: 0, left: `${b.pct}%`, width: 0, borderLeft: `2px solid ${m3.onSurface}`, zIndex: 1 }}
            >
              <Box aria-hidden sx={{ position: "absolute", top: -1, left: -5, width: 8, height: 8, bgcolor: m3.onSurface, borderRadius: "50%" }} />
            </Box>
          ))}
          {lane.bars.map((bar) => {
            const colors = TONE_COLORS[bar.tone];
            return (
              <Box
                key={bar.key}
                component="button"
                type="button"
                aria-label={bar.title}
                title={bar.title}
                data-testid="timeline-bar"
                data-finding={bar.findingId}
                data-severity={bar.severity}
                onClick={() => scrollToFinding(bar.findingId)}
                style={{
                  left: `${bar.startPct}%`, width: `${bar.widthPct}%`, top: 4 + bar.row * ROW_PX,
                  borderTopLeftRadius: bar.continuesBefore ? 0 : undefined, borderBottomLeftRadius: bar.continuesBefore ? 0 : undefined,
                  borderTopRightRadius: bar.continuesAfter ? 0 : undefined, borderBottomRightRadius: bar.continuesAfter ? 0 : undefined,
                }}
                sx={{
                  position: "absolute", height: ROW_PX - 3, zIndex: 2, m: 0, px: 0.5, overflow: "hidden", whiteSpace: "nowrap",
                  textOverflow: "ellipsis", textAlign: "left", fontFamily: MONO, fontSize: 11, lineHeight: `${ROW_PX - 5}px`,
                  bgcolor: colors.bg, color: colors.fg, border: `1px solid ${colors.fg}`, borderRadius: 0.75, cursor: "pointer",
                  "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: 1 },
                }}
              >
                {bar.label}
              </Box>
            );
          })}
        </Box>
        {lane.sources.length > 0 && (
          <Typography data-testid="timeline-coverage-divider" variant="caption" sx={{ display: "block", mt: 0.75, pt: 0.5, borderTop: `1px dashed ${m3.outline}`, color: m3.onSurfaceVar, fontWeight: 600 }}>
            Coverage windows (a stretch is the span of the window's stored lines; a cell has no clock position)
          </Typography>
        )}
        {lane.analysedSources.map((s) => <SourceRow key={s.sourceKey} source={s} />)}
        {lane.unsupportedSources.length > 0 && <UnsupportedSummary sources={lane.unsupportedSources} />}
      </Box>
    </Box>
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
    () => buildTimeline(findings.findings, coverage, findingTitle, day, cardNames),
    [findings.findings, coverage, day, cardNames],
  );
  const basis = coverage.time_basis === "DEVICE_LOCAL" ? "times are device-local" : `time basis: ${coverage.time_basis}`;
  return (
    <Box data-testid="log-findings-timeline">
      <Typography component="h4" sx={{ fontSize: 14, fontWeight: 650 }}>{`Timeline: last ${TIMELINE_DAYS} days`}</Typography>
      <Typography data-testid="timeline-caption" variant="caption" sx={{ display: "block", color: m3.onSurfaceVar }}>
        {`Day lanes, newest first; ${basis}. Bars are findings, vertical markers are boots, stretches under a lane are coverage windows at the time span of their stored lines (first to last); cells labelled clock position UNKNOWN are windows without one; hatched cells, stretches and lanes are UNKNOWN.${cardNames.cards.length > 0 ? " A bar and a lane chip name the scenario card the finding fed." : ""}${cardNames.incomplete ? ` ${CARDS_INCOMPLETE_NOTE}` : ""}`}
      </Typography>
      {timeline.someUnknown && (
        <Typography data-testid="timeline-unknown-note" variant="caption" sx={{ display: "block", fontWeight: 600 }}>
          Some days or windows are UNKNOWN: an empty stretch there is not a statement of health.
        </Typography>
      )}
      <Box sx={{ display: "flex", gap: 1, mt: 0.75 }}>
        <Box sx={{ width: LABEL_PX, flexShrink: 0 }} />
        <Box aria-hidden sx={{ flex: 1, position: "relative", height: 16 }}>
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
      <Box sx={{ borderTop: `1px solid ${m3.outlineVar}`, pt: 0.5 }}>
        <Typography data-testid="timeline-boot-counts" variant="caption" sx={{ display: "block", color: m3.onSurfaceVar }}>
          {timeline.bootsReported
            ? timeline.bootsCounts || "Boot anchors: the server did not say what they count."
            : "Boot anchors: not reported by this server (UNKNOWN), so no reboot is drawn."}
        </Typography>
        {timeline.bootsTruncated && (
          <Typography data-testid="timeline-boot-truncated" variant="caption" sx={{ display: "block", color: m3.onSurfaceVar }}>
            The boot anchor list reached its cap: older anchors are not drawn (+ more).
          </Typography>
        )}
        {timeline.outside > 0 && (
          <Typography data-testid="timeline-outside" variant="caption" sx={{ display: "block", color: m3.onSurfaceVar }}>
            {`+${timeline.outside} more on days outside the drawn ${TIMELINE_DAYS} (findings, windows or boot anchors; not drawn).`}
          </Typography>
        )}
        {timeline.unplaced > 0 && (
          <Typography data-testid="timeline-unplaced" variant="caption" sx={{ display: "block", color: m3.onSurfaceVar }}>
            {`${timeline.unplaced} item${timeline.unplaced === 1 ? "" : "s"} with an unreadable time are not drawn.`}
          </Typography>
        )}
      </Box>
    </Box>
  );
}
