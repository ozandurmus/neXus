import { useEffect, useState } from "react";
import Box from "@mui/material/Box";
import Stack from "@mui/material/Stack";
import Typography from "@mui/material/Typography";

import { previewScriptSchedule } from "../../auth/adminApi";
import { m3 } from "../../theme/m3Theme";
import { LABEL_UPPER, RADIUS, TYPE } from "../../theme/tokens";

/**
 * The schedule field's preview of the next five fires, or the closed reason the schedule is refused
 * (SCRIPT_EXECUTION_CONTRACT.md section 3.6). The answer comes from the server's save-path parser; this component only asks
 * and shows. An answer that cannot be read is said so and never blocks Save (the server still validates on save).
 */

export const SCHEDULE_PREVIEW_DEBOUNCE_MS = 400;
export const NO_SCHEDULE_SENTENCE = "No schedule: the script runs only when started by hand.";
export const CHECKING_SENTENCE = "checking the schedule";
export const UNREADABLE_SENTENCE = "schedule could not be checked";
export const NEXT_FIVE_FIRES_ENABLED_HEADING = "Next five fires (server preview)";
export const NEXT_FIVE_FIRES_DISABLED_HEADING = "Next five fires if enabled (schedule is off: nothing fires)";

export type SchedulePreviewState =
  | { readonly kind: "idle" }
  | { readonly kind: "none" }
  | { readonly kind: "checking" }
  | { readonly kind: "ok"; readonly fires: readonly string[]; readonly timezone: string | null }
  | { readonly kind: "refused"; readonly reason: string; readonly detail: string | null }
  | { readonly kind: "unreadable" };

/**
 * Debounced preview state for {@code schedule}. {@code skip} (a client-side shape error that is already shown) keeps the
 * state idle and sends nothing. Late answers of an older text are dropped.
 */
export function useScriptSchedulePreview(schedule: string, skip: boolean, enabled = true): SchedulePreviewState {
  const [state, setState] = useState<SchedulePreviewState>({ kind: "idle" });
  const text = schedule.trim();
  useEffect(() => {
    if (!enabled || skip) {
      setState({ kind: "idle" });
      return undefined;
    }
    if (text === "") {
      setState({ kind: "none" });
      return undefined;
    }
    setState({ kind: "checking" });
    let current = true;
    const timer = setTimeout(() => {
      previewScriptSchedule(text).then(
        (answer) => {
          if (!current) return;
          if (answer && answer.valid === true && Array.isArray(answer.next_five_fires)) {
            setState({ kind: "ok", fires: answer.next_five_fires, timezone: answer.timezone ?? null });
          } else if (answer && answer.valid === false && typeof answer.reason === "string") {
            setState({ kind: "refused", reason: answer.reason, detail: answer.detail ?? null });
          } else {
            setState({ kind: "unreadable" });
          }
        },
        () => {
          if (current) setState({ kind: "unreadable" });
        },
      );
    }, SCHEDULE_PREVIEW_DEBOUNCE_MS);
    return () => {
      current = false;
      clearTimeout(timer);
    };
  }, [text, skip, enabled]);
  return state;
}

/** The refusal sentence for a closed reason word (the word itself stays in the text). */
export function scheduleRefusalSentence(reason: string, detail: string | null): string {
  if (reason === "INVALID_SCHEDULE" && detail === "FIELD_COUNT_NOT_FIVE") {
    return "INVALID_SCHEDULE: a schedule needs exactly five fields (minute hour day-of-month month day-of-week).";
  }
  if (reason === "INVALID_SCHEDULE" && detail === "FIELD_NOT_UNDERSTOOD") {
    return "INVALID_SCHEDULE: one of the five fields is not a valid cron value.";
  }
  return `${reason}: the schedule is not accepted.`;
}

/** Helper text for the schedule field while the preview has something to say about the text, else {@code fallback}. */
export function scheduleHelperText(state: SchedulePreviewState, fallback: string): string {
  switch (state.kind) {
    case "checking":
      return CHECKING_SENTENCE;
    case "refused":
      return scheduleRefusalSentence(state.reason, state.detail);
    case "unreadable":
      return `${UNREADABLE_SENTENCE} (the server still checks it on save)`;
    default:
      return fallback;
  }
}

/** True when the preview says the text is refused (the field shows its error colour; Save is not blocked by it). */
export function scheduleRefusedByPreview(state: SchedulePreviewState): boolean {
  return state.kind === "refused";
}

function formatIn(iso: string, timeZone: string | undefined): string | null {
  const at = new Date(iso);
  if (Number.isNaN(at.getTime())) return null;
  try {
    return new Intl.DateTimeFormat("en-GB", {
      timeZone,
      weekday: "short",
      day: "2-digit",
      month: "short",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      hourCycle: "h23",
      timeZoneName: "short",
    }).format(at);
  } catch {
    return null;
  }
}

function browserZone(): string | undefined {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone;
  } catch {
    return undefined;
  }
}

export function ScriptSchedulePreview({
  state,
  scheduleZone,
  scriptEnabled = true,
}: {
  readonly state: SchedulePreviewState;
  readonly scheduleZone: string;
  readonly scriptEnabled?: boolean;
}) {
  if (state.kind === "none") {
    return (
      <Typography data-testid="script-schedule-preview" sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>
        {NO_SCHEDULE_SENTENCE}
      </Typography>
    );
  }
  if (state.kind !== "ok") {
    // checking / refused / unreadable are spoken in the field's helper text; nothing else to list here.
    return null;
  }
  const schedulerZone = state.timezone ?? scheduleZone;
  const local = browserZone();
  return (
    <Box
      data-testid="script-schedule-preview"
      sx={{
        p: 1.25,
        borderRadius: `${RADIUS.pill}px`,
        bgcolor: m3.scLow,
        border: `1px solid ${m3.outlineVar}`,
      }}
    >
      <Typography sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar, mb: 0.5 }}>
        {scriptEnabled ? NEXT_FIVE_FIRES_ENABLED_HEADING : NEXT_FIVE_FIRES_DISABLED_HEADING}
      </Typography>
      {state.fires.length === 0 ? (
        <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }}>This schedule has no upcoming fire.</Typography>
      ) : (
        <Stack component="ol" spacing={0.5} sx={{ m: 0, pl: 2.5 }}>
          {state.fires.map((iso) => {
            const scheduler = formatIn(iso, schedulerZone) ?? iso;
            const browser = formatIn(iso, local);
            return (
              <Typography component="li" key={iso} sx={{ ...TYPE.mono, color: m3.onSurface }}>
                <span data-testid="script-schedule-fire-scheduler">
                  Scheduler ({schedulerZone}): {scheduler}
                </span>
                {browser ? (
                  <span data-testid="script-schedule-fire-browser">
                    {" "}
                    · Your browser{local ? ` (${local})` : ""}: {browser}
                  </span>
                ) : null}
              </Typography>
            );
          })}
        </Stack>
      )}
    </Box>
  );
}
