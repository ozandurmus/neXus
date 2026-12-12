import type { EventTriggerSilenceSetting, EventTriggerSilenceWrite } from "../../../auth/eventTriggerSilenceApi";
import { isRecord } from "../../../ui-kit/malformedResponse";

/**
 * Words and validators of the "Event trigger settings" card (PO decision record 2026-11-26 Q4; PO rule 2026-12-02 01:00): the
 * silent-source notice days, the two liveness windows of an event source (relay heartbeat window, reconnect grace) and the DEGRADED
 * lookback in days. Pure: the
 * bounds, the defaults and the warning limits are the server's, read from its answer; nothing here is a number of the page's own
 * except what a draft is checked against after the server said it.
 */

export const SILENCE_CAPTION =
  "A source that has sent no policy-install event for this many days gets an informational notice; it never means the policy did not change.";
export const HEARTBEAT_CAPTION =
  "A relay heartbeat older than this many minutes shows the source as stale in the Sources table.";
export const GRACE_CAPTION =
  "A persistent TLS source with no open session for longer than this many minutes shows as disconnected in the Sources table.";
export const LOOKBACK_CAPTION =
  "Dropped or unmatched frames in the stored receiver counters of this many days show the source as degraded in the Sources table.";
/** Said when the counter retention that is kept is shorter than the stored lookback, so the status read uses fewer days. */
export const LOOKBACK_LIMITED_LINE = "Lookback limited by counter retention.";
export const SILENCE_READ_FAILED = "The event trigger settings could not be read: UNKNOWN, nothing is claimed about them.";
export const SILENCE_NOT_REPORTED = "The event trigger settings are not reported by this server.";
export const SILENCE_READ_ONLY = "Only a Security Admin can change these values.";
/** Said whenever the shipped numbers are shown because the stored setting could not be read. */
export const SILENCE_UNREADABLE_LINE = "The stored setting could not be read: default in use (setting unreadable).";

/** The text of the three editable numbers of the dialog. */
export interface SilenceDraft {
  readonly days: string;
  readonly heartbeat: string;
  readonly grace: string;
  readonly lookback: string;
}

export function draftOf(setting: EventTriggerSilenceSetting): SilenceDraft {
  return {
    days: String(setting.silence_days),
    heartbeat: String(setting.heartbeat_window_minutes),
    grace: String(setting.reconnect_grace_minutes),
    lookback: String(setting.degraded_lookback_days),
  };
}

export function shippedDraft(setting: EventTriggerSilenceSetting): SilenceDraft {
  return {
    days: String(setting.default),
    heartbeat: String(setting.heartbeat_window_default),
    grace: String(setting.reconnect_grace_default),
    lookback: String(setting.degraded_lookback_default),
  };
}

/** The setting from a GET or PUT answer, or `null` when the answer is not in the shape this page can show. */
export function readSilenceSetting(raw: unknown): EventTriggerSilenceSetting | null {
  const inner = isRecord(raw) ? raw.silence_setting : null;
  if (!isRecord(inner)) return null;
  const whole = (v: unknown): v is number => typeof v === "number" && Number.isInteger(v) && v >= 1;
  const numbers = [
    "silence_days", "default", "min", "max", "warn_above",
    "heartbeat_window_minutes", "heartbeat_window_default", "heartbeat_window_min", "heartbeat_window_max", "heartbeat_window_warn_above",
    "reconnect_grace_minutes", "reconnect_grace_default", "reconnect_grace_min", "reconnect_grace_max", "reconnect_grace_warn_above",
    "degraded_lookback_days", "degraded_lookback_default", "degraded_lookback_min", "degraded_lookback_max", "degraded_lookback_effective_days",
  ];
  if (!numbers.every((key) => whole(inner[key]))) return null;
  if (inner.source !== "STORED" && inner.source !== "DEFAULT" && inner.source !== "DEFAULT_UNREADABLE") return null;
  if (typeof inner.degraded_lookback_limited_by_retention !== "boolean") return null;
  if (typeof inner.may_write !== "boolean") return null;
  if (inner.updated_at !== null && typeof inner.updated_at !== "string") return null;
  return inner as unknown as EventTriggerSilenceSetting;
}

/** `null` when the text is a whole number within the bounds; otherwise the one reason it cannot be sent. */
function wholeProblem(text: string, min: number, max: number, unit: string): string | null {
  const trimmed = text.trim();
  if (!/^\d{1,9}$/.test(trimmed)) return `Enter a whole number of ${unit}s from ${min} to ${max}.`;
  const value = Number(trimmed);
  if (value < min) return `At least ${min} ${unit}${min === 1 ? "" : "s"}.`;
  if (value > max) return `At most ${max} ${unit}s.`;
  return null;
}

/** `null` when the text is a whole number of days within the server's bounds; otherwise the one reason it cannot be sent. */
export function silenceDaysProblem(text: string, setting: Pick<EventTriggerSilenceSetting, "min" | "max">): string | null {
  return wholeProblem(text, setting.min, setting.max, "day");
}

export function heartbeatWindowProblem(
  text: string, setting: Pick<EventTriggerSilenceSetting, "heartbeat_window_min" | "heartbeat_window_max">,
): string | null {
  return wholeProblem(text, setting.heartbeat_window_min, setting.heartbeat_window_max, "minute");
}

export function reconnectGraceProblem(
  text: string, setting: Pick<EventTriggerSilenceSetting, "reconnect_grace_min" | "reconnect_grace_max">,
): string | null {
  return wholeProblem(text, setting.reconnect_grace_min, setting.reconnect_grace_max, "minute");
}

export function degradedLookbackProblem(
  text: string, setting: Pick<EventTriggerSilenceSetting, "degraded_lookback_min" | "degraded_lookback_max">,
): string | null {
  return wholeProblem(text, setting.degraded_lookback_min, setting.degraded_lookback_max, "day");
}

/** The numbers of the draft that differ from the stored ones, as the write body (without the reason). */
export function changedNumbers(draft: SilenceDraft, setting: EventTriggerSilenceSetting): Omit<EventTriggerSilenceWrite, "reason"> {
  const out: {
    silence_days?: number; heartbeat_window_minutes?: number; reconnect_grace_minutes?: number; degraded_lookback_days?: number;
  } = {};
  if (Number(draft.days.trim()) !== setting.silence_days) out.silence_days = Number(draft.days.trim());
  if (Number(draft.heartbeat.trim()) !== setting.heartbeat_window_minutes) out.heartbeat_window_minutes = Number(draft.heartbeat.trim());
  if (Number(draft.grace.trim()) !== setting.reconnect_grace_minutes) out.reconnect_grace_minutes = Number(draft.grace.trim());
  if (Number(draft.lookback.trim()) !== setting.degraded_lookback_days) out.degraded_lookback_days = Number(draft.lookback.trim());
  return out;
}

/** The first problem of the draft, or `null` when it is valid and differs from the stored values. */
export function silenceFieldsProblem(draft: SilenceDraft, setting: EventTriggerSilenceSetting): string | null {
  const problem = silenceDaysProblem(draft.days, setting)
    ?? heartbeatWindowProblem(draft.heartbeat, setting)
    ?? reconnectGraceProblem(draft.grace, setting)
    ?? degradedLookbackProblem(draft.lookback, setting);
  if (problem) return problem;
  return Object.keys(changedNumbers(draft, setting)).length === 0 ? "Change the value." : null;
}

/** The sentence for a failed read: a 404 is "not reported", anything else is UNKNOWN. */
export function describeSilenceReadError(err: unknown): string {
  const e = isRecord(err) ? err : null;
  return e?.status === 404 ? SILENCE_NOT_REPORTED : SILENCE_READ_FAILED;
}
