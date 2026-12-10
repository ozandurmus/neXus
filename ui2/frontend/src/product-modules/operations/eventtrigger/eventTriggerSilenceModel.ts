import type { EventTriggerSilenceSetting } from "../../../auth/eventTriggerSilenceApi";
import { isRecord } from "../../../ui-kit/malformedResponse";

/**
 * Words and validators of the "Silent source notice" card (PO decision record 2026-11-26 Q4; PO rule 2026-12-02 01:00). Pure: the
 * bounds, the default and the warning limit are the server's, read from its answer; nothing here is a number of the page's own
 * except what a draft is checked against after the server said it.
 */

export const SILENCE_CAPTION =
  "A source that has sent no policy-install event for this many days gets an informational notice; it never means the policy did not change.";
export const SILENCE_READ_FAILED = "The silent-source notice setting could not be read: UNKNOWN, nothing is claimed about it.";
export const SILENCE_NOT_REPORTED = "The silent-source notice setting is not reported by this server.";
export const SILENCE_READ_ONLY = "Only a Security Admin can change this value.";

/** The setting from a GET or PUT answer, or `null` when the answer is not in the shape this page can show. */
export function readSilenceSetting(raw: unknown): EventTriggerSilenceSetting | null {
  const inner = isRecord(raw) ? raw.silence_setting : null;
  if (!isRecord(inner)) return null;
  const whole = (v: unknown): v is number => typeof v === "number" && Number.isInteger(v) && v >= 1;
  if (!whole(inner.silence_days) || !whole(inner.default) || !whole(inner.min) || !whole(inner.max) || !whole(inner.warn_above)) return null;
  if (inner.source !== "STORED" && inner.source !== "DEFAULT") return null;
  if (typeof inner.may_write !== "boolean") return null;
  if (inner.updated_at !== null && typeof inner.updated_at !== "string") return null;
  return inner as unknown as EventTriggerSilenceSetting;
}

/** `null` when the text is a whole number within the server's bounds; otherwise the one reason it cannot be sent. */
export function silenceDaysProblem(text: string, setting: Pick<EventTriggerSilenceSetting, "min" | "max">): string | null {
  const trimmed = text.trim();
  if (!/^\d{1,9}$/.test(trimmed)) return `Enter a whole number of days from ${setting.min} to ${setting.max}.`;
  const value = Number(trimmed);
  if (value < setting.min) return `At least ${setting.min} day.`;
  if (value > setting.max) return `At most ${setting.max} days.`;
  return null;
}

/** The first problem of the draft, or `null` when it is valid and differs from the stored value. */
export function silenceFieldsProblem(text: string, setting: EventTriggerSilenceSetting): string | null {
  const problem = silenceDaysProblem(text, setting);
  if (problem) return problem;
  return Number(text.trim()) === setting.silence_days ? "Change the value." : null;
}

/** The sentence for a failed read: a 404 is "not reported", anything else is UNKNOWN. */
export function describeSilenceReadError(err: unknown): string {
  const e = isRecord(err) ? err : null;
  return e?.status === 404 ? SILENCE_NOT_REPORTED : SILENCE_READ_FAILED;
}
