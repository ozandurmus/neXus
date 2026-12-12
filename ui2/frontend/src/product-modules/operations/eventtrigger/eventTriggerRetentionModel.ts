import type { EventTriggerRetentionSetting } from "../../../auth/eventTriggerRetentionApi";
import { isRecord } from "../../../ui-kit/malformedResponse";

/**
 * Words and validators of the two retention cards (PO decision record 2026-12-02 section 2.1; PO rule 2026-12-02 01:00 "retention
 * days are settings"). Pure: the bounds and the default are the server's, read from its answer; nothing here is a number of the
 * page's own. The closed refusal sentences are copied from the two controllers so a refusal without a message still reads in words.
 */

export type RetentionKind = "event" | "counter";

export interface RetentionWords {
  readonly kind: RetentionKind;
  /** The key of the setting inside the GET/PUT answer. */
  readonly answerKey: "event_retention" | "counter_retention";
  readonly title: string;
  readonly testId: string;
  readonly idPrefix: string;
  readonly caption: string;
  readonly changeButton: string;
  readonly dialogTitle: string;
  readonly fieldLabel: string;
  readonly readFailed: string;
  readonly notReported: string;
  readonly malformed: string;
  readonly refusals: Readonly<Record<string, string>>;
}

export const RETENTION_READ_ONLY = "Only a Security Admin can change this value.";

const COMMON_REFUSALS = {
  BODY_INVALID: "The request body is not in the expected shape.",
  REASON_TOO_SHORT: "The reason must be at least 8 characters.",
  REASON_TOO_LONG: "The reason must be at most 500 characters.",
  STORE_UNAVAILABLE: "The setting store is unavailable; nothing was changed.",
} as const;

export const EVENT_RETENTION_WORDS: RetentionWords = {
  kind: "event",
  answerKey: "event_retention",
  title: "Event retention",
  testId: "event-trigger-event-retention",
  idPrefix: "event-retention",
  caption: "How many days the durable direct-syslog events and the idle scopes are kept before they are removed.",
  changeButton: "Change the event retention days",
  dialogTitle: "Change the event retention",
  fieldLabel: "Days events are kept",
  readFailed: "The event retention setting could not be read: UNKNOWN, nothing is claimed about it.",
  notReported: "The event retention setting is not reported by this server.",
  malformed: "The event retention setting came back in a shape this page cannot show: UNKNOWN.",
  refusals: {
    ...COMMON_REFUSALS,
    EVENT_TRIGGER_NOT_PERMITTED: "Changing the event retention needs the Security Admin role; the aiview persona never changes it.",
    RETENTION_NOT_A_WHOLE_NUMBER: "The number of days must be a whole number.",
    RETENTION_BELOW_MINIMUM: "The number of days must be at least 2.",
    RETENTION_ABOVE_CEILING: "The number of days must be at most 90; a longer window needs a Product Owner decision.",
  },
};

export const COUNTER_RETENTION_WORDS: RetentionWords = {
  kind: "counter",
  answerKey: "counter_retention",
  title: "Counter retention",
  testId: "event-trigger-counter-retention",
  idPrefix: "counter-retention",
  caption: "How many days the hourly receiver counters are kept; the 14-day pilot record needs 14 days of counters.",
  changeButton: "Change the counter retention days",
  dialogTitle: "Change the counter retention",
  fieldLabel: "Days counters are kept",
  readFailed: "The counter retention setting could not be read: UNKNOWN, nothing is claimed about it.",
  notReported: "The counter retention setting is not reported by this server.",
  malformed: "The counter retention setting came back in a shape this page cannot show: UNKNOWN.",
  refusals: {
    ...COMMON_REFUSALS,
    EVENT_TRIGGER_NOT_PERMITTED: "Changing the event trigger needs the Security Admin role; the aiview persona never changes it.",
    RETENTION_NOT_A_WHOLE_NUMBER: "The retention must be a whole number of days.",
    RETENTION_BELOW_MINIMUM: "The retention must be at least 14 days: the 14-day pilot record needs 14 days of counters.",
    RETENTION_ABOVE_CEILING: "The retention must be at most 90 days; a longer history needs a Product Owner decision.",
  },
};

/** The setting from a GET or PUT answer, or `null` when the answer is not in the shape this page can show. */
export function readRetentionSetting(raw: unknown, words: Pick<RetentionWords, "answerKey">): EventTriggerRetentionSetting | null {
  const inner = isRecord(raw) ? raw[words.answerKey] : null;
  if (!isRecord(inner)) return null;
  const whole = (v: unknown): v is number => typeof v === "number" && Number.isInteger(v) && v >= 1;
  if (!whole(inner.days) || !whole(inner.default) || !whole(inner.min) || !whole(inner.max)) return null;
  if (inner.source !== "STORED" && inner.source !== "DEFAULT") return null;
  if (typeof inner.may_write !== "boolean") return null;
  if (inner.updated_at !== null && typeof inner.updated_at !== "string") return null;
  return inner as unknown as EventTriggerRetentionSetting;
}

/** `null` when the text is a whole number within the server's bounds; otherwise the one reason it cannot be sent. */
export function retentionDaysProblem(text: string, setting: Pick<EventTriggerRetentionSetting, "min" | "max">): string | null {
  const trimmed = text.trim();
  if (!/^\d{1,9}$/.test(trimmed)) return `Enter a whole number of days from ${setting.min} to ${setting.max}.`;
  const value = Number(trimmed);
  if (value < setting.min) return `At least ${setting.min} days.`;
  if (value > setting.max) return `At most ${setting.max} days.`;
  return null;
}

/** The first problem of the draft, or `null` when it is valid and differs from the effective value. */
export function retentionFieldsProblem(text: string, setting: EventTriggerRetentionSetting): string | null {
  const problem = retentionDaysProblem(text, setting);
  if (problem) return problem;
  return Number(text.trim()) === setting.days ? "Change the value." : null;
}

/** The sentence for a failed read: a 404 is "not reported", anything else is UNKNOWN. */
export function describeRetentionReadError(err: unknown, words: RetentionWords): string {
  const e = isRecord(err) ? err : null;
  return e?.status === 404 ? words.notReported : words.readFailed;
}

/**
 * A failed write with the server's fixed sentence guaranteed: when the answer carries a known closed code but no message, the
 * sentence for that code is added, so a refusal always reads in words. Anything else passes through unchanged.
 */
export function withClosedSentence(err: unknown, words: RetentionWords): unknown {
  const e = isRecord(err) ? err : null;
  const body = e && isRecord(e.body) ? e.body : null;
  const code = body && typeof body.code === "string" ? body.code : null;
  if (!e || !body || !code) return err;
  if (typeof body.message === "string" && body.message) return err;
  const sentence = words.refusals[code];
  return sentence ? { ...e, body: { ...body, message: sentence } } : err;
}

export function describeRetentionDays(days: number): string {
  return `${days.toLocaleString("en-US")} ${days === 1 ? "day" : "days"}`;
}
