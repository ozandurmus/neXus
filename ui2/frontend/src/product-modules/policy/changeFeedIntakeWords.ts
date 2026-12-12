import type { ChangeFeedEventTriggerSummary, ChangeFeedPage } from "../../auth/adminApi";

/**
 * The quiet intake line of Policy Manager > Changes (module structure contract 4.5 item 3): is event-driven pull on, halted, off or
 * UNKNOWN, and how many enrolled event sources are healthy. The summary carries no name, address or id, and a value the server could
 * not read is null: it is written UNKNOWN, never as on, off or 0. Pure: no clock is read.
 */
export interface IntakeWords {
  /** The line as shown, for example `Event-driven pull: on · 3 sources healthy`. */
  readonly text: string;
  /** `warn` is an attention word, not an error; `neutral` is on; `unknown` is a hatched UNKNOWN. */
  readonly tone: "neutral" | "warn" | "unknown";
  readonly state: "on" | "halted" | "off" | "unknown";
  /** What the line counts, for the tooltip. */
  readonly title: string;
}

const PREFIX = "Event-driven pull";
const COUNTS = "The count is the number of enrolled event sources whose liveness is healthy.";

function healthyWords(count: number): string {
  if (count === 0) return "no source healthy";
  return `${count} ${count === 1 ? "source" : "sources"} healthy`;
}

/** One summary in words; `undefined` (key absent, an older server) and `null` (not readable) both read UNKNOWN. */
export function intakeWords(summary: ChangeFeedEventTriggerSummary | null | undefined): IntakeWords {
  // The server derives halted as true whenever the global switch is off, so the off case is decided on enabled first.
  if (summary?.enabled === false) {
    return { text: `${PREFIX}: off (scheduled reads continue)`, tone: "warn", state: "off", title: "The global event-trigger switch is off: changed policy is read only on the schedule." };
  }
  if (summary?.halted === true) {
    return { text: `${PREFIX}: halted`, tone: "warn", state: "halted", title: "Event-driven pull is halted globally, for a vendor or for an event source: a halted part is not pulled on an event; scheduled reads continue." };
  }
  if (summary && summary.enabled === true && summary.halted === false) {
    const count = typeof summary.active_sources_count === "number" && Number.isFinite(summary.active_sources_count) && summary.active_sources_count >= 0 ? summary.active_sources_count : null;
    if (count === null) return { text: `${PREFIX}: on`, tone: "neutral", state: "on", title: "Event-driven pull is on. The number of healthy sources could not be read." };
    return { text: `${PREFIX}: on · ${healthyWords(count)}`, tone: count === 0 ? "warn" : "neutral", state: "on", title: `Event-driven pull is on. ${COUNTS}` };
  }
  return { text: `${PREFIX}: UNKNOWN`, tone: "unknown", state: "unknown", title: "The event-trigger state could not be read; it is not shown as on, off or zero." };
}

/** An older server sends neither the summary nor the automatic reads block: then nothing is drawn, so nothing misleading appears. */
export function showIntakeBadge(page: Pick<ChangeFeedPage, "event_trigger_summary" | "automatic_reads">): boolean {
  return page.event_trigger_summary !== undefined || Boolean(page.automatic_reads);
}
