import type { PanSessionsCarried } from "../../../auth/adminApi";

/** The words of the closed reasons a check 6 UNKNOWN carries (stored by the Palo Alto executor); a code with no words is printed as it came. */
const REASON_WORDS: Readonly<Record<string, string>> = {
  not_collected: "the session count was not read",
  mixed_sources: "the counts came from different reads and were not compared",
  "field not found": "the session count was not found in the answer",
  "unrecognised field value": "the session count in the answer was not recognised",
  evidence_unreadable: "the stored counts could not be read back",
};

/**
 * The Palo Alto run's one session line, from the run's own check 6 (PAN contract sections 6 and 10). The check compares two
 * active-session counts: the line says what was compared and never that continuity was verified or that sessions survived.
 * Without a result (NOT_RUN, UNKNOWN or an answer without the field) it says "not evaluated", with the reason when there is one.
 */
export function sessionsCarriedLine(carried: PanSessionsCarried | undefined): string {
  if (!carried || carried.status === "NOT_RUN" || carried.status === "UNKNOWN") {
    const reason = carried?.status === "UNKNOWN" && carried.reason ? ` · ${REASON_WORDS[carried.reason] ?? carried.reason}` : "";
    return `Sessions carried: not evaluated${reason}`;
  }
  const counts = carried.preCount !== null && carried.postCount !== null
    ? ` · before ${carried.preCount}, after ${carried.postCount} (≥ 80 % required)${carried.source ? ` · source ${carried.source}` : ""}` : "";
  return `Sessions carried: ${carried.status}${counts}`;
}
