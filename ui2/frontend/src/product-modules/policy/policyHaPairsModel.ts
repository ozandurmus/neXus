import type { PolicyHaPairRow, PolicyHaPairsResponse } from "../../auth/adminApi";
import type { Tone } from "../../ui-kit/tone";

/**
 * Pure model of the Hygiene fleet view's "HA pair details" list (PO 2026-11-14 decision 6; design Q5): one display row per
 * ASA context or FortiGate VDOM of an enrolled HA pair. Every word is stated as the service defines it and not
 * strengthened; a word this build does not know is printed as the word, never dropped, and never read as healthy.
 */

export const HA_PAIRS_UNREADABLE = "HA pair details: UNKNOWN (cannot be read)";
export const HA_PAIRS_NONE = "No enrolled ASA or FortiGate HA pair";
export const HA_PAIRS_COUNTS_WHAT = "One row per ASA context or FortiGate VDOM of an enrolled HA pair.";

export interface HaPairDisplayRow {
  /** Opaque pair reference: a React key only, never displayed. */
  readonly key: string;
  readonly vendor: string;
  readonly context: string;
  readonly members: readonly string[];
  readonly outcome: string;
  readonly tone: Tone;
  readonly outcomeSentence: string;
  readonly reasonSentence: string | null;
  readonly ages: string;
}

export interface HaPairsView {
  readonly pairCount: number;
  readonly counts: string;
  readonly rows: readonly HaPairDisplayRow[];
}

const OUTCOME_RANK: Readonly<Record<string, number>> = { HA_POLICY_DIVERGENT: 0, UNKNOWN: 1, SAME: 3 };
const OUTCOME_UNRECOGNISED_RANK = 2;

const OUTCOME_SENTENCE: Readonly<Record<string, string>> = {
  SAME: "Identical policy: counted once",
  HA_POLICY_DIVERGENT: "Policies differ: both members are counted separately and never merged",
  UNKNOWN: "Not compared: both members are counted separately",
};

const REASON_SENTENCE: Readonly<Record<string, string>> = {
  PAIR_IDENTITY_NOT_MATCH: "The recorded pair identity is not a match, so the policies were not compared",
  MEMBER_POLICY_MISSING: "A member has no stored policy snapshot",
  CONTEXT_SET_DIFFERS: "This context exists on one member only",
  SNAPSHOT_HAS_COLLECTION_FAILURES: "A member's snapshot of this context is incomplete",
};

export function vendorWord(vendor: string): string {
  return vendor === "ASA" ? "Cisco ASA" : vendor === "FGT" ? "FortiGate" : vendor;
}

export function outcomeTone(outcome: string): Tone {
  return outcome === "SAME" ? "ok" : outcome === "HA_POLICY_DIVERGENT" ? "warn" : "unknown";
}

/** "3 h 10 min", "12 min", "under 1 min", "2 d 4 h". Null, negative or non-finite is "age UNKNOWN" -- never 0. */
export function ageWords(seconds: unknown): string {
  if (typeof seconds !== "number" || !Number.isFinite(seconds) || seconds < 0) return "age UNKNOWN";
  const minutes = Math.floor(seconds / 60);
  if (minutes < 1) return "under 1 min";
  if (minutes < 60) return `${minutes} min`;
  const hours = Math.floor(minutes / 60);
  if (hours < 48) return minutes % 60 === 0 ? `${hours} h` : `${hours} h ${minutes % 60} min`;
  const days = Math.floor(hours / 24);
  return hours % 24 === 0 ? `${days} d` : `${days} d ${hours % 24} h`;
}

function ageSentence(label: string, seconds: unknown): string {
  const words = ageWords(seconds);
  return words === "age UNKNOWN" ? `${label} snapshot age UNKNOWN` : `${label} snapshot ${words} old`;
}

export function snapshotAges(row: Pick<PolicyHaPairRow, "newerSnapshotAgeSeconds" | "olderSnapshotAgeSeconds">): string {
  return `${ageSentence("older member", row.olderSnapshotAgeSeconds)}; ${ageSentence("newer member", row.newerSnapshotAgeSeconds)}`;
}

/** The member's masked name exactly as the service sent it; "member N" when there is none (the raw device id is never shown). */
export function memberLabels(row: Pick<PolicyHaPairRow, "memberDevices">): readonly string[] {
  const devices = Array.isArray(row.memberDevices) ? row.memberDevices : [];
  const count = Math.max(2, devices.length);
  return Array.from({ length: count }, (_, index) => {
    const name = devices[index]?.name;
    return typeof name === "string" && name.trim() !== "" ? name : `member ${index + 1}`;
  });
}

export function reasonSentence(outcome: string, reason: unknown): string | null {
  if (typeof reason === "string" && reason !== "") return REASON_SENTENCE[reason] ?? reason;
  return outcome === "UNKNOWN" ? "No reason recorded" : null;
}

export function contextWord(context: unknown): string {
  return typeof context === "string" && context.trim() !== "" ? context : "default";
}

const word = (value: unknown): string => (typeof value === "string" && value !== "" ? value : "UNKNOWN");

function displayRow(row: PolicyHaPairRow): HaPairDisplayRow {
  const outcome = word(row.haOutcome);
  return {
    key: String(row.pairRef),
    vendor: vendorWord(word(row.vendor)),
    context: contextWord(row.haContext),
    members: memberLabels(row),
    outcome,
    tone: outcomeTone(outcome),
    outcomeSentence: OUTCOME_SENTENCE[outcome] ?? "This outcome word is not known to this view: not treated as identical",
    reasonSentence: reasonSentence(outcome, row.haReason),
    ages: snapshotAges(row),
  };
}

const rankOf = (outcome: string) => OUTCOME_RANK[outcome] ?? OUTCOME_UNRECOGNISED_RANK;

/** DIVERGENT first, then UNKNOWN, any outcome word this build does not know, then SAME; then pair reference and context. */
export function orderRows(rows: readonly PolicyHaPairRow[]): readonly PolicyHaPairRow[] {
  return [...rows].sort((a, b) =>
    rankOf(word(a.haOutcome)) - rankOf(word(b.haOutcome))
    || (word(a.haOutcome) < word(b.haOutcome) ? -1 : word(a.haOutcome) > word(b.haOutcome) ? 1 : 0)
    || String(a.pairRef).localeCompare(String(b.pairRef))
    || contextWord(a.haContext).localeCompare(contextWord(b.haContext)));
}

const count = (value: unknown, fallback: number): number => (typeof value === "number" && Number.isFinite(value) && value >= 0 ? value : fallback);

/** "N contexts: a identical, b divergent, c not compared" (+ outcome words this build does not know, from the rows). */
export function countsSentence(answer: PolicyHaPairsResponse, rows: readonly PolicyHaPairRow[]): string {
  const byOutcome = answer.contextRowsByOutcome && typeof answer.contextRowsByOutcome === "object" ? answer.contextRowsByOutcome : {};
  const listed = (outcome: string) => rows.filter(row => word(row.haOutcome) === outcome).length;
  const same = count(byOutcome.SAME, listed("SAME")), divergent = count(byOutcome.HA_POLICY_DIVERGENT, listed("HA_POLICY_DIVERGENT")), unknown = count(byOutcome.UNKNOWN, listed("UNKNOWN"));
  const other = new Map<string, number>();
  for (const row of rows) { const outcome = word(row.haOutcome); if (!(outcome in OUTCOME_RANK)) other.set(outcome, (other.get(outcome) ?? 0) + 1); }
  const extra = [...other].sort(([a], [b]) => a.localeCompare(b)).map(([outcome, n]) => `, ${n} ${outcome}`).join("");
  const total = count(answer.contextRowCount, rows.length);
  return `${total} ${total === 1 ? "context" : "contexts"}: ${same} identical, ${divergent} divergent, ${unknown} not compared${extra}`;
}

/** The view of an answer, or null when the answer cannot be read as one (the screen then says UNKNOWN, never "no pairs"). */
export function haPairsView(answer: unknown): HaPairsView | null {
  if (typeof answer !== "object" || answer === null) return null;
  const body = answer as PolicyHaPairsResponse;
  if (!Array.isArray(body.contextRows)) return null;
  if (body.contextRows.some(row => typeof row !== "object" || row === null)) return null;
  const pairCount = count(body.pairCount, Number.NaN);
  if (Number.isNaN(pairCount)) return null;
  const ordered = orderRows(body.contextRows);
  return { pairCount, counts: countsSentence(body, ordered), rows: ordered.map(displayRow) };
}
