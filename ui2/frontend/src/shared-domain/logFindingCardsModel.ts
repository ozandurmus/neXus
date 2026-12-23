import { severityTone } from "../ui-kit/severity";
import type { LogFindingsAnswer, LogScenarioCard } from "../auth/adminApi";
import type { Tone } from "../ui-kit/tone";

/**
 * The reading of the layer C scenario cards (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 5). Pure functions, no fetch:
 * every number says what it counts, a card that was not evaluated is never worded as "no problem", and a PROVISIONAL cap is
 * written out in words.
 */

export const PROVISIONAL_CAP_WORD = "provisional: severity capped at Attention";

const RULE_WORDS: Record<string, string> = {
  ANY_UE: "any uncorrected memory error (UE) on the day",
  CE_AT_LEAST_10_ON_ONE_SLOT_IN_24H: "10 or more corrected memory errors (CE) on one slot-label token in one device-local day",
  FS_READONLY: "a filesystem was remounted read-only",
  IO_ERROR_AT_LEAST_3_IN_1H: "3 or more disk I/O errors inside one device-local hour",
};

/** The rule words of a card derived at an operator threshold (V384); the number is read from the card's own threshold evidence line. */
const THRESHOLD_RULE_WORDS: Record<string, (count: string) => string> = {
  CE_AT_LEAST_THRESHOLD_ON_ONE_SLOT_IN_24H: (count) => `${count} corrected memory errors (CE) on one slot-label token in one device-local day`,
  IO_ERROR_AT_LEAST_THRESHOLD_IN_1H: (count) => `${count} disk I/O errors inside one device-local hour`,
};

export const THRESHOLD_CHANGED_WORD = "raised at an operator threshold, not the design default";

const REASON_WORDS: Record<string, string> = {
  GAP: "the log window has a gap, so lines may be missing",
  NOT_COLLECTED: "the logs of the day were not collected",
  UNPARSED_HIGH: "too many lines could not be parsed",
  UNSUPPORTED: "the source is not analysed",
  MASKING_UNAVAILABLE: "masking was unavailable",
  EVALUATION_FAILED: "the evaluation failed",
  UNKNOWN: "the coverage of the day is not known",
};

/** The cards of the answer; a server that predates them gives none. */
export function cardsOf(answer: Pick<LogFindingsAnswer, "cards">): readonly LogScenarioCard[] {
  return answer.cards ?? [];
}

export function cardKey(card: LogScenarioCard): string {
  return `${card.card_id}|${card.device_id}|${card.window_day}`;
}

export function cardTone(card: LogScenarioCard): Tone {
  if (card.state !== "RAISED") return "unknown";
  return card.severity ? severityTone(card.severity) : "neutral";
}

export function cardStateWord(card: LogScenarioCard): string {
  return card.state === "RAISED" ? (card.severity ?? "UNKNOWN") : "NOT CHECKED";
}

export function isCapped(card: LogScenarioCard): boolean {
  return card.labels.includes("PROVISIONAL_CAP");
}

/** A card derived at a threshold that is not the design default carries this label (V384). */
export function isThresholdChanged(card: LogScenarioCard): boolean {
  return card.labels.includes("THRESHOLD_CHANGED");
}

/** The threshold evidence line of a raised card ("threshold 10"), or null when the answer does not carry one (an older server). */
export function thresholdLine(card: LogScenarioCard): string | null {
  if (card.state !== "RAISED") return null;
  const line = card.evidence.find((l) => l.label.startsWith("Threshold:"));
  return line ? `${line.label.replace(/^Threshold: /, "")}: ${line.value}` : null;
}

function thresholdNumber(card: LogScenarioCard): string | null {
  const m = /^threshold ([0-9]{1,4})$/.exec(card.evidence.find((l) => l.label.startsWith("Threshold:"))?.value ?? "");
  return m ? m[1] : null;
}

/** The rule that set the severity; for a capped card it is the rule that wanted CRITICAL. Old and new rule words read alike. */
export function severityRuleLine(card: LogScenarioCard): string | null {
  if (card.state !== "RAISED" || !card.severity_rule) return null;
  const n = thresholdNumber(card);
  const dynamic = THRESHOLD_RULE_WORDS[card.severity_rule];
  const word = dynamic ? (dynamic(n !== null ? `${n} or more` : "the operator-set number or more of")) : (RULE_WORDS[card.severity_rule] ?? card.severity_rule);
  return isCapped(card) ? `Severity rule: ${word} (would be Critical)` : `Severity rule: ${word}`;
}

export function provenanceLine(card: LogScenarioCard): string {
  return card.provenance === "PROVISIONAL"
    ? "Provenance: PROVISIONAL (no measurement record or vendor citation exists for this card yet)"
    : `Provenance: ${card.provenance}`;
}

/** A card that could not be proven says so and why; never "no problem". */
export function notEvaluatedLine(card: LogScenarioCard): string | null {
  if (card.state !== "NOT_EVALUATED") return null;
  const word = (card.reason ?? "").replace(/^COVERAGE_/, "") || "UNKNOWN";
  return `Card not checked: ${REASON_WORDS[word] ?? `reason code ${word}`}. This is not a statement that there is no problem.`;
}

/** What the figures of the card count. */
export function cardCountsLine(card: LogScenarioCard): string {
  const n = card.finding_ids.length;
  return `${card.window_day} (device-local day) · reads ${n} stored finding${n === 1 ? "" : "s"} of that device-day`;
}

/** The plain sentence for a card that a suppression names but a marker with severity weight 1.0 raised (design section 7.3). */
export const SUPPRESSION_NOT_APPLIED_WORD =
  "A suppression exists for this card, but a marker with severity weight 1.0 raised it; it can be acknowledged, not suppressed.";

/**
 * Whether a suppression of the card id holds this card: the server reads it SUPPRESSED and names the suppression. A card that is
 * SUPPRESSED with no suppression object has suppressed underlying findings instead (see {@link reviewLine}).
 */
export function isCardSuppressed(card: LogScenarioCard): boolean {
  return card.review_state === "SUPPRESSED" && card.suppression != null;
}

/** "Suppressed until 2026-12-13: known noise (also acknowledged)"; null for a card no suppression of its id holds. */
export function cardSuppressionLine(card: LogScenarioCard): string | null {
  const s = card.suppression;
  if (!isCardSuppressed(card) || !s) return null;
  return `Suppressed until ${s.expires_at.slice(0, 10)}: ${s.reason}${s.acknowledged ? " (also acknowledged)" : ""}; the card is still derived and counted`;
}

/** The not-applied sentence, or null: a card with no suppression flag says nothing. The server's own sentence wins when it sends one. */
export function suppressionNotAppliedLine(card: LogScenarioCard): string | null {
  return card.suppression_not_applied === true ? (card.suppression_note || SUPPRESSION_NOT_APPLIED_WORD) : null;
}

/** The review state of the worst underlying finding stays visible; a suppressed finding never hides its card. A card held by its own suppression says so in its suppression line instead. */
export function reviewLine(card: LogScenarioCard): string | null {
  if (card.review_state === "OPEN" || isCardSuppressed(card)) return null;
  return `Worst underlying finding is ${card.review_state}; the card stays listed`;
}

/** Says when the server's findings read reached its bound, so a card may be missing. */
export function incompleteNote(answer: Pick<LogFindingsAnswer, "cards_complete">): string | null {
  return answer.cards_complete === false
    ? "The findings read reached its bound: a card may be missing or its counts partial. Narrow with the CLI (log-findings)."
    : null;
}

export function shortId(id: string): string {
  return id.slice(0, 8);
}
