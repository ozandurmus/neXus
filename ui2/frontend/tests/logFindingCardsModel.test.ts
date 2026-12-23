import { describe, expect, it } from "vitest";

import type { LogScenarioCard } from "../src/auth/adminApi";
import {
  PROVISIONAL_CAP_WORD, cardCountsLine, cardKey, cardStateWord, cardTone, cardsOf, incompleteNote, isCapped, notEvaluatedLine, provenanceLine,
  reviewLine, severityRuleLine, shortId, THRESHOLD_CHANGED_WORD, isThresholdChanged, thresholdLine,
  SUPPRESSION_NOT_APPLIED_WORD, cardSuppressionLine, isCardSuppressed, suppressionNotAppliedLine,
} from "../src/shared-domain/logFindingCardsModel";

const card = (over: Partial<LogScenarioCard> = {}): LogScenarioCard => ({
  card_id: "card.memory.dimm", name: "DIMM memory errors", device_id: "FW-TANGO-04", window_day: "2026-11-24", state: "RAISED",
  severity: "ATTENTION", severity_rule: "CE_AT_LEAST_10_ON_ONE_SLOT_IN_24H", provenance: "PROVISIONAL", labels: [],
  evidence: [{ label: "CE lines (hw.edac.ce) on slot DIMM_A1", value: "12" }], action_text: "Open a hardware case.", finding_ids: ["a".repeat(32)],
  review_state: "OPEN", reason: null, ...over,
});

describe("logFindingCardsModel", () => {
  it("reads no cards from a server that predates them", () => {
    expect(cardsOf({})).toEqual([]);
    expect(cardsOf({ cards: [card()] })).toHaveLength(1);
  });

  it("colours a raised card by its severity and a card that was not evaluated as unknown, never ok", () => {
    expect(cardTone(card())).toBe("warn");
    expect(cardTone(card({ severity: "CRITICAL" }))).toBe("bad");
    expect(cardTone(card({ state: "NOT_EVALUATED", severity: null }))).toBe("unknown");
    expect(cardStateWord(card({ state: "NOT_EVALUATED", severity: null }))).toBe("NOT CHECKED");
    expect(cardStateWord(card())).toBe("ATTENTION");
  });

  it("writes the PROVISIONAL cap in words and names the rule that wanted Critical", () => {
    const capped = card({ labels: ["PROVISIONAL_CAP"], severity_rule: "ANY_UE" });
    expect(isCapped(capped)).toBe(true);
    expect(PROVISIONAL_CAP_WORD).toBe("provisional: severity capped at Attention");
    expect(severityRuleLine(capped)).toBe("Severity rule: any uncorrected memory error (UE) on the day (would be Critical)");
    expect(isCapped(card())).toBe(false);
    expect(severityRuleLine(card())).not.toContain("would be Critical");
    expect(provenanceLine(capped)).toContain("no measurement record or vendor citation");
    expect(provenanceLine(card({ provenance: "VENDOR_DOC" }))).toBe("Provenance: VENDOR_DOC");
  });

  it("says why a card was not evaluated and that this is not a statement of health", () => {
    const n = card({ state: "NOT_EVALUATED", severity: null, severity_rule: null, reason: "COVERAGE_GAP", action_text: null });
    const line = notEvaluatedLine(n) ?? "";
    expect(line).toContain("Card not checked");
    expect(line).toContain("the log window has a gap");
    expect(line).toContain("not a statement that there is no problem");
    expect(severityRuleLine(n)).toBeNull();
    expect(notEvaluatedLine(card())).toBeNull();
    expect(notEvaluatedLine(card({ state: "NOT_EVALUATED", reason: null }))).toContain("the coverage of the day is not known");
  });

  it("counts what it counts and keeps a suppressed underlying finding visible", () => {
    expect(cardCountsLine(card())).toBe("2026-11-24 (device-local day) · reads 1 stored finding of that device-day");
    expect(cardCountsLine(card({ finding_ids: ["a", "b"] }))).toContain("reads 2 stored findings");
    expect(reviewLine(card())).toBeNull();
    expect(reviewLine(card({ review_state: "SUPPRESSED" }))).toBe("Worst underlying finding is SUPPRESSED; the card stays listed");
  });

  it("says when the findings read reached its bound", () => {
    expect(incompleteNote({ cards_complete: false })).toContain("may be missing");
    expect(incompleteNote({ cards_complete: true })).toBeNull();
    expect(incompleteNote({})).toBeNull();
  });

  it("keys a card by id, device and day, and shortens a finding id", () => {
    expect(cardKey(card())).toBe("card.memory.dimm|FW-TANGO-04|2026-11-24");
    expect(shortId("0123456789abcdef")).toBe("01234567");
  });

  it("never words a card as safe, ok or healthy", () => {
    const words = [notEvaluatedLine(card({ state: "NOT_EVALUATED", reason: "COVERAGE_GAP" })), provenanceLine(card()), severityRuleLine(card())].join(" ");
    expect(words.toLowerCase()).not.toMatch(/\b(safe|healthy|all clear)\b/);
  });

  it("reads the old and the new rule words as the same kind of sentence, the new one with the live number", () => {
    expect(severityRuleLine(card())).toBe("Severity rule: 10 or more corrected memory errors (CE) on one slot-label token in one device-local day");
    const changed = card({
      severity_rule: "CE_AT_LEAST_THRESHOLD_ON_ONE_SLOT_IN_24H", labels: ["THRESHOLD_CHANGED"],
      evidence: [{ label: "Threshold: CE lines on one slot-label token in one device-local day that raise the card", value: "threshold 5" }],
    });
    expect(severityRuleLine(changed)).toBe("Severity rule: 5 or more corrected memory errors (CE) on one slot-label token in one device-local day");
    const io = card({
      card_id: "card.disk", severity_rule: "IO_ERROR_AT_LEAST_THRESHOLD_IN_1H", labels: ["THRESHOLD_CHANGED"],
      evidence: [{ label: "Threshold: io.error lines in one device-local hour that raise the card", value: "threshold 2" }],
    });
    expect(severityRuleLine(io)).toBe("Severity rule: 2 or more disk I/O errors inside one device-local hour");
    expect(severityRuleLine(card({ card_id: "card.disk", severity_rule: "IO_ERROR_AT_LEAST_3_IN_1H" }))).toBe("Severity rule: 3 or more disk I/O errors inside one device-local hour");
    // an answer without the threshold line still reads, and never invents a number
    expect(severityRuleLine(card({ severity_rule: "CE_AT_LEAST_THRESHOLD_ON_ONE_SLOT_IN_24H", labels: ["THRESHOLD_CHANGED"] }))).toContain("the operator-set number or more of corrected memory errors");
  });

  it("shows the threshold line and the THRESHOLD_CHANGED label only when the answer carries them", () => {
    const changed = card({ labels: ["PROVISIONAL_CAP", "THRESHOLD_CHANGED"], evidence: [{ label: "Threshold: io.error lines in one device-local hour that raise the card", value: "threshold 2" }] });
    expect(isThresholdChanged(changed)).toBe(true);
    expect(isCapped(changed)).toBe(true);
    expect(THRESHOLD_CHANGED_WORD).toContain("operator threshold");
    expect(thresholdLine(changed)).toBe("io.error lines in one device-local hour that raise the card: threshold 2");
    expect(isThresholdChanged(card())).toBe(false);
    expect(thresholdLine(card())).toBeNull();
    expect(thresholdLine(card({ state: "NOT_EVALUATED", severity: null }))).toBeNull();
  });

  it("reads a card held by a suppression of its card id: the reason, the expiry, and no worst-finding line", () => {
    const held = card({
      review_state: "SUPPRESSED",
      suppression: { suppression_id: "11111111-1111-4111-8111-111111111111", reason: "known noisy slot", expires_at: "2027-01-12T09:30:00Z", acknowledged: false },
    });
    expect(isCardSuppressed(held)).toBe(true);
    expect(cardSuppressionLine(held)).toBe("Suppressed until 2027-01-12: known noisy slot; the card is still derived and counted");
    expect(reviewLine(held)).toBeNull();
    expect(cardTone(held)).toBe("warn"); // still raised, still counted: the severity colour stays
    expect(cardSuppressionLine({ ...held, suppression: { ...held.suppression!, acknowledged: true } })).toContain("(also acknowledged)");
  });

  it("keeps a card whose underlying findings are suppressed on the old line, with no card suppression", () => {
    const viaFindings = card({ review_state: "SUPPRESSED", suppression: null });
    expect(isCardSuppressed(viaFindings)).toBe(false);
    expect(cardSuppressionLine(viaFindings)).toBeNull();
    expect(reviewLine(viaFindings)).toBe("Worst underlying finding is SUPPRESSED; the card stays listed");
    expect(isCardSuppressed(card({ suppression: undefined }))).toBe(false);
  });

  it("says plainly that a suppression exists but a weight 1.0 marker raised the card", () => {
    expect(SUPPRESSION_NOT_APPLIED_WORD).toBe(
      "A suppression exists for this card, but a marker with severity weight 1.0 raised it; it can be acknowledged, not suppressed.");
    const notApplied = card({ suppression_not_applied: true, suppression_note: null });
    expect(suppressionNotAppliedLine(notApplied)).toBe(SUPPRESSION_NOT_APPLIED_WORD);
    expect(isCardSuppressed(notApplied)).toBe(false);
    expect(suppressionNotAppliedLine(card({ suppression_not_applied: true, suppression_note: "server sentence" }))).toBe("server sentence");
    expect(suppressionNotAppliedLine(card({ suppression_not_applied: false }))).toBeNull();
    expect(suppressionNotAppliedLine(card())).toBeNull();
  });
});
