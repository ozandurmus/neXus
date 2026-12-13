import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import { m3Theme } from "../src/theme/m3Theme";
import { LogFindingCards } from "../src/shared-domain/LogFindingCards";
import type { LogScenarioCard } from "../src/auth/adminApi";

/**
 * A scenario card that a suppression of its card id holds (design section 7.3): it is still listed, still counted, reads
 * SUPPRESSED with the reason and the expiry; a card raised by a weight 1.0 marker is never held and says why. Synthetic state only.
 */
const card = (over: Partial<LogScenarioCard> = {}): LogScenarioCard => ({
  card_id: "card.memory.dimm", name: "DIMM memory errors", device_id: "FW-TANGO-04", window_day: "2026-11-24", state: "RAISED",
  severity: "ATTENTION", severity_rule: "CE_AT_LEAST_10_ON_ONE_SLOT_IN_24H", provenance: "PROVISIONAL", labels: [],
  evidence: [{ label: "CE lines (hw.edac.ce) on slot DIMM_A1", value: "12" }], action_text: "Open a hardware case.", finding_ids: ["a".repeat(32)],
  review_state: "OPEN", reason: null, ...over,
});

const view = (cards: readonly LogScenarioCard[]) => render(<ThemeProvider theme={m3Theme}><LogFindingCards cards={cards} complete /></ThemeProvider>);

describe("LogFindingCards: card suppression", () => {
  it("shows a card held by its own suppression as SUPPRESSED with the reason and expiry, and still lists its evidence and findings", () => {
    view([card({
      review_state: "SUPPRESSED",
      suppression: { suppression_id: "11111111-1111-4111-8111-111111111111", reason: "known noisy slot", expires_at: "2027-01-12T09:30:00Z", acknowledged: false },
    })]);
    const el = screen.getByTestId("log-finding-card");
    expect(el.getAttribute("data-review-state")).toBe("SUPPRESSED");
    expect(el.getAttribute("data-severity")).toBe("ATTENTION");
    expect(el.textContent).toContain("SUPPRESSED");
    expect(screen.getByTestId("card-suppression").textContent).toBe("Suppressed until 2027-01-12: known noisy slot; the card is still derived and counted");
    expect(screen.queryByTestId("card-review")).toBeNull();
    expect(screen.getByTestId("card-evidence").textContent).toContain("CE lines (hw.edac.ce) on slot DIMM_A1");
    expect(screen.getByTestId("card-findings").textContent).toContain("Findings read (1)");
    expect(screen.queryByTestId("card-suppression-not-applied")).toBeNull();
  });

  it("says that a suppression exists but a weight 1.0 marker raised the card, and does not read the card as suppressed", () => {
    view([card({ card_id: "card.disk", severity: "CRITICAL", suppression_not_applied: true, suppression_note: null, review_state: "OPEN" })]);
    expect(screen.getByTestId("card-suppression-not-applied").textContent).toBe(
      "A suppression exists for this card, but a marker with severity weight 1.0 raised it; it can be acknowledged, not suppressed.");
    expect(screen.queryByTestId("card-suppression")).toBeNull();
    expect(screen.getByTestId("log-finding-card").getAttribute("data-review-state")).toBe("OPEN");
  });

  it("shows no suppression text on a card nothing holds, and keeps the old line for suppressed underlying findings", () => {
    view([card(), card({ card_id: "card.disk", review_state: "SUPPRESSED", suppression: null })]);
    const cards = screen.getAllByTestId("log-finding-card");
    expect(cards[0].textContent).not.toContain("Suppressed");
    expect(cards[1].textContent).toContain("Worst underlying finding is SUPPRESSED; the card stays listed");
    expect(screen.queryByTestId("card-suppression")).toBeNull();
  });
});
