import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { PolicyRuleOrderingPanel, RuleOrderingResultView } from "../src/product-modules/policy/PolicyRuleOrderingPanel";
import type { PolicyRuleOrderingResult } from "../src/auth/adminApi";

const SYNTHETIC_RESULT: PolicyRuleOrderingResult = {
  flow: "FLOW_12_RULE_ORDERING_RECOMMENDATION",
  mode: "READ_ONLY_RECOMMENDATION",
  supported: true,
  vendor: "CP",
  packageId: "pkg-synthetic-01",
  collectedAt: "2026-12-20T00:00:00Z",
  snapshotComplete: true,
  researchRef: "docs/design/POLICY_INSIGHTS_RULE_ORDERING_VENDOR_RESEARCH_2026_12_20.md",
  disclaimer: "Read-only recommendation only; Overwatch has not reordered any rule. Throughput speedup estimates are UNKNOWN and not computed.",
  vendorCitations: [
    { id: "CP-1", title: "Top-to-bottom first-match evaluation", url: "https://sc1.checkpoint.com/example" },
  ],
  caveats: ["Check Point Hit Count default retention is 3 months; counts can decrease as older data ages out (CP-4, CP-5)."],
  counts: {
    recommended: 1,
    safe: 1,
    safeInspectionChanges: 0,
    unshadowPartial: 0,
    highHitPromote: 1,
    blocked: 1,
    excludedDisabled: 2,
    excludedScheduled: 1,
    excludedNoHits: 3,
    excludedZeroHits: 4,
    excludedTopOrNoLower: 1,
    excludedInherited: 6,
  },
  recommendations: [
    {
      category: "HIGH_HIT_PROMOTE",
      result: "SAFE",
      equivalence: "EQUIVALENT",
      grade: "PROVEN",
      ruleId: "r2",
      ruleNumber: 2,
      ruleLabel: "2 · FW-TANGO-04-HIGH",
      targetRuleId: "r1",
      targetRuleNumber: 1,
      targetRuleLabel: "1 · FW-TANGO-04-LOW",
      positionsUp: 1,
      ruleHits: 5000,
      targetHits: 5,
      hitDelta: 4995,
      citationIds: ["CP-1", "CP-4"],
      reason: "HIGHER_HIT_COUNT_BELOW_LOWER",
      crossedCount: 1,
      changedRules: 0,
    },
  ],
  moreRecommendations: 2,
  blocked: [
    {
      category: "HIGH_HIT_PROMOTE",
      blocker: "UNSAFE_DIFFERENT_EFFECT",
      ruleId: "r4",
      ruleNumber: 4,
      ruleLabel: "4 · FW-JULIET-06-BLOCKED",
      targetRuleId: "r3",
      targetRuleNumber: 3,
      targetRuleLabel: "3 · FW-JULIET-06-DROP",
      ruleHits: 900,
      targetHits: 10,
      hitDelta: 890,
      citationIds: ["CP-1", "CP-4"],
    },
  ],
  moreBlocked: 1,
  digest: "a".repeat(64),
};

describe("PolicyRuleOrderingPanel", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("renders recommended moves, blocked items, capped +N more notices, exclusions, and caveats", () => {
    render(<RuleOrderingResultView result={SYNTHETIC_RESULT} onDownload={() => {}} busy={false} />);
    expect(screen.getByText(/Read-only recommendation only/i)).toBeTruthy();
    expect(screen.getByText(/Move 2 · FW-TANGO-04-HIGH above 1 · FW-TANGO-04-LOW/)).toBeTruthy();
    expect(screen.getByText(/SAFE \(no behaviour change\)/)).toBeTruthy();
    expect(screen.getByText(/\+4,995/)).toBeTruthy();
    expect(screen.getByText(/\+2 more recommended moves not listed/)).toBeTruthy();
    expect(screen.getByText(/Blocked: conflicts with an earlier rule/)).toBeTruthy();
    expect(screen.getByText(/\+1 more/)).toBeTruthy();
    expect(screen.getByText(/2 disabled, 1 scheduled, 3 without hit counters \(UNKNOWN\)/)).toBeTruthy();
    expect(screen.getByText(/6 inherited \(not owned by this package\)/)).toBeTruthy();
    expect(screen.getByRole("link", { name: "Top-to-bottom first-match evaluation" }).getAttribute("href")).toBe("https://sc1.checkpoint.com/example");
  });

  it("fetches recommendations only when the operator clicks Evaluate rule ordering", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes("/rule-ordering")) {
        return new Response(JSON.stringify({ ruleOrdering: SYNTHETIC_RESULT }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response("{}", { status: 404 });
    });

    render(<PolicyRuleOrderingPanel policy="pkg-synthetic-01" />);
    expect(fetchMock).not.toHaveBeenCalled();

    fireEvent.click(screen.getByText("Rule ordering recommendation (Flow 12, read-only)"));
    fireEvent.click(screen.getByRole("button", { name: "Evaluate rule ordering" }));

    await waitFor(() => {
      expect(screen.getByText(/Move 2 · FW-TANGO-04-HIGH above 1 · FW-TANGO-04-LOW/)).toBeTruthy();
    });
  });

  it("shows explicit unsupported message without claiming OK", () => {
    render(
      <RuleOrderingResultView
        result={{ ...SYNTHETIC_RESULT, supported: false, vendor: "ASA", recommendations: [], blocked: [] }}
        onDownload={() => {}}
        busy={false}
      />,
    );
    expect(screen.getByText(/not supported for vendor ASA/i)).toBeTruthy();
  });
});
