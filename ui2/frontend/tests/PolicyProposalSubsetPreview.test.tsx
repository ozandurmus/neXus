import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { resetSharedApiCache } from "../src/auth/apiClient";
import { PolicyInsightsTab } from "../src/product-modules/policy/PolicyInsightsTab";
import { loadBasket } from "../src/product-modules/policy/policyInsightActions";
import { MAX_PREVIEW_SUBJECTS, defaultSubsetSelection, orderedSubsetIds, proposalBasketItems } from "../src/product-modules/policy/policyProposalModel";
import type {
  InsightGrade,
  InsightType,
  PolicyInsight,
  PolicyInsightCounts,
  PolicyInsightsPage,
  PolicyProposalPreviewRequest,
  PolicyProposalResponse,
} from "../src/auth/adminApi";

/**
 * Policy Insights Part R, Lane R-3 Vitest suite (POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md §2.3 item 2, §4.1 row R-3):
 * interactive subset reorder & merge checkboxes, live stacked Before/After preview (`POST .../proposals/preview`),
 * differential unticking (unticking move A updates move B's verdict, packageVerdict, label, per-step proofs and Before/After),
 * `MAX_PREVIEW_SUBJECTS = 100` truncation (`+N more not tried`), Check Point `acrossSections` vs Palo Alto note,
 * applying recomputed accepted subset to the Proposal Basket, and `aiview` read-only masked projection.
 * Synthetic pseudonyms only (`FW-TANGO-04`, `RULE-ALPHA-*`, `192.0.2.x`).
 */
const COMMAND_TEXT = /mgmt_cli|set access-rule|delete access-rule|add access-rule|clish|install-policy|publish|commit-all|xpath=/i;
const SNAPSHOT_AT = "2026-12-07T10:00:00Z";

const baseCounts: PolicyInsightCounts = {
  rules: 120,
  decided: 110,
  upToWithLogs: 115,
  logResolvable: 5,
  collectionResolvable: 0,
  notResolvable: 5,
  notReadable: 5,
  waiting: 0,
  notDecidable: [],
  waitingRules: [],
  hitsCollected: 120,
  hitsMissing: 0,
  disabledRules: 0,
  outsideSecurityRules: 0,
};

function makeInsight(
  id: string,
  type: InsightType,
  grade: InsightGrade,
  ruleId: string,
  ruleNum: number,
  ruleName: string,
  over: Partial<PolicyInsight> = {},
): PolicyInsight {
  return {
    insightId: id,
    insightType: type,
    evidenceGrade: grade,
    insightScope: "package",
    rules: [{ ruleId, number: ruleNum, name: ruleName, insightRole: "subject" }],
    objectIds: [],
    raiseTo: { evidenceGrade: grade, insightNeeds: "NONE" },
    insightCaveats: grade === "PROVEN" ? ["INSTALL_STATE_NOT_VERIFIED"] : [],
    evidence: [],
    counter: {},
    ...over,
  };
}

const ref = (ruleId: string, ruleNumber: number, ruleName: string) => ({ ruleId, ruleNumber, ruleName });

const i7MoveA = makeInsight("i7-a", "I7", "PROVEN", "sA", 4, "RULE-ALPHA-004", {
  rules: [
    { ruleId: "sA", number: 4, name: "RULE-ALPHA-004", insightRole: "subject" },
    { ruleId: "bA", number: 1, name: "RULE-ALPHA-001", insightRole: "promoteAbove" },
  ],
  counter: { reorderResult: "SAFE", equivalence: "EQUIVALENT", crossedRules: 2, moreCrossed: 0 },
});

const i7MoveB = makeInsight("i7-b", "I7", "PROVEN", "sB", 5, "RULE-ALPHA-005", {
  rules: [
    { ruleId: "sB", number: 5, name: "RULE-ALPHA-005", insightRole: "subject" },
    { ruleId: "bB", number: 3, name: "RULE-ALPHA-003", insightRole: "promoteAbove" },
  ],
  counter: { reorderResult: "SAFE", equivalence: "EQUIVALENT", crossedRules: 1, moreCrossed: 0 },
});

const i7MoveInspection = makeInsight("i7-insp", "I7", "PROVEN", "sInsp", 8, "RULE-ALPHA-008", {
  rules: [
    { ruleId: "sInsp", number: 8, name: "RULE-ALPHA-008", insightRole: "subject" },
    { ruleId: "bInsp", number: 7, name: "RULE-ALPHA-007", insightRole: "promoteAbove" },
  ],
  counter: { reorderResult: "SAFE_INSPECTION_CHANGES", equivalence: "CHANGES", crossedRules: 0, moreCrossed: 0 },
});

const i5MergeM1 = makeInsight("i5-m1", "I5", "PROVEN", "m1", 10, "RULE-ALPHA-010", {
  rules: [
    { ruleId: "m1", number: 10, name: "RULE-ALPHA-010", insightRole: "subject" },
    { ruleId: "m2", number: 11, name: "RULE-ALPHA-011", insightRole: "merged" },
  ],
  counter: { mergeResult: "MERGE_CANDIDATE", differingCell: "source" },
});

function buildPage(insights: PolicyInsight[], vendor = "CP"): PolicyInsightsPage {
  const byType: Record<string, number> = {};
  const byGrade: Record<string, number> = { PROVEN: 0, SUPPORTED: 0, INDICATED: 0, NOT_ESTABLISHED: 0, NOT_EVALUABLE: 0 };
  for (const row of insights) {
    byType[row.insightType] = (byType[row.insightType] ?? 0) + 1;
    byGrade[row.evidenceGrade] = (byGrade[row.evidenceGrade] ?? 0) + 1;
  }
  return {
    vendor,
    supported: true,
    insights,
    counts: baseCounts,
    total: insights.length,
    page: 0,
    pageSize: 200,
    days: 180,
    complete: true,
    collectedAt: SNAPSHOT_AT,
    byType,
    byGrade,
    safeReorder: {
      evaluated: 5,
      safe: 2,
      safeInspectionChanges: 1,
      unsafeDifferentEffect: 1,
      anchorBlocked: 1,
      crossesSection: vendor === "CP" ? 1 : 0,
      notProven: 0,
      notEvaluable: [],
    },
    merge: {
      evaluated: 12,
      candidates: 1,
      alreadyShadowed: 0,
      differsInSeveralCells: 8,
      differentEffect: 2,
      differentInstallOn: 0,
      anchorBlocked: 1,
      notProven: 0,
      notEvaluable: [],
    },
    notEvaluable: [],
  };
}

function differentialPreviewResponder(body: PolicyProposalPreviewRequest, vendor = "CP"): PolicyProposalResponse {
  const moves = body.moveRuleIds ?? [];
  const merges = body.mergeSurvivingRuleIds ?? [];
  const across = body.acrossSections === true;
  const cap = MAX_PREVIEW_SUBJECTS;
  const triedMoves = moves.slice(0, cap);
  const notTried = Math.max(0, moves.length - triedMoves.length);
  const truncated = notTried > 0;

  const hasA = triedMoves.includes("sA");
  const hasB = triedMoves.includes("sB");
  const hasInsp = triedMoves.includes("sInsp");
  const hasM1 = merges.includes("m1");

  const steps = triedMoves.map(id => {
    if (id === "sA") {
      return {
        subject: ref("sA", 4, "RULE-ALPHA-004"),
        above: ref("bA", 1, "RULE-ALPHA-001"),
        result: "SAFE",
        accepted: true,
        equivalence: "EQUIVALENT",
        crossedRules: 2,
        inspectionChanges: false,
        ...(across ? {
          crossesSection: true,
          leavesSection: { sectionId: "sec-2", sectionName: "SEC-BRAVO-02" },
          entersSection: { sectionId: "sec-1", sectionName: "SEC-ALPHA-01" },
        } : {}),
        crossedProof: [
          { ruleId: "x", ruleName: "RULE-ALPHA-002", ruleNumber: 2, crossedReason: "disjoint", inspectionChanges: false },
          { ruleId: "bB", ruleName: "RULE-ALPHA-003", ruleNumber: 3, crossedReason: "same verdict effect", inspectionChanges: false },
        ],
      };
    }
    if (id === "sB") {
      if (hasA) {
        // Stacking refusal: when sA moved first, sB now crosses x (Drop) and is refused!
        return {
          subject: ref("sB", 5, "RULE-ALPHA-005"),
          above: ref("sA", 4, "RULE-ALPHA-004"),
          result: "UNSAFE_DIFFERENT_EFFECT",
          accepted: false,
          equivalence: null,
          crossedRules: 0,
          inspectionChanges: false,
        };
      }
      // When sA is unticked, sB moves safely above bB!
      return {
        subject: ref("sB", 5, "RULE-ALPHA-005"),
        above: ref("bB", 3, "RULE-ALPHA-003"),
        result: "SAFE",
        accepted: true,
        equivalence: "EQUIVALENT",
        crossedRules: 1,
        inspectionChanges: false,
        crossedProof: [
          { ruleId: "sA", ruleName: "RULE-ALPHA-004", ruleNumber: 4, crossedReason: "same verdict effect", inspectionChanges: false },
        ],
        moreCrossed: 2,
      };
    }
    if (id === "sInsp") {
      return {
        subject: ref("sInsp", 8, "RULE-ALPHA-008"),
        above: ref("bInsp", 7, "RULE-ALPHA-007"),
        result: "SAFE_INSPECTION_CHANGES",
        accepted: true,
        equivalence: "CHANGES",
        crossedRules: 0,
        inspectionChanges: true,
      };
    }
    return {
      subject: ref(id, 99, `RULE-ALPHA-${id}`),
      above: ref("bA", 1, "RULE-ALPHA-001"),
      result: "SAFE",
      accepted: true,
      equivalence: "EQUIVALENT",
      crossedRules: 0,
      inspectionChanges: false,
    };
  });

  const acceptedMoves = steps.filter(s => s.accepted).length;
  const refusedUnsafe = steps.filter(s => !s.accepted && s.result === "UNSAFE_DIFFERENT_EFFECT").length;
  const mergeRows = hasM1 ? [{
    surviving: ref("m1", 10, "RULE-ALPHA-010"),
    merged: ref("m2", 11, "RULE-ALPHA-011"),
    differingCell: "source",
    result: "MERGE_CANDIDATE",
    accepted: true,
    equivalence: "EQUIVALENT",
  }] : [];
  const mergesAccepted = mergeRows.length;
  const anyAccepted = acceptedMoves + mergesAccepted > 0;
  const packageVerdict = !anyAccepted ? "NO_MOVES" : hasInsp ? "CHANGES" : "EQUIVALENT";
  const label = !anyAccepted ? null : hasInsp ? "verdict-safe, inspection changes" : "no behaviour change";

  const before = ["bA", "x", "bB", "sA", "sB", "m1", "m2"];
  let after = [...before];
  if (hasA) {
    after = ["sA", "bA", "x", "bB", "sB", "m1", "m2"];
  } else if (hasB) {
    after = ["bA", "x", "sB", "bB", "sA", "m1", "m2"];
  }
  if (hasM1) {
    after = after.filter(r => r !== "m2");
  }

  return {
    vendor,
    supported: true,
    acrossSections: across,
    days: body.days ?? 180,
    collectedAt: SNAPSHOT_AT,
    complete: true,
    packageVerdict,
    label,
    accepted: acceptedMoves,
    refused: {
      UNSAFE_DIFFERENT_EFFECT: refusedUnsafe,
      ANCHOR_BLOCKED: 0,
      CROSSES_SECTION: 0,
      NOT_PROVEN: 0,
      NO_LONGER_A_CANDIDATE: 0,
    },
    inspectionChanges: hasInsp,
    budgetStopped: false,
    emptyReason: triedMoves.length === 0 ? "no offered move" : null,
    maxSubjects: cap,
    candidatesTotal: moves.length,
    tried: triedMoves.length,
    notTried,
    truncated,
    notTriedNote: truncated ? `+${notTried} more not tried` : null,
    steps,
    merges: mergeRows,
    mergesAccepted,
    mergesRefused: {
      ALREADY_SHADOWED: 0,
      DIFFERS_IN_SEVERAL_CELLS: 0,
      DIFFERENT_EFFECT: 0,
      DIFFERENT_INSTALL_ON: 0,
      ANCHOR_BLOCKED: 0,
      NOT_PROVEN: 0,
      NO_LONGER_A_CANDIDATE: 0,
    },
    mergesBudgetStopped: false,
    mergesEmptyReason: merges.length === 0 ? "no merge candidate" : null,
    mergesNote: null,
    order: anyAccepted ? [{
      sectionId: "sec-1",
      offset: 0,
      totalRules: before.length,
      before,
      after,
      moreRules: 0,
      more: null,
    }] : [],
    caveat: "Moves are stacked in the order shown.",
    insightCaveats: ["INSTALL_STATE_NOT_VERIFIED"],
  };
}

function mountReorderPreview(opts: {
  insights?: PolicyInsight[];
  vendor?: string;
  masked?: boolean;
} = {}) {
  const insights = opts.insights ?? [i7MoveA, i7MoveB, i7MoveInspection, i5MergeM1];
  const vendor = opts.vendor ?? "CP";
  const headers = opts.masked ? { "X-Nexus-Masked": "true" } : undefined;
  const previewCalls: PolicyProposalPreviewRequest[] = [];

  const fetchMock = vi.fn(async (rawUrl: string, init?: RequestInit) => {
    const u = new URL(String(rawUrl), "http://localhost");
    if (u.pathname === "/session/status") {
      return new Response(JSON.stringify({ csrf_token: "csrf-synth-1" }), { status: 200, headers });
    }
    if (u.pathname.endsWith("/proposals/preview")) {
      const parsed = JSON.parse(String(init?.body ?? "{}")) as PolicyProposalPreviewRequest;
      previewCalls.push(parsed);
      return new Response(JSON.stringify(differentialPreviewResponder(parsed, vendor)), { status: 200, headers });
    }
    return new Response(JSON.stringify(buildPage(insights, vendor)), { status: 200, headers });
  });
  vi.stubGlobal("fetch", fetchMock);
  render(<ThemeProvider theme={m3Theme}><PolicyInsightsTab policy="pol-r3" policyName="PKG-ALPHA-01" openRule={vi.fn()} /></ThemeProvider>);
  return { fetchMock, previewCalls };
}

afterEach(() => {
  cleanup();
  resetSharedApiCache();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  window.localStorage.clear();
});

describe("Policy Insights Part R Lane R-3 — Interactive Subset Reorder & Merge Preview", () => {
  it("pre-ticks SAFE I7 moves and I5 merges, recomputes move B's verdict live when move A is unticked, and applies accepted subset to basket", async () => {
    expect(defaultSubsetSelection([i7MoveA, i7MoveB, i7MoveInspection, i5MergeM1])).toEqual({
      moveRuleIds: ["sA", "sB"],
      mergeSurvivingRuleIds: ["m1"],
    });
    expect(orderedSubsetIds([i7MoveA, i7MoveB, i5MergeM1], new Set(["sB", "sA"]), new Set(["m1"]))).toEqual({
      moveRuleIds: ["sA", "sB"],
      mergeSurvivingRuleIds: ["m1"],
    });

    const { previewCalls } = mountReorderPreview();
    await screen.findByRole("region", { name: "Action queues" });

    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="reorder"]')!);
    const previewRegion = await screen.findByRole("region", { name: "Stacked subset preview" });

    // Initial live preview sends pre-ticked SAFE I7 moves ["sA", "sB"] and I5 merge ["m1"] (excluding sInsp).
    await waitFor(() => expect(previewCalls.length).toBeGreaterThanOrEqual(1));
    expect(previewCalls[previewCalls.length - 1]).toEqual({
      moveRuleIds: ["sA", "sB"],
      mergeSurvivingRuleIds: ["m1"],
      acrossSections: false,
      days: 180,
    });

    // With sA ticked, sB is refused (UNSAFE_DIFFERENT_EFFECT) and m2 is struck as merged away in Before/After.
    await waitFor(() => expect(previewRegion.querySelector("[data-proposal-headline]")).toHaveTextContent("No behaviour change"));
    expect(previewRegion).toHaveTextContent("2 of 2 candidate rules tried; 1 moves accepted; 1 refused");
    expect(previewRegion).toHaveTextContent("1 move refused: crosses a rule with another verdict");
    expect(previewRegion.querySelector("[data-step-crossed-proof]")).toHaveTextContent("Disjoint");
    expect(previewRegion.querySelector("[data-step-crossed-proof]")).toHaveTextContent("Same verdict effect");
    expect(previewRegion.querySelector("[data-struck]")).toHaveTextContent("(merged away)");

    // Differential subset test: untick move sA (#4 RULE-ALPHA-004) -> move sB flips from refused to SAFE (accepted)!
    const checkboxA = screen.getByRole("checkbox", { name: "Select rule #4 RULE-ALPHA-004" });
    expect(checkboxA).toBeChecked();
    fireEvent.click(checkboxA);

    await waitFor(() => expect(previewCalls[previewCalls.length - 1].moveRuleIds).toEqual(["sB"]));
    await waitFor(() => expect(previewRegion).toHaveTextContent("1 of 1 candidate rules tried; 1 moves accepted; 0 refused"));
    expect(previewRegion).not.toHaveTextContent("1 move refused");
    expect(previewRegion).toHaveTextContent("Move rule 5 RULE-ALPHA-005 above rule 3 RULE-ALPHA-003");
    expect(previewRegion.querySelector("[data-more-count]")).toHaveTextContent("+2 more");

    // Apply accepted preview (move sB + merge m1 = 2 items) to the Proposal Basket!
    const applyBtn = within(previewRegion).getByRole("button", { name: "Add accepted preview to basket (2)" });
    fireEvent.click(applyBtn);
    const bar = screen.getByRole("region", { name: "Sticky basket bar" });
    expect(bar.querySelector("[data-basket-summary]")).toHaveTextContent("2 rules in basket (0 Disable · 0 Delete · 1 Reorder · 1 Merge · 0 Keep)");
    const savedBasket = loadBasket("pol-r3", false);
    expect(savedBasket.map(b => `${b.ruleId}:${b.optionKind}`)).toEqual(["sB:REORDER_RULE", "m1:MERGE_RULES"]);
    expect(JSON.stringify(savedBasket)).not.toMatch(COMMAND_TEXT);
  });

  it("toggles Check Point acrossSections and inspection-changing moves, while showing Palo Alto section-crossing note", async () => {
    const { previewCalls } = mountReorderPreview({ vendor: "CP" });
    await screen.findByRole("region", { name: "Action queues" });
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="reorder"]')!);
    const previewRegion = await screen.findByRole("region", { name: "Stacked subset preview" });
    await waitFor(() => expect(previewCalls.length).toBeGreaterThanOrEqual(1));

    // Toggle Check Point "Allow moves across sections"
    const acrossCheckbox = within(previewRegion).getByRole("checkbox", { name: /Allow moves across sections/i });
    fireEvent.click(acrossCheckbox);
    await waitFor(() => expect(previewCalls[previewCalls.length - 1].acrossSections).toBe(true));
    await waitFor(() => expect(previewRegion.querySelector("[data-proposal-crossing]")).toHaveTextContent("Includes moves across sections"));

    // Switch sub-filter to "Verdict-safe, inspection changes" and tick sInsp (#8 RULE-ALPHA-008) -> packageVerdict flips to CHANGES!
    fireEvent.click(document.querySelector<HTMLElement>('[data-subfilter="inspection_changes"]')!);
    const inspCheckbox = screen.getByRole("checkbox", { name: "Select rule #8 RULE-ALPHA-008" });
    expect(inspCheckbox).not.toBeChecked();
    fireEvent.click(inspCheckbox);
    await waitFor(() => expect(previewCalls[previewCalls.length - 1].moveRuleIds).toContain("sInsp"));
    await waitFor(() => expect(previewRegion.querySelector("[data-proposal-headline]")).toHaveTextContent(
      "Verdict-safe, inspection changes: review profile and log differences first",
    ));

    // Palo Alto omits the acrossSections checkbox and prints the PAN explanation instead.
    cleanup();
    resetSharedApiCache();
    mountReorderPreview({ vendor: "PAN" });
    await screen.findByRole("region", { name: "Action queues" });
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="reorder"]')!);
    const panPreview = await screen.findByRole("region", { name: "Stacked subset preview" });
    await waitFor(() => expect(panPreview.querySelector("[data-across-not-offered]")).not.toBeNull());
    expect(within(panPreview).queryByRole("checkbox", { name: /Allow moves across sections/i })).toBeNull();
  });

  it("caps > 100 selected move subjects at MAX_PREVIEW_SUBJECTS = 100 with truncated = true and '+N more not tried'", async () => {
    const manyMoves: PolicyInsight[] = Array.from({ length: 105 }, (_, idx) => {
      const n = idx + 1;
      return makeInsight(`i7-cap-${n}`, "I7", "PROVEN", `m-${n}`, n * 2, `RULE-ALPHA-${String(n).padStart(3, "0")}`, {
        rules: [
          { ruleId: `m-${n}`, number: n * 2, name: `RULE-ALPHA-${String(n).padStart(3, "0")}`, insightRole: "subject" },
          { ruleId: `b-${n}`, number: n * 2 - 1, name: `RULE-BROAD-${String(n).padStart(3, "0")}`, insightRole: "promoteAbove" },
        ],
        counter: { reorderResult: "SAFE", equivalence: "EQUIVALENT", crossedRules: 0, moreCrossed: 0 },
      });
    });

    const { previewCalls } = mountReorderPreview({ insights: manyMoves });
    await screen.findByRole("region", { name: "Action queues" });
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="reorder"]')!);

    const previewRegion = await screen.findByRole("region", { name: "Stacked subset preview" });
    await waitFor(() => expect(previewCalls[previewCalls.length - 1]?.moveRuleIds).toHaveLength(105));
    await waitFor(() => expect(previewRegion.querySelector("[data-proposal-truncated]")).toHaveTextContent("+5 more not tried"));
    expect(previewRegion).toHaveTextContent("100 of 105 candidate rules tried; 100 moves accepted; 0 refused · +5 more not tried");
    expect(previewRegion.querySelector("[data-subset-selection-counts]")).toHaveTextContent("105 moves ticked · 0 merges ticked · capped at 100 (+5 more not tried)");
  });

  it("renders masked live preview read-only for aiview with zero write/approve or basket controls", async () => {
    const { previewCalls } = mountReorderPreview({ masked: true });
    await screen.findByRole("region", { name: "Action queues" });
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="reorder"]')!);

    const previewRegion = await screen.findByRole("region", { name: "Stacked subset preview" });
    await waitFor(() => expect(previewCalls.length).toBeGreaterThanOrEqual(1));
    await waitFor(() => expect(previewRegion.querySelector("[data-proposal-headline]")).toHaveTextContent("No behaviour change"));

    // Zero checkboxes in the queue table, zero inline options, zero Add-to-basket or Add-to-change-list write controls!
    const queueTable = screen.getByRole("table", { name: "Policy insights" });
    expect(within(queueTable).queryByRole("checkbox")).toBeNull();
    expect(previewRegion.querySelector("[data-apply-preview-to-basket]")).toBeNull();
    expect(within(previewRegion).queryByRole("button", { name: /Add the proposal to the change list/i })).toBeNull();
    expect(screen.queryByRole("region", { name: "Sticky basket bar" })).toBeNull();
    expect(proposalBasketItems(differentialPreviewResponder({ moveRuleIds: ["sB"], mergeSurvivingRuleIds: ["m1"] }), SNAPSHOT_AT)).toHaveLength(2);
  });
});
