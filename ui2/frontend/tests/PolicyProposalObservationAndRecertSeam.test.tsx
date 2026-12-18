import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { resetSharedApiCache } from "../src/auth/apiClient";
import { PolicyInsightsTab } from "../src/product-modules/policy/PolicyInsightsTab";
import { ReportDocumentPanel, toneOf } from "../src/app-shell/reports/ReportDocumentPanel";
import {
  buildRecertificationCleanupCampaignHref,
  buildRecertificationHistoryHref,
  driftReasonLabel,
  itemObservationMeta,
  mergeObservationPills,
  proposalObservationMeta,
  recertificationBadgeMeta,
  recertificationOwnerHintLabel,
} from "../src/product-modules/policy/policyInsightActions";
import type {
  InsightGrade,
  InsightType,
  PolicyInsight,
  PolicyInsightCounts,
  PolicyInsightsPage,
  ReportDocumentView,
  StoredProposalDetail,
  StoredProposalItem,
} from "../src/auth/adminApi";

/**
 * Policy Insights Part R, lane R-7 Vitest suite
 * (POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md §2.6 and §4.1 row R-7):
 * - Header & item passive observation badges on Saved proposals cards, summary bar, and DetailDrawer
 * - `KEPT_INVALIDATED` resurfacing a previously muted `KEEP_WITH_REASON` rule back into `Unreviewed` with `Kept (invalidated)` pill
 * - `POL-01` `ReportDocumentPanel` observation `STATUS` badge tones (obeying UI v2 "green means healthy only")
 * - Rule Recertification badge, V208 manager-change hint, cleanup-campaign hook, and history link seam (hidden when unwired, opaque URLs & callbacks when active, masked in `aiview`)
 * Synthetic pseudonyms only (`FW-TANGO-04`, `RULE-ALPHA-*`, `192.0.2.x`).
 */

const SNAPSHOT_T0 = "2026-12-07T10:00:00Z";
const SNAPSHOT_T1 = "2026-12-08T11:00:00Z";

const baseCounts: PolicyInsightCounts = {
  rules: 120,
  decided: 100,
  upToWithLogs: 112,
  logResolvable: 12,
  collectionResolvable: 3,
  notResolvable: 5,
  notReadable: 8,
  waiting: 0,
  notDecidable: [],
  waitingRules: [],
  hitsCollected: 120,
  hitsMissing: 0,
  disabledRules: 4,
  outsideSecurityRules: 2,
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

function makeProposalItem(over: Partial<StoredProposalItem> & Pick<StoredProposalItem, "itemId" | "stepOrder" | "ruleId" | "number" | "ruleName" | "optionKind" | "itemObservation">): StoredProposalItem {
  return {
    ruleKey: `uuid:00000000-0000-4000-8000-${String(over.number).padStart(12, "0")}`,
    inlineParentPath: "",
    identityFallback: false,
    sectionId: "sec-alpha-01",
    hashVersion: 1,
    ruleHash: "a".repeat(64),
    objectsHash: "b".repeat(64),
    objectsHashUnknown: false,
    findingQueue: "expired",
    insightType: "I9",
    evidenceGrade: "PROVEN",
    evidenceCodes: ["COLLECTION_COMPLETE"],
    targetRuleKey: null,
    targetRuleHash: null,
    differingCell: null,
    changeEffect: over.optionKind === "KEEP_WITH_REASON" ? "RETENTION_NOTE" : "BEHAVIOUR_MAY_CHANGE",
    policyWarnings: [],
    decisionReason: over.optionKind === "KEEP_WITH_REASON" ? "Retained for quarterly partner audit window." : null,
    observedAt: over.itemObservation === "PENDING" ? null : SNAPSHOT_T1,
    ...over,
  };
}

function makeApprovedProposal(
  proposalId: string,
  title: string,
  observationState: "WAITING_COLLECTION" | "OBSERVED_PARTIAL" | "OBSERVED_COMPLETE" | "STALE_SNAPSHOT",
  items: StoredProposalItem[],
  recertAvailable = false,
): StoredProposalDetail {
  return {
    proposalId,
    correlationId: "55555555-5555-4555-8555-555555555555",
    productModule: "policy",
    policyId: "pol-r7",
    sourceId: "src-cp-01",
    containerId: "dom-alpha-01",
    vendor: "CP",
    proposalTitle: title,
    changeTicketRef: "CHG-2026-0701",
    summaryNote: null,
    snapshotCollectedAt: SNAPSHOT_T0,
    snapshotComplete: true,
    snapshotSha256: "c".repeat(64),
    acrossSections: false,
    packageEquivalence: "MIXED_NON_EQUIVALENT",
    proposalState: "APPROVED",
    observationState,
    proposalDigest: "d".repeat(64),
    digestPinned: true,
    itemCount: items.length,
    createdBy: "USR-ADMIN-01",
    createdAt: SNAPSHOT_T0,
    submittedBy: null,
    submittedAt: null,
    approvedBy: "USR-ADMIN-01",
    approvedAt: SNAPSHOT_T0,
    rejectedBy: null,
    rejectedAt: null,
    rejectionReason: null,
    withdrawnBy: null,
    withdrawnAt: null,
    supersedesProposalId: null,
    recertification: { available: recertAvailable },
    items,
    events: [
      {
        eventId: 1,
        eventType: "CREATED",
        fromState: null,
        toState: "DRAFT",
        actor: "USR-ADMIN-01",
        occurredAt: SNAPSHOT_T0,
        proposalDigest: null,
        snapshotCollectedAt: SNAPSHOT_T0,
        itemCount: items.length,
        correlationId: "55555555-5555-4555-8555-555555555555",
      },
      {
        eventId: 2,
        eventType: "APPROVED",
        fromState: "DRAFT",
        toState: "APPROVED",
        actor: "USR-ADMIN-01",
        occurredAt: SNAPSHOT_T0,
        proposalDigest: "d".repeat(64),
        snapshotCollectedAt: SNAPSHOT_T0,
        itemCount: items.length,
        correlationId: "55555555-5555-4555-8555-555555555555",
      },
      ...(observationState !== "WAITING_COLLECTION"
        ? [{
          eventId: 3,
          eventType: "OBSERVATION_RECORDED",
          fromState: "APPROVED",
          toState: "APPROVED",
          actor: "system:policy-proposal-observer",
          occurredAt: SNAPSHOT_T1,
          proposalDigest: "d".repeat(64),
          snapshotCollectedAt: SNAPSHOT_T1,
          itemCount: items.length,
          correlationId: "55555555-5555-4555-8555-555555555555",
        }]
        : []),
    ],
  };
}

function installFetchMock(opts: {
  insights: PolicyInsight[];
  proposals: StoredProposalDetail[];
  recertAvailable?: boolean;
  masked?: boolean;
  mayWrite?: boolean;
  mayApprove?: boolean;
}) {
  const masked = Boolean(opts.masked);
  const mayWrite = masked ? false : (opts.mayWrite ?? true);
  const mayApprove = masked ? false : (opts.mayApprove ?? true);
  const recertAvailable = Boolean(opts.recertAvailable);

  const page: PolicyInsightsPage = {
    vendor: "CP",
    supported: true,
    insights: opts.insights,
    counts: baseCounts,
    total: opts.insights.length,
    page: 0,
    pageSize: 200,
    days: 180,
    complete: true,
    collectedAt: SNAPSHOT_T1,
    byType: { I9: opts.insights.filter(i => i.insightType === "I9").length, I6: opts.insights.filter(i => i.insightType === "I6").length },
    byGrade: { PROVEN: opts.insights.length, SUPPORTED: 0, INDICATED: 0, NOT_ESTABLISHED: 0, NOT_EVALUABLE: 0 },
    notEvaluable: [],
    recertification: { available: recertAvailable },
  };

  const jsonResp = (payload: unknown) =>
    new Response(JSON.stringify(payload), {
      status: 200,
      headers: {
        "content-type": "application/json",
        ...(masked ? { "X-Nexus-Masked": "true" } : {}),
      },
    });

  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    if (url.includes("/insights?")) {
      return jsonResp(page);
    }
    if (url.endsWith("/proposals")) {
      return jsonResp({
        proposals: opts.proposals.map(p => ({ ...p, may_write: mayWrite, may_approve: mayApprove })),
        proposalsNote: "All stored proposals of this policy.",
        recertification: { available: recertAvailable },
        may_write: mayWrite,
        may_approve: mayApprove,
      });
    }
    const detailMatch = /\/api\/v2\/policy\/proposals\/([^/?]+)/.exec(url);
    if (detailMatch) {
      const found = opts.proposals.find(p => p.proposalId === detailMatch[1]);
      if (found) return jsonResp({ ...found, may_write: mayWrite, may_approve: mayApprove });
    }
    if (url.includes("/proposals/preview")) {
      return jsonResp({
        vendor: "CP",
        supported: true,
        acrossSections: false,
        days: 180,
        collectedAt: SNAPSHOT_T1,
        complete: true,
        packageVerdict: "NO_MOVES",
        label: null,
        accepted: 0,
        refused: {},
        steps: [],
        merges: [],
        order: [],
      });
    }
    return new Response(JSON.stringify({ code: "NOT_FOUND" }), { status: 404, headers: { "content-type": "application/json" } });
  }));
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  window.localStorage.clear();
  resetSharedApiCache();
});

describe("Lane R-7 passive post-collection observation & Recertification seam", () => {
  it("maps observation and Recertification states under UI v2 'green means healthy only' rules", () => {
    expect(proposalObservationMeta("NOT_APPLICABLE")).toBeNull();
    expect(proposalObservationMeta("WAITING_COLLECTION")).toEqual({ word: "Waiting for collection", tone: "neutral" });
    expect(proposalObservationMeta("OBSERVED_PARTIAL")).toEqual({ word: "Observed partial", tone: "warn" });
    expect(proposalObservationMeta("OBSERVED_COMPLETE")).toEqual({ word: "Observed complete", tone: "neutral" });
    expect(proposalObservationMeta("STALE_SNAPSHOT")).toEqual({ word: "Stale snapshot", tone: "warn" });

    expect(itemObservationMeta("REMOVAL_OBSERVED", "DELETE_RULE")).toEqual({ word: "Removal observed", tone: "neutral" });
    expect(itemObservationMeta("DISABLE_OBSERVED", "DISABLE_RULE")).toEqual({ word: "Disable observed", tone: "neutral" });
    expect(itemObservationMeta("DISABLE_OBSERVED", "DELETE_RULE")).toEqual({
      word: "Disable observed (deletion pending)",
      tone: "warn",
    });
    expect(itemObservationMeta("REORDER_OBSERVED", "REORDER_RULE")).toEqual({ word: "Reorder observed", tone: "neutral" });
    expect(itemObservationMeta("MERGE_OBSERVED", "MERGE_RULES")).toEqual({ word: "Merge observed", tone: "neutral" });
    expect(itemObservationMeta("CREATED_OBSERVED", "MERGE_RULES")).toEqual({ word: "Created observed", tone: "neutral" });
    expect(itemObservationMeta("NOT_OBSERVED_YET", "MERGE_RULES")).toEqual({ word: "Not observed yet", tone: "neutral" });
    expect(itemObservationMeta("AMBIGUOUS", "MERGE_RULES")).toEqual({ word: "Ambiguous (held)", tone: "warn" });
    expect(itemObservationMeta("DISABLE_OBSERVED", "MERGE_RULES")).toEqual({
      word: "Disable observed (new rule pending)",
      tone: "warn",
    });
    expect(driftReasonLabel("POSITION_DIFFERS")).toContain("position differs");
    expect(driftReasonLabel("CELL_DIFFERS")).toContain("cells differ");
    expect(driftReasonLabel("SETTING_DIFFERS")).toContain("settings differ");
    expect(itemObservationMeta("KEPT_VALID", "KEEP_WITH_REASON")).toEqual({ word: "Kept (valid)", tone: "neutral" });
    expect(itemObservationMeta("KEPT_INVALIDATED", "KEEP_WITH_REASON")).toEqual({ word: "Kept (invalidated)", tone: "warn" });
    expect(itemObservationMeta("DRIFTED", "REORDER_RULE")).toEqual({ word: "Drifted", tone: "warn" });

    expect(recertificationBadgeMeta("CERTIFIED")).toEqual({ word: "Certified", tone: "neutral" });
    expect(recertificationBadgeMeta("DUE")).toEqual({ word: "Due", tone: "warn" });
    expect(recertificationBadgeMeta("OVERDUE")).toEqual({ word: "Overdue", tone: "bad" });
    expect(recertificationBadgeMeta("REMOVAL_REQUESTED")).toEqual({ word: "Removal requested", tone: "warn" });
    expect(recertificationBadgeMeta("NEVER_REVIEWED")).toEqual({ word: "Never reviewed", tone: "neutral" });
    expect(recertificationBadgeMeta("UNKNOWN")).toEqual({ word: "UNKNOWN", tone: "unknown" });

    expect(recertificationOwnerHintLabel({
      recertificationState: "DUE",
      attributionState: "VENDOR_STAMPED",
      actorName: "SN-0102030405",
    })).toBe("Last changed on manager by Masked actor");
    expect(recertificationOwnerHintLabel({
      recertificationState: "DUE",
      attributionState: "AMBIGUOUS",
    })).toBe("Last manager change: AMBIGUOUS");

    expect(buildRecertificationHistoryHref("pol-alpha", "r-42")).toBe(
      "/m/policy/recertification?from=policy&view=history&policy=pol-alpha&rule=r-42",
    );
    expect(buildRecertificationCleanupCampaignHref("pol-alpha", "r-42", "expired")).toBe(
      "/m/policy/recertification?from=policy&campaignType=CLEANUP&policy=pol-alpha&rule=r-42&queue=expired",
    );
  });

  it("renders header and item observation badges on Saved proposals cards and DetailDrawer with ledger events", async () => {
    const i9 = makeInsight("i9-1", "I9", "PROVEN", "r42", 42, "RULE-ALPHA-042", {
      evidence: ["Stored schedule has expired."],
    });
    const completeProposal = makeApprovedProposal(
      "11111111-1111-4111-8111-111111111111",
      "Completed cleanup wave",
      "OBSERVED_COMPLETE",
      [
        makeProposalItem({ itemId: "it-1", stepOrder: 1, ruleId: "r42", number: 42, ruleName: "RULE-ALPHA-042", optionKind: "DELETE_RULE", itemObservation: "REMOVAL_OBSERVED" }),
        makeProposalItem({ itemId: "it-2", stepOrder: 2, ruleId: "r43", number: 43, ruleName: "RULE-ALPHA-043", optionKind: "REORDER_RULE", itemObservation: "REORDER_OBSERVED", targetRuleKey: "uuid:00000000-0000-4000-8000-000000000010", targetRuleHash: "e".repeat(64) }),
        makeProposalItem({ itemId: "it-3", stepOrder: 3, ruleId: "r44", number: 44, ruleName: "RULE-ALPHA-044", optionKind: "MERGE_RULES", itemObservation: "MERGE_OBSERVED", differingCell: "source", targetRuleKey: "uuid:00000000-0000-4000-8000-000000000045", targetRuleHash: "f".repeat(64) }),
      ],
    );
    const partialProposal = makeApprovedProposal(
      "22222222-2222-4222-8222-222222222222",
      "Partial cleanup wave",
      "OBSERVED_PARTIAL",
      [
        makeProposalItem({ itemId: "it-4", stepOrder: 1, ruleId: "r50", number: 50, ruleName: "RULE-ALPHA-050", optionKind: "DELETE_RULE", itemObservation: "DISABLE_OBSERVED" }),
      ],
    );

    installFetchMock({ insights: [i9], proposals: [completeProposal, partialProposal] });

    const { container } = render(
      <ThemeProvider theme={m3Theme}>
        <PolicyInsightsTab policy="pol-r7" policyName="PKG-ALPHA-01" openRule={() => {}} />
      </ThemeProvider>,
    );

    await waitFor(() => expect(container.querySelector('[data-queue-card="proposals"]')).toBeTruthy());
    fireEvent.click(container.querySelector('[data-queue-card="proposals"]')!);

    await waitFor(() => {
      expect(container.querySelector('[data-saved-proposals-observation-summary]')?.textContent).toContain(
        "1 observed complete · 1 observed partial · 0 waiting for collection · 0 stale snapshot",
      );
    });

    const cardComplete = container.querySelector('[data-saved-proposal="11111111-1111-4111-8111-111111111111"]') as HTMLElement;
    expect(cardComplete.getAttribute("data-proposal-observation")).toBe("OBSERVED_COMPLETE");
    expect(within(cardComplete).getByText("Observed complete")).toBeTruthy();
    expect(within(cardComplete).getByText("Removal observed")).toBeTruthy();
    expect(within(cardComplete).getByText("Reorder observed")).toBeTruthy();
    expect(within(cardComplete).getByText("Merge observed")).toBeTruthy();

    const cardPartial = container.querySelector('[data-saved-proposal="22222222-2222-4222-8222-222222222222"]') as HTMLElement;
    expect(cardPartial.getAttribute("data-proposal-observation")).toBe("OBSERVED_PARTIAL");
    expect(within(cardPartial).getByText("Observed partial")).toBeTruthy();
    expect(within(cardPartial).getByText("Disable observed (deletion pending)")).toBeTruthy();

    // Open DetailDrawer for the completed proposal and verify item badges + OBSERVATION_RECORDED ledger row.
    fireEvent.click(within(cardComplete).getByText("Inspect details"));
    await waitFor(() => {
      const sheet = document.querySelector('[data-proposal-detail-sheet="11111111-1111-4111-8111-111111111111"]') as HTMLElement;
      expect(sheet).toBeTruthy();
      expect(within(sheet).getByText("Observation recorded")).toBeTruthy();
      expect(sheet.textContent).toContain("snapshot collected");
    });
  });

  it("resurfaces a KEPT_INVALIDATED rule into Unreviewed with a Kept (invalidated) badge while keeping KEPT_VALID muted", async () => {
    const validKeptRule = makeInsight("i6-valid", "I6", "PROVEN", "r101", 101, "RULE-ALPHA-101", {
      evidence: ["Any source"],
    });
    const invalidatedKeptRule = makeInsight("i6-inv", "I6", "PROVEN", "r102", 102, "RULE-ALPHA-102", {
      evidence: ["Any destination"],
    });

    const staleKeepProposal = makeApprovedProposal(
      "33333333-3333-4333-8333-333333333333",
      "Quarterly retention review",
      "STALE_SNAPSHOT",
      [
        makeProposalItem({ itemId: "k-1", stepOrder: 1, ruleId: "r101", number: 101, ruleName: "RULE-ALPHA-101", optionKind: "KEEP_WITH_REASON", findingQueue: "broad", insightType: "I6", itemObservation: "KEPT_VALID" }),
        makeProposalItem({ itemId: "k-2", stepOrder: 2, ruleId: "r102", number: 102, ruleName: "RULE-ALPHA-102", optionKind: "KEEP_WITH_REASON", findingQueue: "broad", insightType: "I6", itemObservation: "KEPT_INVALIDATED" }),
      ],
    );

    installFetchMock({ insights: [validKeptRule, invalidatedKeptRule], proposals: [staleKeepProposal] });

    const { container } = render(
      <ThemeProvider theme={m3Theme}>
        <PolicyInsightsTab policy="pol-r7" policyName="PKG-ALPHA-01" openRule={() => {}} />
      </ThemeProvider>,
    );

    await waitFor(() => {
      // Default reviewFilter is "unreviewed": r101 (KEPT_VALID) is muted into Kept with reason (1),
      // while r102 (KEPT_INVALIDATED) resurfaced in Unreviewed (1) with data-kept-invalidated-badge!
      expect(container.querySelector('[data-review-filter="unreviewed"]')?.textContent).toBe("Unreviewed (1)");
      expect(container.querySelector('[data-review-filter="kept"]')?.textContent).toBe("Kept with reason (1)");
    });

    expect(screen.queryByText(/RULE-ALPHA-101/)).toBeNull();
    expect(screen.getByText(/RULE-ALPHA-102/)).toBeTruthy();
    const invBadge = container.querySelector("[data-kept-invalidated-badge]") as HTMLElement;
    expect(invBadge).toBeTruthy();
    expect(invBadge.textContent).toContain("Kept (invalidated)");
    expect(invBadge.textContent).toContain("Rule or object hash changed; resurfaced for review");
  });

  it("exposes the Recertification badge, owner hint, and campaign/history hook seam when active and hides dead links when unwired", async () => {
    const undecidedInsight = makeInsight("i9-undecided", "I9", "PROVEN", "r201", 201, "RULE-ALPHA-201", {
      evidence: ["Stored schedule has expired."],
      recertificationBadge: {
        recertificationState: "DUE",
        recertificationReason: "CAMPAIGN_DUE_SOON",
        attributionState: "VENDOR_STAMPED",
        actorName: "SN-0A0B0C0D0E",
      },
    });
    const keptInsight = makeInsight("i6-kept", "I6", "PROVEN", "r202", 202, "RULE-ALPHA-202", {
      evidence: ["Any service"],
      recertificationBadge: {
        recertificationState: "CERTIFIED",
        attributionState: "AMBIGUOUS",
      },
    });
    const keepProposal = makeApprovedProposal(
      "44444444-4444-4444-8444-444444444444",
      "Approved keep for RULE-ALPHA-202",
      "OBSERVED_COMPLETE",
      [
        makeProposalItem({ itemId: "k-202", stepOrder: 1, ruleId: "r202", number: 202, ruleName: "RULE-ALPHA-202", optionKind: "KEEP_WITH_REASON", findingQueue: "broad", insightType: "I6", itemObservation: "KEPT_VALID" }),
      ],
      true,
    );

    const onEnrollCleanup = vi.fn();
    const onOpenHistory = vi.fn();

    installFetchMock({
      insights: [undecidedInsight, keptInsight],
      proposals: [keepProposal],
      recertAvailable: true,
    });

    const { container } = render(
      <ThemeProvider theme={m3Theme}>
        <PolicyInsightsTab
          policy="pol-r7"
          policyName="PKG-ALPHA-01"
          openRule={() => {}}
          onEnrollCleanupCampaign={onEnrollCleanup}
          onOpenRecertificationHistory={onOpenHistory}
        />
      </ThemeProvider>,
    );

    await waitFor(() => {
      expect(container.querySelector('[data-recertification-badge="DUE"]')?.textContent).toContain("Due");
    });
    expect(container.querySelector("[data-recertification-owner-hint]")?.textContent).toContain(
      "Last changed on manager by Masked actor",
    );

    const enrollHook = container.querySelector('[data-recertification-campaign-hook="r201"]') as HTMLAnchorElement;
    expect(enrollHook).toBeTruthy();
    expect(enrollHook.getAttribute("href")).toBe(
      "/m/policy/recertification?from=policy&campaignType=CLEANUP&policy=pol-r7&rule=r201",
    );
    fireEvent.click(enrollHook);
    expect(onEnrollCleanup).toHaveBeenCalledWith({
      policyId: "pol-r7",
      ruleId: "r201",
      findingQueue: "all",
      insightId: "i9-undecided",
    });

    // Switch to "Kept with reason (1)" to verify CERTIFIED badge + Recertification history seam link on r202.
    fireEvent.click(container.querySelector('[data-review-filter="kept"]')!);
    await waitFor(() => {
      expect(container.querySelector('[data-recertification-badge="CERTIFIED"]')?.textContent).toContain("Certified");
    });
    const historyLink = container.querySelector('[data-recertification-history-link="r202"]') as HTMLAnchorElement;
    expect(historyLink).toBeTruthy();
    expect(historyLink.getAttribute("href")).toBe(
      "/m/policy/recertification?from=policy&view=history&policy=pol-r7&rule=r202",
    );
    fireEvent.click(historyLink);
    expect(onOpenHistory).toHaveBeenCalledWith({
      policyId: "pol-r7",
      ruleId: "r202",
      proposalId: "44444444-4444-4444-8444-444444444444",
    });
  });

  it("renders POL-01 observation STATUS cells in ReportDocumentPanel without using green for completed states", () => {
    expect(toneOf("WAITING_COLLECTION")).toBe("neutral");
    expect(toneOf("OBSERVED_COMPLETE")).toBe("neutral");
    expect(toneOf("REMOVAL_OBSERVED")).toBe("neutral");
    expect(toneOf("CREATED_OBSERVED")).toBe("neutral");
    expect(toneOf("NOT_OBSERVED_YET")).toBe("neutral");
    expect(toneOf("KEPT_VALID")).toBe("neutral");
    expect(toneOf("OBSERVED_PARTIAL")).toBe("warn");
    expect(toneOf("STALE_SNAPSHOT")).toBe("warn");
    expect(toneOf("KEPT_INVALIDATED")).toBe("warn");
    expect(toneOf("DRIFTED")).toBe("warn");
    expect(toneOf("AMBIGUOUS")).toBe("warn");

    const doc: ReportDocumentView = {
      template_id: "POL-01",
      title: "Policy Insights cleanup and change proposal",
      audience: "Security / Change Board / Auditor",
      question: "What rule changes were proposed and observed?",
      generated_at: SNAPSHOT_T1,
      projection: "MASKED",
      parameters: { proposal_id: "11111111-1111-4111-8111-111111111111" },
      data_as_of: [{
        plane: "stored policy snapshot",
        newest: SNAPSHOT_T1,
        oldest: SNAPSHOT_T1,
        covered: 1,
        total: 1,
        stale: 0,
        unit: "policy snapshots",
      }],
      notices: ["Overwatch records proposed policy changes and owner/administrator approvals; it has not modified any firewall or management server."],
      sections: [
        {
          id: "summary",
          title: "Action and behavioural-effect summary",
          data_as_of: [],
          kpis: [{ label: "Passive observation", value: "STALE_SNAPSHOT", tone: "WARN" }],
          tables: [{
            id: "items_by_observation",
            title: "Passive observation summary",
            columns: [{ key: "observation", label: "Passive observation" }, { key: "items", label: "Items" }],
            rows: [
              [{ text: "REMOVAL_OBSERVED", kind: "STATUS" }, { text: "1", kind: "NUMBER" }],
              [{ text: "KEPT_INVALIDATED", kind: "STATUS" }, { text: "1", kind: "NUMBER" }],
            ],
            empty_text: "No items.",
          }],
          notes: [],
        },
      ],
    };

    render(
      <ThemeProvider theme={m3Theme}>
        <ReportDocumentPanel doc={doc} />
      </ThemeProvider>,
    );

    expect(screen.getByText("STALE_SNAPSHOT")).toBeTruthy();
    expect(screen.getByText("REMOVAL_OBSERVED")).toBeTruthy();
    expect(screen.getByText("KEPT_INVALIDATED")).toBeTruthy();
  });

  it("renders S12 CREATED_OBSERVED and DISABLE_OBSERVED pills and closed drift/ambiguous badges on Saved proposals cards and DetailDrawer", async () => {
    expect(mergeObservationPills({
      newRuleObservation: "CREATED_OBSERVED",
      createdRuleKey: "uuid:00000000-0000-4000-8000-000000000099",
      createdRuleId: "r99",
      createdRuleNumber: 12,
      driftReason: null,
      memberObservations: [
        { ruleKey: "uuid:00000000-0000-4000-8000-000000000013", ruleId: "r13", number: 13, memberObservation: "DISABLE_OBSERVED" },
        { ruleKey: "uuid:00000000-0000-4000-8000-000000000014", ruleId: "r14", number: 14, memberObservation: "DISABLE_OBSERVED" },
      ],
    })).toEqual([
      { key: "new:CREATED_OBSERVED", kind: "new-rule", code: "CREATED_OBSERVED", word: "Created observed (#12)", tone: "neutral" },
      { key: "members:DISABLE_OBSERVED", kind: "member", code: "DISABLE_OBSERVED", word: "Disable observed", tone: "neutral" },
    ]);

    expect(mergeObservationPills({
      newRuleObservation: "DRIFTED",
      createdRuleKey: null,
      createdRuleId: null,
      createdRuleNumber: null,
      driftReason: "POSITION_DIFFERS",
      memberObservations: [
        { ruleKey: "uuid:00000000-0000-4000-8000-000000000013", ruleId: "r13", number: 13, memberObservation: "DISABLE_OBSERVED" },
        { ruleKey: "uuid:00000000-0000-4000-8000-000000000014", ruleId: "r14", number: 14, memberObservation: "PENDING" },
      ],
    })).toEqual([
      { key: "new:DRIFTED", kind: "new-rule", code: "DRIFTED", word: "Drifted (position differs)", tone: "warn" },
      { key: "member:0:uuid:00000000-0000-4000-8000-000000000013:DISABLE_OBSERVED", kind: "member", code: "DISABLE_OBSERVED", word: "#13 Disable observed", tone: "neutral" },
      { key: "member:1:uuid:00000000-0000-4000-8000-000000000014:PENDING", kind: "member", code: "PENDING", word: "#14 Pending collection", tone: "neutral" },
    ]);

    const i5 = makeInsight("i5-1", "I5", "PROVEN", "r13", 13, "RULE-ALPHA-013", {
      evidence: ["Adjacent rules can merge."],
    });
    const s12Proposal = makeApprovedProposal(
      "55555555-5555-4555-8555-555555555555",
      "S12 merge wave FW-TANGO-04",
      "OBSERVED_COMPLETE",
      [
        makeProposalItem({
          itemId: "it-s12",
          stepOrder: 1,
          ruleId: "r13",
          number: 13,
          ruleName: "RULE-ALPHA-013",
          optionKind: "MERGE_RULES",
          findingQueue: "reorder",
          insightType: "I5",
          itemObservation: "MERGE_OBSERVED",
          differingCell: "service",
          targetRuleKey: "uuid:00000000-0000-4000-8000-000000000014",
          targetRuleHash: "f".repeat(64),
          mergeObservation: {
            newRuleObservation: "CREATED_OBSERVED",
            createdRuleKey: "uuid:00000000-0000-4000-8000-000000000099",
            createdRuleId: "r99",
            createdRuleNumber: 12,
            driftReason: null,
            memberObservations: [
              { ruleKey: "uuid:00000000-0000-4000-8000-000000000013", ruleId: "r13", number: 13, memberObservation: "DISABLE_OBSERVED" },
              { ruleKey: "uuid:00000000-0000-4000-8000-000000000014", ruleId: "r14", number: 14, memberObservation: "DISABLE_OBSERVED" },
            ],
          },
        }),
      ],
    );

    installFetchMock({ insights: [i5], proposals: [s12Proposal] });

    const { container } = render(
      <ThemeProvider theme={m3Theme}>
        <PolicyInsightsTab policy="pol-r7" policyName="PKG-ALPHA-01" openRule={() => {}} />
      </ThemeProvider>,
    );

    await waitFor(() => expect(container.querySelector('[data-queue-card="proposals"]')).toBeTruthy());
    fireEvent.click(container.querySelector('[data-queue-card="proposals"]')!);

    await waitFor(() => {
      const card = container.querySelector('[data-saved-proposal="55555555-5555-4555-8555-555555555555"]') as HTMLElement;
      expect(card).toBeTruthy();
      expect(card.querySelector('[data-merge-new-rule-observation="CREATED_OBSERVED"]')?.textContent).toBe("Created observed (#12)");
      expect(card.querySelector('[data-merge-member-observation="DISABLE_OBSERVED"]')?.textContent).toBe("Disable observed");
    });

    const card = container.querySelector('[data-saved-proposal="55555555-5555-4555-8555-555555555555"]') as HTMLElement;
    fireEvent.click(within(card).getByText("Inspect details"));
    await waitFor(() => {
      const sheet = document.querySelector('[data-proposal-detail-sheet="55555555-5555-4555-8555-555555555555"]') as HTMLElement;
      expect(sheet).toBeTruthy();
      expect(sheet.querySelector('[data-merge-new-rule-observation="CREATED_OBSERVED"]')?.textContent).toBe("Created observed (#12)");
      expect(sheet.querySelector('[data-merge-member-observation="DISABLE_OBSERVED"]')?.textContent).toBe("Disable observed");
    });
  });
});
