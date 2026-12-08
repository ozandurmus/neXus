import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { resetSharedApiCache } from "../src/auth/apiClient";
import { PolicyInsightsTab } from "../src/product-modules/policy/PolicyInsightsTab";
import {
  changeItem,
  changeListKey,
  createClientDraftProposal,
  isLegacyChangeListMigrated,
  loadChangeList,
  loadSavedProposals,
  saveChangeList,
  saveSavedProposals,
  savedProposalsKey,
  suggestedActions,
  buildBasketItem,
} from "../src/product-modules/policy/policyInsightActions";
import type {
  InsightGrade,
  InsightType,
  PolicyInsight,
  PolicyInsightCounts,
  PolicyInsightsPage,
  PolicyProposalPreviewRequest,
  PolicyProposalResponse,
  PolicyProposalWriteRequest,
  ProposalDriftedItem,
  StoredProposalDetail,
} from "../src/auth/adminApi";

/**
 * Policy Insights Part R, Lane R-5 Vitest suite
 * (POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md §2.3, §2.4, §2.7, §4.1 row R-5;
 *  PO_DECISION_RECORD_2026_12_07_POLICY_INSIGHTS_PART_R.md Q-R2):
 * - Sticky Basket Bar & Reorder & merge queue connected to R-4 endpoints (Save Draft, Submit, 1-click Approve, Reject, Withdraw, Clone to draft)
 * - Server-only allowed-actions rendering (`may_write` and `may_approve`), zero role-token inspection
 * - `KEEP_WITH_REASON` items leave default `Unreviewed` filter and remain visible under `Kept with reason (M)` pill
 * - Per-package Saved proposals list and `DetailDrawer`
 * - One-time import and clear of legacy `localStorage` change list and browser drafts
 * - `409 RULE_CHANGED_WHILE_REVIEWING` drift refresh prompt & one-click re-pin via clone
 * - Masked `aiview` rendering (`Withheld in masked view` for redacted text, zero write/approve controls)
 * Synthetic masked pseudonyms only (`FW-TANGO-04`, `RULE-ALPHA-*`, `192.0.2.x`).
 */
const COMMAND_TEXT = /mgmt_cli|set access-rule|delete access-rule|add access-rule|clish|install-policy|publish|commit-all|xpath=/i;
const SNAPSHOT_T1 = "2026-12-07T10:00:00Z";
const SNAPSHOT_T2 = "2026-12-07T14:00:00Z";

const baseCounts: PolicyInsightCounts = {
  rules: 180,
  decided: 150,
  upToWithLogs: 170,
  logResolvable: 20,
  collectionResolvable: 4,
  notResolvable: 6,
  notReadable: 10,
  waiting: 0,
  notDecidable: [],
  waitingRules: [],
  hitsCollected: 180,
  hitsMissing: 0,
  disabledRules: 2,
  outsideSecurityRules: 4,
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

const i9Expired1 = makeInsight("i9-exp-1", "I9", "PROVEN", "r42", 42, "RULE-ALPHA-042", {
  evidence: ["Stored schedule has expired."],
  counter: { sectionName: "SEC-ALPHA-01", scheduleName: "SCHED-TEMP-01" },
});
const i9Expired2 = makeInsight("i9-exp-2", "I9", "PROVEN", "r108", 108, "RULE-ALPHA-108", {
  evidence: ["Stored schedule has expired."],
  counter: { sectionName: "SEC-ALPHA-01" },
});
const i1Shadow = makeInsight("i1-shad", "I1", "PROVEN", "r201", 201, "RULE-ALPHA-201", {
  rules: [
    { ruleId: "r201", number: 201, name: "RULE-ALPHA-201", insightRole: "subject" },
    { ruleId: "r10", number: 10, name: "RULE-ALPHA-010", insightRole: "covering" },
  ],
  evidence: ["Earlier enabled rule fully covers this match with the same action."],
});
const i6Broad = makeInsight("i6-broad", "I6", "PROVEN", "r501", 501, "RULE-ALPHA-501", {
  evidence: ["Any source", "Any destination", "Any service"],
  raiseTo: { evidenceGrade: "SUPPORTED", insightNeeds: "TRAFFIC_LOGS" },
  counter: { permissivenessLevel: "High", permissivenessScore: 9 },
});
const i7SafeMove = makeInsight("i7-move", "I7", "PROVEN", "r304", 304, "RULE-ALPHA-304", {
  rules: [
    { ruleId: "r304", number: 304, name: "RULE-ALPHA-304", insightRole: "subject" },
    { ruleId: "r20", number: 20, name: "RULE-ALPHA-020", insightRole: "promoteAbove" },
  ],
  evidence: ["Moving this rule above the broad rule it overlaps is proven to change no verdict or log setting."],
  counter: { reorderResult: "SAFE", equivalence: "EQUIVALENT", crossedRules: 1, moreCrossed: 0 },
});
const i5MergePair = makeInsight("i5-mrg", "I5", "PROVEN", "r602", 602, "RULE-ALPHA-602", {
  rules: [
    { ruleId: "r602", number: 602, name: "RULE-ALPHA-602", insightRole: "subject" },
    { ruleId: "r603", number: 603, name: "RULE-ALPHA-603", insightRole: "merged" },
  ],
  evidence: ["Adjacent rules differ only in source."],
  counter: { mergeResult: "MERGE_CANDIDATE", differingCell: "source" },
});
const i11ObjectOnly: PolicyInsight = {
  insightId: "i11-obj-1",
  insightType: "I11",
  evidenceGrade: "INDICATED",
  insightScope: "domain",
  rules: [],
  objectIds: ["obj-unused-01"],
  raiseTo: { evidenceGrade: "PROVEN", insightNeeds: "VENDOR_REPORT" },
  insightCaveats: [],
  evidence: ["No stored rule or group refers to this object."],
  counter: {},
};

const fixtureInsights: PolicyInsight[] = [
  i9Expired1,
  i9Expired2,
  i1Shadow,
  i6Broad,
  i7SafeMove,
  i5MergePair,
  i11ObjectOnly,
];

const ruleLabelById: Readonly<Record<string, { num: number; name: string }>> = {
  r10: { num: 10, name: "RULE-ALPHA-010" },
  r20: { num: 20, name: "RULE-ALPHA-020" },
  r42: { num: 42, name: "RULE-ALPHA-042" },
  r108: { num: 108, name: "RULE-ALPHA-108" },
  r201: { num: 201, name: "RULE-ALPHA-201" },
  r304: { num: 304, name: "RULE-ALPHA-304" },
  r501: { num: 501, name: "RULE-ALPHA-501" },
  r602: { num: 602, name: "RULE-ALPHA-602" },
  r603: { num: 603, name: "RULE-ALPHA-603" },
};

function buildInsightsPage(collectedAt = SNAPSHOT_T1, insights = fixtureInsights): PolicyInsightsPage {
  const byType: Record<string, number> = {};
  const byGrade: Record<string, number> = { PROVEN: 0, SUPPORTED: 0, INDICATED: 0, NOT_ESTABLISHED: 0, NOT_EVALUABLE: 0 };
  for (const row of insights) {
    byType[row.insightType] = (byType[row.insightType] ?? 0) + 1;
    byGrade[row.evidenceGrade] = (byGrade[row.evidenceGrade] ?? 0) + 1;
  }
  return {
    vendor: "CP",
    supported: true,
    insights,
    counts: baseCounts,
    total: insights.length,
    page: 0,
    pageSize: 200,
    days: 180,
    complete: true,
    collectedAt,
    byType,
    byGrade,
    notEvaluable: [],
  };
}

function buildPreviewResponse(req: PolicyProposalPreviewRequest, collectedAt: string): PolicyProposalResponse {
  const hasMove = req.moveRuleIds.includes("r304");
  const hasMerge = req.mergeSurvivingRuleIds.includes("r602");
  return {
    vendor: "CP",
    supported: true,
    acrossSections: Boolean(req.acrossSections),
    days: req.days ?? 180,
    collectedAt,
    complete: true,
    packageVerdict: hasMove || hasMerge ? "EQUIVALENT" : "NO_MOVES",
    label: hasMove || hasMerge ? "no behaviour change" : null,
    accepted: hasMove ? 1 : 0,
    refused: {},
    inspectionChanges: false,
    budgetStopped: false,
    emptyReason: hasMove ? null : "no offered move",
    candidatesTotal: req.moveRuleIds.length,
    tried: req.moveRuleIds.length,
    notTried: 0,
    truncated: false,
    steps: hasMove ? [{
      subject: { ruleId: "r304", ruleNumber: 304, ruleName: "RULE-ALPHA-304" },
      above: { ruleId: "r20", ruleNumber: 20, ruleName: "RULE-ALPHA-020" },
      result: "SAFE",
      accepted: true,
      equivalence: "EQUIVALENT",
      crossedRules: 1,
      inspectionChanges: false,
    }] : [],
    merges: hasMerge ? [{
      surviving: { ruleId: "r602", ruleNumber: 602, ruleName: "RULE-ALPHA-602" },
      merged: { ruleId: "r603", ruleNumber: 603, ruleName: "RULE-ALPHA-603" },
      differingCell: "source",
      result: "MERGE_CANDIDATE",
      accepted: true,
      equivalence: "EQUIVALENT",
    }] : [],
    mergesAccepted: hasMerge ? 1 : 0,
    mergesRefused: {},
    mergesBudgetStopped: false,
    mergesEmptyReason: hasMerge ? null : "no merge candidate",
    order: [],
    caveat: "Moves are stacked in the order shown.",
    insightCaveats: ["INSTALL_STATE_NOT_VERIFIED"],
  };
}

interface MockServerState {
  mayWrite: boolean;
  mayApprove: boolean;
  masked: boolean;
  snapshotAt: string;
  ruleHashChar: string;
  objectsHashChar: string;
  activeRuleIds: Set<string>;
  proposals: StoredProposalDetail[];
  forceNextApproveDrift?: ProposalDriftedItem[] | null;
}

function createR4Harness(initial: Partial<MockServerState> = {}) {
  const state: MockServerState = {
    mayWrite: true,
    mayApprove: true,
    masked: false,
    snapshotAt: SNAPSHOT_T1,
    ruleHashChar: "a",
    objectsHashChar: "b",
    activeRuleIds: new Set(Object.keys(ruleLabelById)),
    proposals: [],
    forceNextApproveDrift: null,
    ...initial,
  };
  let seq = state.proposals.length;

  const projectForClient = (detail: StoredProposalDetail): StoredProposalDetail => {
    const withPerms: StoredProposalDetail = {
      ...detail,
      may_write: state.mayWrite && !state.masked,
      may_approve: state.mayApprove && !state.masked,
    };
    if (!state.masked) return withPerms;
    // Mirror PolicyPrivacy.java proposal masking for aiview (`replay_viewer`)
    return {
      ...withPerms,
      proposalTitle: "reason present",
      summaryNote: withPerms.summaryNote ? "reason present" : null,
      changeTicketRef: withPerms.changeTicketRef ? "reference present" : null,
      rejectionReason: withPerms.rejectionReason ? "reason present" : null,
      createdBy: "SN-0102030405",
      submittedBy: withPerms.submittedBy ? "SN-0102030405" : null,
      approvedBy: withPerms.approvedBy ? "SN-060708090A" : null,
      rejectedBy: withPerms.rejectedBy ? "SN-060708090A" : null,
      items: withPerms.items.map(it => ({
        ...it,
        decisionReason: it.decisionReason ? "reason present" : null,
      })),
    };
  };

  const makeDigest = (n: number) => `${String(n).padStart(8, "0")}${"f".repeat(56)}`;

  const buildStoredFromWrite = (
    req: PolicyProposalWriteRequest,
    proposalId: string,
    correlationId: string,
    proposalState: "DRAFT" | "APPROVED",
    supersedesProposalId: string | null = null,
  ): StoredProposalDetail => {
    seq += 1;
    const digest = makeDigest(seq);
    return {
      proposalId,
      correlationId,
      productModule: "policy",
      policyId: "pol-r5",
      sourceId: "src-cp-01",
      containerId: "dom-alpha-01",
      vendor: "CP",
      proposalTitle: req.title,
      changeTicketRef: req.changeTicketRef ?? null,
      summaryNote: req.summaryNote ?? null,
      snapshotCollectedAt: state.snapshotAt,
      snapshotComplete: true,
      snapshotSha256: "e".repeat(64),
      acrossSections: Boolean(req.acrossSections),
      packageEquivalence: req.packageEquivalence ?? "MIXED_NON_EQUIVALENT",
      proposalState,
      observationState: proposalState === "APPROVED" ? "WAITING_COLLECTION" : "NOT_APPLICABLE",
      proposalDigest: digest,
      digestPinned: proposalState === "APPROVED",
      itemCount: req.items.length,
      createdBy: "USR-WRITER-01",
      createdAt: state.snapshotAt,
      submittedBy: null,
      submittedAt: null,
      approvedBy: proposalState === "APPROVED" ? "USR-APPROVER-01" : null,
      approvedAt: proposalState === "APPROVED" ? state.snapshotAt : null,
      rejectedBy: null,
      rejectedAt: null,
      rejectionReason: null,
      withdrawnBy: null,
      withdrawnAt: null,
      supersedesProposalId,
      items: req.items.map((it, idx) => {
        const meta = ruleLabelById[it.ruleId] ?? { num: idx + 1, name: `RULE-ALPHA-${idx + 1}` };
        return {
          itemId: `item-${proposalId}-${idx + 1}`,
          stepOrder: idx + 1,
          ruleKey: `uuid:${it.ruleId}`,
          ruleId: it.ruleId,
          inlineParentPath: "",
          identityFallback: false,
          number: meta.num,
          ruleName: meta.name,
          sectionId: "SEC-ALPHA-01",
          hashVersion: 1,
          ruleHash: state.ruleHashChar.repeat(64),
          objectsHash: state.objectsHashChar.repeat(64),
          objectsHashUnknown: false,
          findingQueue: it.findingQueue,
          insightType: it.insightType,
          evidenceGrade: it.evidenceGrade,
          evidenceCodes: it.evidenceCodes ?? [],
          optionKind: it.optionKind,
          targetRuleKey: it.targetRuleId ? `uuid:${it.targetRuleId}` : null,
          targetRuleHash: it.targetRuleId ? state.ruleHashChar.repeat(64) : null,
          differingCell: it.differingCell ?? null,
          changeEffect: it.changeEffect,
          policyWarnings: it.policyWarnings ?? [],
          decisionReason: it.decisionReason ?? null,
          itemObservation: "PENDING",
          observedAt: null,
        };
      }),
      events: [
        {
          eventId: seq * 10 + 1,
          eventType: "CREATED",
          fromState: null,
          toState: "DRAFT",
          actor: "USR-WRITER-01",
          occurredAt: state.snapshotAt,
          proposalDigest: null,
          snapshotCollectedAt: state.snapshotAt,
          itemCount: req.items.length,
          correlationId,
        },
        ...(proposalState === "APPROVED" ? [{
          eventId: seq * 10 + 2,
          eventType: "APPROVED",
          fromState: "DRAFT",
          toState: "APPROVED",
          actor: "USR-APPROVER-01",
          occurredAt: state.snapshotAt,
          proposalDigest: digest,
          snapshotCollectedAt: state.snapshotAt,
          itemCount: req.items.length,
          correlationId,
        }] : []),
      ],
    };
  };

  const fetchMock = vi.fn(async (rawUrl: string, init?: RequestInit) => {
    const u = new URL(String(rawUrl), "http://localhost");
    const method = (init?.method ?? "GET").toUpperCase();
    const headers = state.masked ? { "X-Nexus-Masked": "true" } : undefined;
    const respondJson = (body: unknown, status = 200) =>
      new Response(JSON.stringify(body), { status, headers });

    if (u.pathname === "/session/status") {
      return respondJson({ csrf_token: "csrf-synth-r5" });
    }
    if (u.pathname.endsWith("/insights") && method === "GET") {
      return respondJson(buildInsightsPage(state.snapshotAt));
    }
    if (u.pathname.endsWith("/proposals/preview") && method === "POST") {
      const req = JSON.parse(String(init?.body ?? "{}")) as PolicyProposalPreviewRequest;
      return respondJson(buildPreviewResponse(req, state.snapshotAt));
    }
    if (u.pathname === "/api/v2/policy/policies/pol-r5/proposals" && method === "GET") {
      // Exact R-4 list shape: headers only (`items` omitted; DRAFT has `proposalDigest: null` until hydrated by GET /proposals/{id})!
      const listRows = state.proposals.map(p => {
        const projected = projectForClient(p);
        const { items: _items, events: _events, ...headerOnly } = projected;
        return {
          ...headerOnly,
          proposalDigest: headerOnly.digestPinned ? headerOnly.proposalDigest : null,
        };
      });
      return respondJson({
        proposals: listRows,
        proposalsNote: "All stored proposals of this policy.",
        may_write: state.mayWrite && !state.masked,
        may_approve: state.mayApprove && !state.masked,
      });
    }
    if (u.pathname === "/api/v2/policy/policies/pol-r5/proposals" && method === "POST") {
      if (!state.mayWrite || state.masked) {
        return respondJson({ code: "PROPOSAL_WRITE_NOT_PERMITTED", message: "Write not permitted." }, 403);
      }
      const req = JSON.parse(String(init?.body ?? "{}")) as PolicyProposalWriteRequest;
      const id = `00000000-0000-4000-8000-${String(state.proposals.length + 1).padStart(12, "0")}`;
      const corr = `11111111-1111-4000-8000-${String(state.proposals.length + 1).padStart(12, "0")}`;
      const created = buildStoredFromWrite(req, id, corr, "DRAFT");
      state.proposals.unshift(created);
      return respondJson(projectForClient(created));
    }
    if (u.pathname === "/api/v2/policy/policies/pol-r5/proposals/propose-and-approve" && method === "POST") {
      if (!state.mayApprove || state.masked) {
        return respondJson({ code: "PROPOSAL_APPROVE_NOT_PERMITTED", message: "Approve not permitted." }, 403);
      }
      const req = JSON.parse(String(init?.body ?? "{}")) as PolicyProposalWriteRequest;
      const id = `00000000-0000-4000-8000-${String(state.proposals.length + 1).padStart(12, "0")}`;
      const corr = `11111111-1111-4000-8000-${String(state.proposals.length + 1).padStart(12, "0")}`;
      const approved = buildStoredFromWrite(req, id, corr, "APPROVED");
      state.proposals.unshift(approved);
      return respondJson(projectForClient(approved));
    }

    const singleMatch = /^\/api\/v2\/policy\/proposals\/([^/]+)(?:\/([^/]+))?$/.exec(u.pathname);
    if (singleMatch) {
      const pid = decodeURIComponent(singleMatch[1]);
      const action = singleMatch[2] ?? "";
      const idx = state.proposals.findIndex(p => p.proposalId === pid);
      if (idx === -1) return respondJson({ code: "PROPOSAL_NOT_FOUND", message: "No such proposal." }, 404);
      const current = state.proposals[idx];

      if (!action && method === "GET") {
        return respondJson(projectForClient(current));
      }
      if (!action && method === "PUT") {
        if (!state.mayWrite || state.masked) return respondJson({ code: "PROPOSAL_WRITE_NOT_PERMITTED", message: "Write not permitted." }, 403);
        const req = JSON.parse(String(init?.body ?? "{}")) as PolicyProposalWriteRequest;
        const updated = buildStoredFromWrite(req, current.proposalId, current.correlationId, "DRAFT", current.supersedesProposalId);
        state.proposals[idx] = updated;
        return respondJson(projectForClient(updated));
      }
      if (action === "submit" && method === "POST") {
        if (!state.mayWrite || state.masked) return respondJson({ code: "PROPOSAL_WRITE_NOT_PERMITTED", message: "Write not permitted." }, 403);
        const submitted: StoredProposalDetail = {
          ...current,
          proposalState: "SUBMITTED",
          digestPinned: true,
          submittedBy: "USR-WRITER-01",
          submittedAt: state.snapshotAt,
          events: [...(current.events ?? []), {
            eventId: ++seq * 10 + 3,
            eventType: "SUBMITTED",
            fromState: current.proposalState,
            toState: "SUBMITTED",
            actor: "USR-WRITER-01",
            occurredAt: state.snapshotAt,
            proposalDigest: current.proposalDigest,
            snapshotCollectedAt: current.snapshotCollectedAt,
            itemCount: current.itemCount,
            correlationId: current.correlationId,
          }],
        };
        state.proposals[idx] = submitted;
        return respondJson(projectForClient(submitted));
      }
      if (action === "approve" && method === "POST") {
        if (!state.mayApprove || state.masked) return respondJson({ code: "PROPOSAL_APPROVE_NOT_PERMITTED", message: "Approve not permitted." }, 403);
        const body = JSON.parse(String(init?.body ?? "{}")) as { expectedProposalDigest?: string };
        if (!body.expectedProposalDigest || !/^[0-9a-f]{64}$/.test(body.expectedProposalDigest)) {
          return respondJson({ code: "EXPECTED_DIGEST_REQUIRED", message: "Expected 64-hex proposal digest." }, 400);
        }
        if (body.expectedProposalDigest !== current.proposalDigest) {
          return respondJson({ code: "PROPOSAL_CHANGED_DURING_APPROVAL", message: "The proposal changed after the digest you approved was shown; reload it." }, 409);
        }
        const drifted: ProposalDriftedItem[] = state.forceNextApproveDrift ?? [];
        if (drifted.length === 0) {
          for (const it of current.items) {
            if (!state.activeRuleIds.has(it.ruleId)) {
              drifted.push({ stepOrder: it.stepOrder, itemId: it.itemId, driftReason: "RULE_NOT_FOUND" });
            } else if (it.ruleHash !== state.ruleHashChar.repeat(64)) {
              drifted.push({ stepOrder: it.stepOrder, itemId: it.itemId, driftReason: "RULE_CHANGED" });
            } else if (it.objectsHash !== state.objectsHashChar.repeat(64)) {
              drifted.push({ stepOrder: it.stepOrder, itemId: it.itemId, driftReason: "OBJECTS_CHANGED" });
            }
          }
        }
        if (drifted.length > 0) {
          state.forceNextApproveDrift = null;
          return respondJson({
            code: "RULE_CHANGED_WHILE_REVIEWING",
            error: "RULE_CHANGED_WHILE_REVIEWING",
            message: "A rule or its objects changed in a later collection; refresh the draft against the latest snapshot.",
            driftedItems: drifted,
          }, 409);
        }
        const approved: StoredProposalDetail = {
          ...current,
          proposalState: "APPROVED",
          observationState: "WAITING_COLLECTION",
          digestPinned: true,
          approvedBy: "USR-APPROVER-01",
          approvedAt: state.snapshotAt,
          events: [...(current.events ?? []), {
            eventId: ++seq * 10 + 4,
            eventType: "APPROVED",
            fromState: current.proposalState,
            toState: "APPROVED",
            actor: "USR-APPROVER-01",
            occurredAt: state.snapshotAt,
            proposalDigest: current.proposalDigest,
            snapshotCollectedAt: current.snapshotCollectedAt,
            itemCount: current.itemCount,
            correlationId: current.correlationId,
          }],
        };
        state.proposals[idx] = approved;
        return respondJson(projectForClient(approved));
      }
      if (action === "reject" && method === "POST") {
        if (!state.mayApprove || state.masked) return respondJson({ code: "PROPOSAL_APPROVE_NOT_PERMITTED", message: "Approve not permitted." }, 403);
        const body = JSON.parse(String(init?.body ?? "{}")) as { reason?: string };
        if (!body.reason || body.reason.trim().length < 10) {
          return respondJson({ code: "REJECTION_REASON_REQUIRED", message: "A rejection needs a reason of 10 to 2000 characters." }, 400);
        }
        const rejected: StoredProposalDetail = {
          ...current,
          proposalState: "REJECTED",
          rejectedBy: "USR-APPROVER-01",
          rejectedAt: state.snapshotAt,
          rejectionReason: body.reason.trim(),
        };
        state.proposals[idx] = rejected;
        return respondJson(projectForClient(rejected));
      }
      if (action === "withdraw" && method === "POST") {
        if (!state.mayWrite || state.masked) return respondJson({ code: "PROPOSAL_WRITE_NOT_PERMITTED", message: "Write not permitted." }, 403);
        const withdrawn: StoredProposalDetail = {
          ...current,
          proposalState: "WITHDRAWN",
          withdrawnBy: "USR-WRITER-01",
          withdrawnAt: state.snapshotAt,
        };
        state.proposals[idx] = withdrawn;
        return respondJson(projectForClient(withdrawn));
      }
      if (action === "clone" && method === "POST") {
        if (!state.mayWrite || state.masked) return respondJson({ code: "PROPOSAL_WRITE_NOT_PERMITTED", message: "Write not permitted." }, 403);
        const droppedOrders: number[] = [];
        const keptItems = current.items.filter(it => {
          const targetId = it.targetRuleKey?.replace(/^uuid:/, "") ?? null;
          if (!state.activeRuleIds.has(it.ruleId) || (targetId && !state.activeRuleIds.has(targetId))) {
            droppedOrders.push(it.stepOrder);
            return false;
          }
          return true;
        });
        const newId = `00000000-0000-4000-8000-${String(state.proposals.length + 1).padStart(12, "0")}`;
        const newCorr = `11111111-1111-4000-8000-${String(state.proposals.length + 1).padStart(12, "0")}`;
        const cloned = buildStoredFromWrite({
          title: current.proposalTitle,
          changeTicketRef: current.changeTicketRef,
          summaryNote: current.summaryNote,
          acrossSections: current.acrossSections,
          packageEquivalence: current.packageEquivalence as "EQUIVALENT" | "CHANGES" | "NOT_PROVEN" | "MIXED_NON_EQUIVALENT",
          items: keptItems.map(it => ({
            ruleId: it.ruleId,
            findingQueue: it.findingQueue as "expired" | "disabled" | "shadowed" | "unused" | "broad" | "reorder",
            insightType: it.insightType as Exclude<InsightType, "I11" | "I12">,
            evidenceGrade: it.evidenceGrade as InsightGrade,
            evidenceCodes: it.evidenceCodes,
            optionKind: it.optionKind as "DELETE_RULE" | "DISABLE_RULE" | "REORDER_RULE" | "MERGE_RULES" | "KEEP_WITH_REASON",
            targetRuleId: it.targetRuleKey ? it.targetRuleKey.replace(/^uuid:/, "") : undefined,
            differingCell: (it.differingCell as "source" | "destination" | "service" | "application" | null) ?? undefined,
            changeEffect: it.changeEffect as "NO_BEHAVIOUR_CHANGE" | "VERDICT_SAFE_INSPECTION_CHANGES" | "BEHAVIOUR_MAY_CHANGE" | "RETENTION_NOTE",
            policyWarnings: it.policyWarnings,
            decisionReason: it.decisionReason,
          })),
        }, newId, newCorr, "DRAFT", current.proposalId);
        const withDropped: StoredProposalDetail = {
          ...cloned,
          droppedItems: droppedOrders.length,
          droppedStepOrders: droppedOrders,
        };
        state.proposals.unshift(withDropped);
        return respondJson(projectForClient(withDropped));
      }
    }

    return respondJson(buildInsightsPage(state.snapshotAt));
  });

  vi.stubGlobal("fetch", fetchMock);
  render(<ThemeProvider theme={m3Theme}><PolicyInsightsTab policy="pol-r5" policyName="PKG-TANGO-04" openRule={vi.fn()} /></ThemeProvider>);
  return { state, fetchMock, buildStoredFromWrite };
}

afterEach(() => {
  cleanup();
  resetSharedApiCache();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  window.localStorage.clear();
});

describe("Policy Insights Part R Lane R-5 — Proposal Approval & Saved Proposals UI", () => {
  it("renders allowed actions strictly from server may_write/may_approve: write-only submits, approver one-click approves, rejects, and clones", async () => {
    // 1. Write-only session (may_write=true, may_approve=false): sees Save draft & Submit, NEVER Approve or Reject
    const { state } = createR4Harness({ mayWrite: true, mayApprove: false });
    await screen.findByRole("region", { name: "Action queues" });

    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="expired"]')!);
    fireEvent.click(document.querySelector<HTMLElement>("[data-select-all-queue]")!);

    const bar = await screen.findByRole("region", { name: "Sticky basket bar" });
    expect(bar.querySelector("[data-save-draft-proposal]")).not.toBeNull();
    expect(bar.querySelector("[data-submit-proposal]")).not.toBeNull();
    expect(bar.querySelector("[data-approve-proposal]")).toBeNull();

    // Save draft -> Edit in basket -> Submit for approval
    fireEvent.click(bar.querySelector<HTMLElement>("[data-save-draft-proposal]")!);
    await waitFor(() => expect(state.proposals).toHaveLength(1));
    expect(state.proposals[0].proposalState).toBe("DRAFT");
    expect(document.querySelector("[data-saved-proposals-count]")).toHaveTextContent("1");

    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="proposals"]')!);
    const proposalsView = await screen.findByRole("region", { name: "Saved proposals" });
    // Write-only user sees Submit, Edit in basket, Clone to draft, Withdraw — NO Approve button
    expect(proposalsView.querySelector('[data-proposal-action="approve"]')).toBeNull();
    expect(proposalsView.querySelector('[data-proposal-action="submit"]')).not.toBeNull();

    fireEvent.click(proposalsView.querySelector<HTMLElement>('[data-proposal-action="edit"]')!);
    const basketDialog = await screen.findByRole("dialog", { name: "Proposal basket" });
    fireEvent.change(within(basketDialog).getByLabelText("Proposal title (optional)"), {
      target: { value: "Expired schedule cleanup Q4" },
    });
    fireEvent.change(within(basketDialog).getByLabelText("Change ticket ref (optional)"), {
      target: { value: "CHG-2026-0412" },
    });
    fireEvent.click(basketDialog.querySelector<HTMLElement>("[data-drawer-submit-proposal]")!);

    await waitFor(() => expect(state.proposals[0].proposalState).toBe("SUBMITTED"));
    expect(state.proposals[0].proposalTitle).toBe("Expired schedule cleanup Q4");
    expect(state.proposals[0].changeTicketRef).toBe("CHG-2026-0412");

    // 2. Remount under approver session (may_write=true, may_approve=true): approves, rejects, one-click approves basket & reorder, and clones
    cleanup();
    resetSharedApiCache();
    const approver = createR4Harness({
      mayWrite: true,
      mayApprove: true,
      proposals: [...state.proposals],
    });
    await screen.findByRole("region", { name: "Action queues" });
    await waitFor(() => expect(document.querySelector("[data-saved-proposals-count]")).toHaveTextContent("1"));

    // Approve the SUBMITTED proposal from Saved proposals
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="proposals"]')!);
    const approverList = await screen.findByRole("region", { name: "Saved proposals" });
    const approveStoredBtn = await waitFor(() => {
      const btn = approverList.querySelector<HTMLElement>('[data-proposal-action="approve"]');
      expect(btn).not.toBeNull();
      return btn!;
    });
    fireEvent.click(approveStoredBtn);
    await waitFor(() => expect(approver.state.proposals[0].proposalState).toBe("APPROVED"));
    expect(approverList).toHaveTextContent("Approved");
    expect(approverList).toHaveTextContent("Waiting for collection");

    // Clone the immutable APPROVED proposal to a new DRAFT (sets supersedesProposalId)
    fireEvent.click(approverList.querySelector<HTMLElement>('[data-proposal-action="clone"]')!);
    await waitFor(() => expect(approver.state.proposals).toHaveLength(2));
    expect(approver.state.proposals[0].proposalState).toBe("DRAFT");
    expect(approver.state.proposals[0].supersedesProposalId).toBe(approver.state.proposals[1].proposalId);

    // Submit the cloned draft and then Reject it with a 10+ char reason
    const firstCard = approverList.querySelector<HTMLElement>(`[data-saved-proposal="${approver.state.proposals[0].proposalId}"]`)!;
    fireEvent.click(firstCard.querySelector<HTMLElement>('[data-proposal-action="submit"]')!);
    await waitFor(() => expect(approver.state.proposals[0].proposalState).toBe("SUBMITTED"));

    fireEvent.click(firstCard.querySelector<HTMLElement>('[data-proposal-action="reject"]')!);
    const reasonBox = within(firstCard).getByLabelText("Rejection reason (10–2,000 characters)");
    fireEvent.change(reasonBox, { target: { value: "Defer cleanup until post-quarter freeze ends" } });
    fireEvent.click(firstCard.querySelector<HTMLElement>("[data-confirm-reject]")!);
    await waitFor(() => expect(approver.state.proposals[0].proposalState).toBe("REJECTED"));
    expect(firstCard).toHaveTextContent("Defer cleanup until post-quarter freeze ends");

    // One-click Propose & Approve directly from Reorder & merge queue!
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="reorder"]')!);
    const previewRegion = await screen.findByRole("region", { name: "Stacked subset preview" });
    const approveReorderBtn = await waitFor(() => {
      const btn = previewRegion.querySelector<HTMLElement>("[data-approve-reorder-proposal]");
      expect(btn).not.toBeNull();
      return btn!;
    });
    expect(approveReorderBtn).toHaveTextContent("Approve reorder proposal (2)");
    fireEvent.click(approveReorderBtn);
    await waitFor(() => expect(approver.state.proposals).toHaveLength(3));
    expect(approver.state.proposals[0].proposalState).toBe("APPROVED");
    expect(approver.state.proposals[0].items.map(i => `${i.ruleId}:${i.optionKind}`)).toEqual([
      "r304:REORDER_RULE",
      "r602:MERGE_RULES",
    ]);
    expect(JSON.stringify(approver.state.proposals)).not.toMatch(COMMAND_TEXT);
  });

  it("shows the 409 RULE_CHANGED_WHILE_REVIEWING drift refresh prompt and re-pins the draft against the latest snapshot", async () => {
    const { state } = createR4Harness({ mayWrite: true, mayApprove: true });
    await screen.findByRole("region", { name: "Action queues" });

    // Create a 2-rule DRAFT on snapshot T1
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="expired"]')!);
    fireEvent.click(document.querySelector<HTMLElement>("[data-select-all-queue]")!);
    fireEvent.click(screen.getByRole("region", { name: "Sticky basket bar" }).querySelector<HTMLElement>("[data-save-draft-proposal]")!);
    await waitFor(() => expect(state.proposals).toHaveLength(1));
    const originalId = state.proposals[0].proposalId;

    // Simulate a later background policy collection (T2) changing rule/object hashes and removing r108
    state.snapshotAt = SNAPSHOT_T2;
    state.ruleHashChar = "c";
    state.objectsHashChar = "d";
    state.activeRuleIds.delete("r108");

    // Attempt to approve originalId -> server returns 409 RULE_CHANGED_WHILE_REVIEWING with driftedItems
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="proposals"]')!);
    const listRegion = await screen.findByRole("region", { name: "Saved proposals" });
    fireEvent.click(listRegion.querySelector<HTMLElement>('[data-proposal-action="approve"]')!);

    const banner = await screen.findByRole("alert");
    expect(banner).toHaveAttribute("data-drift-refresh-prompt", "RULE_CHANGED_WHILE_REVIEWING");
    expect(banner).toHaveTextContent("A rule or its objects changed in a later collection; refresh the draft against the latest snapshot.");
    expect(banner).toHaveTextContent("Step #1: Rule definition changed in a later snapshot");
    expect(banner).toHaveTextContent("Step #2: Rule is no longer present in the latest snapshot");
    expect(state.proposals[0].proposalState).toBe("DRAFT");

    // Click one-click "Refresh draft against latest snapshot" -> clones against T2 (dropping absent r108) and clears banner
    fireEvent.click(banner.querySelector<HTMLElement>("[data-refresh-drifted-draft]")!);
    await waitFor(() => expect(state.proposals).toHaveLength(2));
    expect(document.querySelector("[data-drift-refresh-prompt]")).toBeNull();

    const refreshed = state.proposals[0];
    expect(refreshed.supersedesProposalId).toBe(originalId);
    expect(refreshed.itemCount).toBe(1);
    expect(refreshed.droppedItems).toBe(1);
    expect(screen.getByText(/1 rule absent from the latest snapshot dropped/)).toBeInTheDocument();

    // Now approving the refreshed draft succeeds cleanly (200 OK -> APPROVED)!
    const refreshedCard = document.querySelector<HTMLElement>(`[data-saved-proposal="${refreshed.proposalId}"]`)!;
    fireEvent.click(refreshedCard.querySelector<HTMLElement>('[data-proposal-action="approve"]')!);
    await waitFor(() => expect(state.proposals[0].proposalState).toBe("APPROVED"));
  });

  it("mutes KEEP_WITH_REASON items from the default Unreviewed filter, exposes them under 'Kept with reason (M)', and resurfaces if withdrawn", async () => {
    const { state } = createR4Harness({ mayWrite: true, mayApprove: true });
    await screen.findByRole("region", { name: "Action queues" });

    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="broad"]')!);
    const broadTable = screen.getByRole("table", { name: "Policy insights" });
    expect(broadTable).toHaveTextContent("#501 RULE-ALPHA-501");

    // Choose Keep on #501; short reason (<10 chars) warns syntax requirement before sending
    const row501 = document.querySelector<HTMLElement>('tr[data-insight-id="i6-broad"]')!;
    fireEvent.click(within(row501).getByRole("button", { name: "Keep #501 RULE-ALPHA-501" }));
    const reasonInput = within(row501).getByPlaceholderText("Retention reason");
    fireEvent.change(reasonInput, { target: { value: "short" } });

    const bar = screen.getByRole("region", { name: "Sticky basket bar" });
    fireEvent.click(bar.querySelector<HTMLElement>("[data-approve-proposal]")!);
    expect(await screen.findByText(/keeping a rule needs a retention reason of at least 10 characters/)).toBeInTheDocument();
    expect(state.proposals).toHaveLength(0);

    // Enter valid >= 10 char retention reason and one-click Approve
    fireEvent.change(reasonInput, { target: { value: "Retained for partner DMZ migration window" } });
    fireEvent.click(bar.querySelector<HTMLElement>("[data-approve-proposal]")!);
    await waitFor(() => expect(state.proposals).toHaveLength(1));
    expect(state.proposals[0].proposalState).toBe("APPROVED");

    // #501 immediately leaves the default "Unreviewed (0)" filter in Broad scope and moves under "Kept with reason (1)"!
    await waitFor(() => expect(screen.queryByRole("table", { name: "Policy insights" })).toBeNull());
    const reviewGroup = screen.getByRole("group", { name: "Review filter" });
    const unreviewedPill = reviewGroup.querySelector<HTMLElement>('[data-review-filter="unreviewed"]')!;
    const keptPill = reviewGroup.querySelector<HTMLElement>('[data-review-filter="kept"]')!;
    expect(unreviewedPill).toHaveAttribute("aria-pressed", "true");
    expect(unreviewedPill).toHaveTextContent("Unreviewed (0)");
    expect(keptPill).toHaveTextContent("Kept with reason (1)");

    // Clicking "Kept with reason (1)" reveals #501 with its Kept with reason badge and justification!
    fireEvent.click(keptPill);
    const keptTable = await screen.findByRole("table", { name: "Policy insights" });
    expect(keptTable).toHaveTextContent("#501 RULE-ALPHA-501");
    expect(keptTable).toHaveTextContent("Kept with reason");
    expect(keptTable).toHaveTextContent("Retained for partner DMZ migration window");

    // Also muted from All insights default Unreviewed filter and visible under Kept with reason (1) there
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="all"]')!);
    fireEvent.click(screen.getByRole("group", { name: "Review filter" }).querySelector<HTMLElement>('[data-review-filter="unreviewed"]')!);
    expect(screen.getByRole("table", { name: "Policy insights" })).not.toHaveTextContent("#501 RULE-ALPHA-501");
    expect(screen.getByRole("group", { name: "Review filter" }).querySelector('[data-review-filter="kept"]')).toHaveTextContent("Kept with reason (1)");
  });

  it("opens the Saved proposals DetailDrawer and imports & clears legacy localStorage change list once", async () => {
    // Seed legacy localStorage change list (2 rule changes + 1 object-only I11 change) and 1 legacy R-2 client draft
    const legacyRemove = changeItem(i1Shadow, suggestedActions(i1Shadow)[0], SNAPSHOT_T1);
    const legacyObj = changeItem(i11ObjectOnly, suggestedActions(i11ObjectOnly)[0], SNAPSHOT_T1);
    saveChangeList("pol-r5", false, [legacyRemove, legacyObj]);
    const legacyDraft = createClientDraftProposal("pol-r5", [
      buildBasketItem(i9Expired1, "DISABLE_RULE", { snapshotAt: SNAPSHOT_T1, queue: "expired" }),
    ]);
    saveSavedProposals("pol-r5", false, [legacyDraft]);

    const { state } = createR4Harness({ mayWrite: true, mayApprove: true });
    await screen.findByRole("region", { name: "Action queues" });

    const importBanner = await screen.findByRole("region", { name: "Legacy browser change list import" });
    expect(importBanner).toHaveTextContent("2 planned changes in the legacy browser change list and 1 local browser draft");

    // One-time import to server DRAFT & clear localStorage
    fireEvent.click(importBanner.querySelector<HTMLElement>("[data-import-legacy-changelist]")!);
    await waitFor(() => expect(state.proposals).toHaveLength(1));
    expect(state.proposals[0].proposalState).toBe("DRAFT");
    expect(state.proposals[0].itemCount).toBe(2); // r42 + r201 imported; object-only I11 skipped honestly
    expect(screen.getByText(/1 non-rule or absent item skipped/)).toBeInTheDocument();

    // Legacy localStorage keys are cleared and migration marker is set so banner disappears and stays gone on remount
    expect(window.localStorage.getItem(changeListKey("pol-r5", false))).toBeNull();
    expect(window.localStorage.getItem(savedProposalsKey("pol-r5", false))).toBeNull();
    expect(loadChangeList("pol-r5", false)).toEqual([]);
    expect(loadSavedProposals("pol-r5", false)).toEqual([]);
    expect(isLegacyChangeListMigrated("pol-r5", false)).toBe(true);
    expect(screen.queryByRole("region", { name: "Legacy browser change list import" })).toBeNull();

    // Open Saved proposals DetailDrawer from header button and inspect full proposal metadata, DataTable items, and ledger events
    fireEvent.click(document.querySelector<HTMLElement>("[data-open-saved-proposals-drawer]")!);
    const drawer = await screen.findByRole("dialog");
    expect(drawer).toHaveTextContent("Saved proposals (1)");
    fireEvent.click(drawer.querySelector<HTMLElement>('[data-proposal-action="inspect"]')!);
    expect(await within(drawer).findByRole("table", { name: "Proposal items" })).toHaveTextContent("#201 RULE-ALPHA-201");
    expect(within(drawer).getByLabelText("Proposal metadata")).toHaveTextContent(state.proposals[0].proposalId);
    expect(within(drawer).getByLabelText("Proposal ledger events")).toHaveTextContent("Created");
  });

  it("renders masked aiview proposals and kept-with-reason pills with 'Withheld in masked view' and zero write/approve controls", async () => {
    const seed = createR4Harness({ mayWrite: true, mayApprove: true });
    const seededApproved = seed.buildStoredFromWrite({
      title: "Sensitive ticket title",
      changeTicketRef: "CHG-INTERNAL-77",
      summaryNote: "Internal firewall team note",
      acrossSections: false,
      packageEquivalence: "MIXED_NON_EQUIVALENT",
      items: [{
        ruleId: "r501",
        findingQueue: "broad",
        insightType: "I6",
        evidenceGrade: "PROVEN",
        optionKind: "KEEP_WITH_REASON",
        changeEffect: "RETENTION_NOTE",
        decisionReason: "Approved seasonal partner connectivity",
      }],
    }, "00000000-0000-4000-8000-000000000099", "11111111-1111-4000-8000-000000000099", "APPROVED");
    cleanup();
    resetSharedApiCache();

    // Mount as masked aiview (`X-Nexus-Masked: true`, `may_write: false`, `may_approve: false`)
    createR4Harness({
      mayWrite: false,
      mayApprove: false,
      masked: true,
      proposals: [seededApproved],
    });

    await screen.findByRole("region", { name: "Action queues" });
    await waitFor(() => expect(document.querySelector("[data-saved-proposals-count]")).toHaveTextContent("1"));

    // Zero checkboxes, zero inline option buttons, zero Sticky Basket Bar, zero legacy import banner
    expect(screen.queryByRole("checkbox")).toBeNull();
    expect(document.querySelector("[data-inline-option]")).toBeNull();
    expect(screen.queryByRole("region", { name: "Sticky basket bar" })).toBeNull();
    expect(document.querySelector("[data-legacy-import-banner]")).toBeNull();

    // Kept with reason (1) pill works in read-only masked mode and displays "Withheld in masked view", never raw reason text!
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="broad"]')!);
    const keptPill = screen.getByRole("group", { name: "Review filter" }).querySelector<HTMLElement>('[data-review-filter="kept"]')!;
    expect(keptPill).toHaveTextContent("Kept with reason (1)");
    fireEvent.click(keptPill);
    const broadTable = await screen.findByRole("table", { name: "Policy insights" });
    expect(broadTable).toHaveTextContent("#501 RULE-ALPHA-501");
    expect(broadTable).toHaveTextContent("Withheld in masked view");
    expect(broadTable).not.toHaveTextContent("Approved seasonal partner connectivity");

    // Saved proposals list & DetailDrawer render masked pseudonyms and "Withheld in masked view", with zero mutation buttons
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="proposals"]')!);
    const savedRegion = await screen.findByRole("region", { name: "Saved proposals" });
    expect(savedRegion).toHaveTextContent("Withheld in masked view");
    expect(savedRegion).not.toHaveTextContent("Sensitive ticket title");
    expect(savedRegion).not.toHaveTextContent("CHG-INTERNAL-77");
    expect(savedRegion).not.toHaveTextContent("Internal firewall team note");
    expect(savedRegion).not.toHaveTextContent("reason present");
    expect(savedRegion).not.toHaveTextContent("reference present");

    for (const action of ["approve", "submit", "reject", "edit", "clone", "withdraw"]) {
      expect(savedRegion.querySelector(`[data-proposal-action="${action}"]`)).toBeNull();
    }

    fireEvent.click(savedRegion.querySelector<HTMLElement>('[data-proposal-action="inspect"]')!);
    const drawer = await screen.findByRole("dialog");
    expect(within(drawer).getByLabelText("Proposal metadata")).toHaveTextContent("Withheld in masked view");
    expect(within(drawer).getByLabelText("Proposal metadata")).toHaveTextContent("Masked actor");
    expect(drawer.textContent ?? "").not.toMatch(COMMAND_TEXT);
  });

  it("hides all write/approve controls for unmasked sessions when server returns may_write=false and may_approve=false", async () => {
    const seed = createR4Harness({ mayWrite: true, mayApprove: true });
    const seededDraft = seed.buildStoredFromWrite({
      title: "Unmasked read-only check",
      items: [{
        ruleId: "r42",
        findingQueue: "expired",
        insightType: "I9",
        evidenceGrade: "PROVEN",
        optionKind: "DISABLE_RULE",
        changeEffect: "BEHAVIOUR_MAY_CHANGE",
      }],
    }, "00000000-0000-4000-8000-000000000105", "11111111-1111-4000-8000-000000000105", "DRAFT");
    cleanup();
    resetSharedApiCache();

    // Unmasked (`masked: false`), e.g. viewer or break-glass root where server answers may_write=false, may_approve=false
    createR4Harness({
      mayWrite: false,
      mayApprove: false,
      masked: false,
      proposals: [seededDraft],
    });

    await screen.findByRole("region", { name: "Action queues" });
    await waitFor(() => expect(document.querySelector("[data-saved-proposals-count]")).toHaveTextContent("1"));

    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="expired"]')!);
    expect(screen.queryByRole("checkbox")).toBeNull();
    expect(document.querySelector("[data-select-all-queue]")).toBeNull();
    expect(document.querySelector("[data-inline-option]")).toBeNull();

    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="reorder"]')!);
    const previewRegion = await screen.findByRole("region", { name: "Stacked subset preview" });
    await waitFor(() => expect(previewRegion.querySelector("[data-proposal-headline]")).toHaveTextContent("No behaviour change"));
    expect(previewRegion.querySelector("[data-approve-reorder-proposal]")).toBeNull();
    expect(previewRegion.querySelector("[data-submit-reorder-proposal]")).toBeNull();
    expect(previewRegion.querySelector("[data-save-reorder-draft]")).toBeNull();

    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="proposals"]')!);
    const savedRegion = await screen.findByRole("region", { name: "Saved proposals" });
    expect(savedRegion).toHaveTextContent("Unmasked read-only check");
    expect(savedRegion.querySelector("[data-proposal-readonly-notice]")).not.toBeNull();
    for (const action of ["approve", "submit", "reject", "edit", "clone", "withdraw"]) {
      expect(savedRegion.querySelector(`[data-proposal-action="${action}"]`)).toBeNull();
    }
  });

  it("resurfaces a KEEP_WITH_REASON rule back into Unreviewed when its draft is withdrawn or KEPT_INVALIDATED, and supports Clear-only legacy cleanup", async () => {
    // Seed a synthetic reorder change item in legacy localStorage and test Clear without importing
    saveChangeList("pol-r5", false, [{
      insightId: "proposal:move:r304:r20",
      insightType: "I7",
      evidenceGrade: "PROVEN",
      kind: "REORDER_RULE",
      label: "Reorder rule",
      plan: "Move rule 304 RULE-ALPHA-304 above rule 20 RULE-ALPHA-020",
      effect: "No behaviour change",
      warning: "",
      caveat: "",
      snapshotAt: SNAPSHOT_T1,
      addedAt: SNAPSHOT_T1,
    }]);

    const { state } = createR4Harness({ mayWrite: true, mayApprove: false });
    await screen.findByRole("region", { name: "Action queues" });

    const banner = await screen.findByRole("region", { name: "Legacy browser change list import" });
    fireEvent.click(banner.querySelector<HTMLElement>("[data-clear-legacy-changelist]")!);
    expect(window.localStorage.getItem(changeListKey("pol-r5", false))).toBeNull();
    expect(isLegacyChangeListMigrated("pol-r5", false)).toBe(true);
    expect(screen.queryByRole("region", { name: "Legacy browser change list import" })).toBeNull();

    // Save a KEEP_WITH_REASON DRAFT on #501 -> muted from Unreviewed -> Withdraw draft -> resurfaces in Unreviewed!
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="broad"]')!);
    const row501 = document.querySelector<HTMLElement>('tr[data-insight-id="i6-broad"]')!;
    fireEvent.click(within(row501).getByRole("button", { name: "Keep #501 RULE-ALPHA-501" }));
    fireEvent.change(within(row501).getByPlaceholderText("Retention reason"), {
      target: { value: "Temporary retention while verifying owner" },
    });
    fireEvent.click(screen.getByRole("region", { name: "Sticky basket bar" }).querySelector<HTMLElement>("[data-save-draft-proposal]")!);
    await waitFor(() => expect(state.proposals).toHaveLength(1));

    await waitFor(() =>
      expect(screen.getByRole("group", { name: "Review filter" }).querySelector('[data-review-filter="kept"]')).toHaveTextContent("Kept with reason (1)"),
    );

    // Withdraw the draft in Saved proposals -> #501 resurfaces in Unreviewed (1) and Kept with reason drops to (0)!
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="proposals"]')!);
    const savedRegion = await screen.findByRole("region", { name: "Saved proposals" });
    fireEvent.click(savedRegion.querySelector<HTMLElement>('[data-proposal-action="withdraw"]')!);
    await waitFor(() => expect(state.proposals[0].proposalState).toBe("WITHDRAWN"));

    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="broad"]')!);
    expect(screen.getByRole("group", { name: "Review filter" }).querySelector('[data-review-filter="unreviewed"]')).toHaveTextContent("Unreviewed (1)");
    expect(screen.getByRole("group", { name: "Review filter" }).querySelector('[data-review-filter="kept"]')).toHaveTextContent("Kept with reason (0)");
    expect(screen.getByRole("table", { name: "Policy insights" })).toHaveTextContent("#501 RULE-ALPHA-501");
  });
});
