import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { clickWhenEnabled } from "./clickWhenEnabled";

import { ZoneMatrixScreen } from "../src/product-modules/policy/zonematrix/ZoneMatrixScreen";
import {
  KNOWN_ZONE_MATRIX_FLAGS, OUTSIDE_HEADLINE_LABEL, anyOutsideHeadline, flagMeaning,
} from "../src/product-modules/policy/zonematrix/zoneMatrixFlagMeanings";
import type {
  EvaluationRuleRow, EvaluationWitness, SummaryFinding, SummaryHeadline, SummaryPolicy, ZoneMatrixCan,
  ZoneMatrixEvaluationResponse, ZoneMatrixPoliciesResponse, ZoneMatrixSummaryResponse, ZoneVersionDetail,
  ZoneVersionSummary,
} from "../src/product-modules/policy/zonematrix/zoneMatrixApi";

/**
 * Zone Matrix finding flags say what they mean (docs/design/ZONE_MATRIX_CONTRACT.md 5.4 to 5.6, 7.2): a sentence as the
 * chip title, and an "Outside the headline" chip for the two ordered-layer flags. Synthetic masked fixtures only.
 */
// Every flag string the backend adds (ZoneMatrixEvaluator, ZoneMatrixPolicyBridge) plus DEFAULT_RULE, which the contract lists.
const BACKEND_FLAGS = [
  "IDENTITY_IGNORED", "TIME_IGNORED", "CONDITION_IGNORED", "COVERED_BY_EARLIER_DENY", "INLINE_LAYER_COVER",
  "DENIED_BY_OTHER_ORDERED_LAYER", "OTHER_ORDERED_LAYERS_UNKNOWN", "NAT_MAY_APPLY", "NAT_PORT_SPLIT",
  "INSTALL_ON_UNRESOLVED", "DEFAULT_RULE",
];
const TWO_FLAGS = ["NAT_MAY_APPLY", "DENIED_BY_OTHER_ORDERED_LAYER"];

const HASH = "a".repeat(64);
const FULL_CAN: ZoneMatrixCan = { view_blocks: true, edit: true, publish: true, confirm_reference: true, evaluate: true };
const NO_BLOCKS_CAN: ZoneMatrixCan = { view_blocks: false, edit: true, publish: true, confirm_reference: true, evaluate: true };

const ACTIVE_SUMMARY: ZoneVersionSummary = {
  version_id: "v-active",
  number: 3,
  state: "ACTIVE",
  revision: 4,
  content_sha256: HASH,
  created_at: "2026-11-13T10:00:00Z",
  updated_at: "2026-11-13T10:05:00Z",
  published_by: "user-compliance-1",
  published_at: "2026-11-13T10:06:00Z",
};

const ACTIVE_DETAIL: ZoneVersionDetail = {
  ...ACTIVE_SUMMARY,
  zones: [
    {
      zone_id: "z1",
      name: "ZONE-ALFA",
      description: null,
      role: "USER",
      block_count: 1,
      effective_addresses: { IPV4: "256", IPV6: "0" },
      blocks: null,
    },
    {
      zone_id: "z2",
      name: "ZONE-BRAVO",
      description: null,
      role: "DATABASE",
      block_count: 1,
      effective_addresses: { IPV4: "256", IPV6: "0" },
      blocks: null,
    },
  ],
  unassigned_addresses: { IPV4: "4294966784", IPV6: "0" },
  redundant_blocks: 0,
  revisions: [],
};

function makePolicies(can: ZoneMatrixCan, policyId = "pol-pan-1"): ZoneMatrixPoliciesResponse {
  return {
    policies: [
      {
        id: policyId,
        name: "POLICY-ALFA",
        vendor: "PAN",
        source_id: "src-1",
        source_name: "FW-TANGO-04",
        container_id: "dg-1",
        container_name: "DOM-BRAVO-02",
        collected_at: "2026-11-15T08:00:00Z",
        rule_count: 10,
        target_count: 1,
      },
    ],
    not_evaluated: [],
    can,
  };
}

function makeViolatingRule(witness: EvaluationWitness | null, ruleId = "rule-7"): EvaluationRuleRow {
  return {
    finding_identity: { policy_id: "pol-pan-1", rule_uid: "uid-r7", inline_parent_path: [], violated_pairs: ["z1->z2"] },
    rule_id: ruleId,
    rule_uid: "uid-r7",
    rule_number: 7,
    rule_name: "RULE-ECHO",
    section_id: "s1",
    section_name: "Pre rules",
    inline_parent_path: [],
    target_device_ids: ["gw-1"],
    outcome: "VIOLATION",
    reason: null,
    highest_severity: "CRITICAL",
    flags: [],
    covering_rule_id: null,
    touched_pairs: ["z1->z2"],
    touched_pair_names: ["ZONE-ALFA -> ZONE-BRAVO"],
    violated_cells: [
      {
        source: "z1",
        destination: "z2",
        source_name: "ZONE-ALFA",
        destination_name: "ZONE-BRAVO",
        statement: "DENY_ALL",
        severity: "CRITICAL",
        not_allowed_services: ["tcp/443"],
        nat_view: "ORIGINAL",
        witness,
      },
    ],
    undecided_parts: [],
    nat_view: "ORIGINAL",
  };
}

function makeEval(over: Partial<ZoneMatrixEvaluationResponse> = {}): ZoneMatrixEvaluationResponse {
  return {
    engine_version: "step3-v1",
    version_id: "v-active",
    version_number: 3,
    content_sha256: HASH,
    policy_id: "pol-pan-1",
    policy_name: "POLICY-ALFA",
    source_id: "src-1",
    source_name: "FW-TANGO-04",
    container_id: "dg-1",
    container_name: "DOM-BRAVO-02",
    vendor: "PAN",
    collected_at: "2026-11-15T08:00:00Z",
    witnesses_included: false,
    targets: [{ device_id: "gw-1", name: "FW-BRAVO-02", context: "vsys1", sync_status: "IN_SYNC" }],
    evaluated: true,
    not_evaluated_reason: null,
    coverage: "COMPLETE",
    coverage_items: [],
    failure_count: 0,
    outcome_counts: { VIOLATION: 0, COMPLIANT: 3, NOT_EVALUABLE: 0, UNKNOWN: 0 },
    not_applicable: {
      disabled: 0,
      deny_type: 0,
      outside_security_rulebase: 0,
      apply_layer_decided_by_inline: 0,
      schedule_ended: 0,
      total: 0,
      ended_schedules: [],
    },
    headline: {
      distinct_violating_rules: 0,
      violated_zone_pairs: 0,
      critical_rules: 0,
      covered_by_earlier_rule: 0,
      conditional_rules: 0,
      outside_headline_ordered_layer: 0,
      not_evaluable_rules: 0,
      unknown_rules: 0,
      incomplete_policies: 0,
      not_evaluated_policies: 0,
      exact: true,
      text: "0 rules violate the zone matrix (v3)",
      outside_headline_text: null,
    },
    rules: [],
    zone_definition_gaps: [],
    hygiene_budget_reached: false,
    duration_ms: 12,
    hygiene_ms: 3,
    can: FULL_CAN,
    ...over,
  };
}

function setupEvaluateServer(evaluation: ZoneMatrixEvaluationResponse, policiesCan: ZoneMatrixCan = evaluation.can) {
  const reply = (status: number, body: unknown) =>
    new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    if (url === "/session/status") return reply(200, { csrf_token: "synthetic-token" });
    const path = url.split("?")[0];
    if (method === "GET" && path === "/api/v2/zone-matrix/draft") {
      return reply(200, { active: ACTIVE_SUMMARY, draft: null, diff: null, publish_check: null, can: policiesCan });
    }
    if (method === "GET" && path === "/api/v2/zone-matrix/versions/v-active") {
      return reply(200, { ...ACTIVE_DETAIL, can: policiesCan });
    }
    if (method === "GET" && path === "/api/v2/zone-matrix/versions") {
      return reply(200, { versions: [ACTIVE_SUMMARY], can: policiesCan });
    }
    if (method === "GET" && path === "/api/v2/zone-matrix/policies") {
      return reply(200, makePolicies(policiesCan, evaluation.policy_id));
    }
    if (method === "POST" && path === "/api/v2/zone-matrix/evaluate") {
      return reply(200, evaluation);
    }
    return reply(404, { error: "NOT_FOUND", reason: "no such route" });
  }));
}

const INTERIM = "interim value set by the Product Owner (2026-11-23) until the bank answers; not the bank's value";
const CAN = { view_blocks: false, edit: false, publish: false };

const activeSummary = {
  version_id: "v-active", number: 3, state: "ACTIVE" as const, revision: 4, content_sha256: HASH,
  created_at: "2026-11-10T08:00:00Z", updated_at: "2026-11-12T08:00:00Z", published_by: "USER-2", published_at: "2026-11-12T08:00:00Z",
};
const activeDetail = { ...activeSummary, zones: [], unassigned_addresses: { IPV4: "0", IPV6: "0" }, redundant_blocks: 0, revisions: [] };

const run = () => ({
  run_id: "run-1", state: "COMPLETE", failure_reason: null, version_id: "v-active", version_number: 3, content_sha256: HASH,
  started_at: "2026-11-25T07:00:00Z", finished_at: "2026-11-25T07:05:00Z", snapshot_collected_at: "2026-11-25T06:00:00Z",
  coverage: "COMPLETE", counts: null,
});

const policy = (over: Partial<SummaryPolicy> = {}): SummaryPolicy => ({
  policy_id: "pol-1", policy_name: "POLICY-ALFA", vendor: "check_point", source_id: "src-1", source_name: "FW-TANGO-04",
  container_id: null, container_name: null, collected_at: "2026-11-25T06:00:00Z", rule_count: 12,
  staleness: { verdict: "CURRENT", reasons: [], snapshot_age_seconds: 5400, snapshot_age_known: true },
  coverage: "COMPLETE", coverage_items: [], collection_failures: 0, has_complete_run: true,
  latest_complete_run: run(), latest_run: run(), ...over,
});

const finding = (over: Partial<SummaryFinding> = {}): SummaryFinding => ({
  policy_source_id: "pol-1", policy_name: "POLICY-ALFA", rule_uid: "uid-7", inline_parent_path: [], rule_id: "rule-7",
  rule_number: 7, rule_name: "RULE-ECHO", target_device_ids: ["FW-TANGO-04", "FW-BRAVO-02"], outcome: "VIOLATION",
  reason: null, highest_severity: "HIGH", flags: [], covering_rule_id: null, undecided_parts: [],
  violated_pairs: [{
    source_zone_id: "z1", destination_zone_id: "z2", source_name: "ZONE-ALFA", destination_name: "ZONE-BRAVO",
    statement: "DENY_ALL", severity: "HIGH", not_allowed_services: [],
  }],
  first_observed_at: "2026-11-20T08:00:00Z", first_observed_any_version: "2026-11-18T08:00:00Z", last_observed_at: "2026-11-25T07:05:00Z",
  run_id: "run-1", version_id: "v-active", version_number: 3, content_sha256: HASH, on_active_version: true,
  policy_staleness: "CURRENT", snapshot_age_seconds: 5400, ...over,
});

const headline = (over: Partial<SummaryHeadline> = {}): SummaryHeadline => ({
  version_id: "v-active", version_number: 3, distinct_violating_rules: 1, violated_zone_pairs: 1, critical_rules: 0,
  covered_by_earlier_rule: 0, conditional_rules: 0, outside_headline_ordered_layer: 0, not_evaluable_findings: 0, unknown_findings: 0,
  became_undecided_findings: 0, stale_policies: 0, incomplete_policies: 0, older_version_policies: 0, not_evaluated_policies: 0,
  resolved_by_version_change_last_7_days: 0, exact: true, count_text: "1 violating rule in 1 policy",
  text: "1 rule violates the zone matrix", outside_headline_text: null,
  staleness_headline: { count: 0, exact: true, text: "All evaluated policies are current" }, ...over,
});

const summary = (over: Partial<ZoneMatrixSummaryResponse> = {}): ZoneMatrixSummaryResponse => {
  const findings = over.findings ?? [finding()];
  return {
    evaluated_at: "2026-11-25T08:00:00Z", state: "READY", state_text: "findings of the latest complete run of each policy",
    masked: false, policy_names_masked: false, witnesses_included: false,
    staleness_threshold: { seconds: 86400, hours: 24, interim: true, source: "PO 2026-11-23", label: INTERIM },
    active_version: { version_id: "v-active", version_number: 3, content_sha256: HASH, published_at: "2026-11-12T08:00:00Z" },
    headline: headline(), headline_absent_reason: null, policies: [policy()], not_evaluated: [],
    filters: { policy_id: null, outcome: null, limit: 200 },
    unfiltered_findings: findings.length, total_findings: findings.length, returned: findings.length, more: 0, capped: false,
    findings,
    resolved_by_version_change: { window_days: 7, total_last_7_days: 0, returned: 0, more: 0, capped: false, last_7_days: [], by_version: [] },
    ...over,
  };
};

function serve(body: ZoneMatrixSummaryResponse) {
  const reply = (status: number, payload: unknown) =>
    new Response(JSON.stringify(payload), { status, headers: { "Content-Type": "application/json" } });
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const path = String(input).split("?")[0];
    if (path === "/session/status") return reply(200, { csrf_token: "synthetic-token" });
    if (path === "/api/v2/zone-matrix/summary") return reply(200, body);
    if (path === "/api/v2/zone-matrix/draft") return reply(200, { active: activeSummary, draft: null, diff: null, publish_check: null, can: CAN });
    if (path === "/api/v2/zone-matrix/versions/v-active") return reply(200, { ...activeDetail, can: CAN });
    if (path === "/api/v2/zone-matrix/versions") return reply(200, { versions: [activeSummary], can: CAN });
    return reply(404, { error: "NOT_FOUND", reason: "no such route in this test" });
  }));
}


afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  window.history.replaceState(null, "", "/");
});

describe("Zone Matrix flag meanings table", () => {
  it("has a non-empty sentence for every flag the backend adds", () => {
    for (const flag of BACKEND_FLAGS) {
      expect(KNOWN_ZONE_MATRIX_FLAGS, flag).toContain(flag);
      const m = flagMeaning(flag);
      expect(m.sentence.trim().length, flag).toBeGreaterThan(0);
      expect(m.word.length, flag).toBeGreaterThan(0);
    }
  });

  it("marks only the two ordered-layer flags as outside the headline", () => {
    expect(flagMeaning("DENIED_BY_OTHER_ORDERED_LAYER").outsideHeadline).toBe(true);
    expect(flagMeaning("OTHER_ORDERED_LAYERS_UNKNOWN").outsideHeadline).toBe(true);
    expect(flagMeaning("COVERED_BY_EARLIER_DENY").outsideHeadline).toBe(false);
    expect(BACKEND_FLAGS.filter((f) => flagMeaning(f).outsideHeadline).sort())
      .toEqual(["DENIED_BY_OTHER_ORDERED_LAYER", "OTHER_ORDERED_LAYERS_UNKNOWN"]);
    expect(anyOutsideHeadline(["COVERED_BY_EARLIER_DENY"])).toBe(false);
    expect(anyOutsideHeadline(TWO_FLAGS)).toBe(true);
  });

  it("never claims safe, compliant or ready", () => {
    for (const flag of BACKEND_FLAGS) expect(flagMeaning(flag).sentence).not.toMatch(/\b(safe|compliant|ready)\b/i);
  });

  it("shows an unknown token as words plus the token, without crashing", () => {
    const m = flagMeaning("SOME_NEW_FLAG");
    expect(m.word).toBe("Some new flag");
    expect(m.sentence).toContain("SOME_NEW_FLAG");
    expect(m.outsideHeadline).toBe(false);
    expect(flagMeaning("constructor").word).toBe("Constructor");
  });
});

describe("Zone Matrix flag chips on the tabs", () => {
  it("Violations tab: both chips carry their sentence and the outside-the-headline chip is added", async () => {
    serve(summary({ findings: [finding({ flags: TWO_FLAGS })] }));
    render(<ZoneMatrixScreen />);
    fireEvent.click(await screen.findByRole("tab", { name: "Violations" }));
    const table = await screen.findByRole("table", { name: "Violation findings" });
    for (const flag of TWO_FLAGS) {
      fireEvent.mouseOver(within(table).getByText(flagMeaning(flag).word));
      expect(await screen.findByText(flagMeaning(flag).sentence)).toBeTruthy();
    }
    expect(within(table).getByText(OUTSIDE_HEADLINE_LABEL)).toBeTruthy();
  });

  it("Violations tab: a counted flag adds no outside-the-headline chip", async () => {
    serve(summary({ findings: [finding({ flags: ["COVERED_BY_EARLIER_DENY"] })] }));
    render(<ZoneMatrixScreen />);
    fireEvent.click(await screen.findByRole("tab", { name: "Violations" }));
    const table = await screen.findByRole("table", { name: "Violation findings" });
    expect(within(table).getByText("Covered by earlier deny")).toBeTruthy();
    expect(within(table).queryByText(OUTSIDE_HEADLINE_LABEL)).toBeNull();
  });

  it("Evaluate tab: the same flags render as chips, not as the raw comma string", async () => {
    const rule: EvaluationRuleRow = { ...makeViolatingRule(null), flags: TWO_FLAGS };
    const evaluation = makeEval({ rules: [rule] });
    setupEvaluateServer(evaluation);
    render(<ZoneMatrixScreen />);
    fireEvent.click(await screen.findByRole("tab", { name: "Evaluate" }));
    await clickWhenEnabled("Evaluate policy");
    await screen.findByTestId("evaluation-headline");
    expect(await screen.findByText("Nat may apply")).toBeTruthy();
    expect(screen.getByText("Denied by other ordered layer")).toBeTruthy();
    expect(screen.getByText(OUTSIDE_HEADLINE_LABEL)).toBeTruthy();
    expect(screen.queryByText("NAT_MAY_APPLY, DENIED_BY_OTHER_ORDERED_LAYER")).toBeNull();
  });
});
