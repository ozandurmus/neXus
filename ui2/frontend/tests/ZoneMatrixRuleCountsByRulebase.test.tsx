import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/react";

import { CoverageTab } from "../src/product-modules/policy/zonematrix/CoverageTab";
import { ZoneMatrixScreen } from "../src/product-modules/policy/zonematrix/ZoneMatrixScreen";
import { zoneMatrixRuleCounts, zoneMatrixRuleCountsText } from "../src/product-modules/policy/zonematrix/zoneMatrixRuleCounts";
import type {
  SummaryPolicy, ZoneMatrixCan, ZoneMatrixPolicyItem, ZoneMatrixSummaryResponse, ZoneVersionDetail, ZoneVersionSummary,
} from "../src/product-modules/policy/zonematrix/zoneMatrixApi";
import type { ZoneSummaryHandle } from "../src/product-modules/policy/zonematrix/zoneMatrixSummaryUi";

/**
 * PO amendment 2026-12-09, section 9 item 4: the Zone matrix Coverage and Evaluate tabs count a policy's access rules and NAT rules
 * apart; a policy that was not counted by rulebase is "rule counts UNKNOWN"; the mixed `rule_count` of the API is never shown.
 * Synthetic values only.
 */
const HASH = "c".repeat(64);
const CAN: ZoneMatrixCan = { view_blocks: false, edit: false, publish: false, confirm_reference: false, evaluate: true };
const MIXED = 12;
const MIXED_TEXT = new RegExp(`\\b${MIXED} rules\\b`);
const RUN = {
  run_id: "run-1", state: "COMPLETE", failure_reason: null, version_id: "v-1", version_number: 3, content_sha256: HASH,
  started_at: "2026-12-10T07:00:00Z", finished_at: "2026-12-10T07:05:00Z", snapshot_collected_at: "2026-12-10T06:00:00Z",
  coverage: "COMPLETE", counts: null,
};

const summaryPolicy = (id: string, over: Partial<SummaryPolicy> = {}): SummaryPolicy => ({
  policy_id: id, policy_name: `POLICY-${id}`, vendor: "CP", source_id: `src-${id}`, source_name: "FW-TANGO-04", container_id: null,
  container_name: null, collected_at: "2026-12-10T06:00:00Z", rule_count: MIXED,
  staleness: { verdict: "CURRENT", reasons: [], snapshot_age_seconds: 600, snapshot_age_known: true },
  coverage: "COMPLETE", coverage_items: [], collection_failures: 0, has_complete_run: true,
  latest_complete_run: RUN, latest_run: RUN, ...over,
});

const summary = (policies: SummaryPolicy[]): ZoneMatrixSummaryResponse => ({
  can: CAN, evaluated_at: "2026-12-10T08:00:00Z", state: "READY", state_text: "findings of the latest complete run of each policy",
  masked: false, policy_names_masked: false, witnesses_included: false,
  staleness_threshold: { seconds: 86400, hours: 24, interim: true, source: "PO 2026-11-23", label: "interim" },
  active_version: { version_id: "v-1", version_number: 3, content_sha256: HASH, published_at: "2026-12-01T08:00:00Z" },
  headline: null, headline_absent_reason: "none", policies, not_evaluated: [],
  filters: { policy_id: null, outcome: null, limit: 200 }, unfiltered_findings: 0, total_findings: 0, returned: 0, more: 0,
  capped: false, findings: [],
  resolved_by_version_change: { window_days: 7, total_last_7_days: 0, returned: 0, more: 0, capped: false, last_7_days: [], by_version: [] },
} as unknown as ZoneMatrixSummaryResponse);

const handle = (data: ZoneMatrixSummaryResponse): ZoneSummaryHandle => ({
  data, error: null, rawError: null, loading: false, params: {}, setParams: vi.fn(), ensure: vi.fn(), reload: vi.fn(),
});

const ACTIVE_SUMMARY: ZoneVersionSummary = {
  version_id: "v-active", number: 3, state: "ACTIVE", revision: 4, content_sha256: HASH, created_at: "2026-12-01T08:00:00Z",
  updated_at: "2026-12-01T08:00:00Z", published_by: "USER-2", published_at: "2026-12-01T08:00:00Z",
} as unknown as ZoneVersionSummary;
const ACTIVE_DETAIL = {
  ...ACTIVE_SUMMARY, zones: [], unassigned_addresses: { IPV4: "0", IPV6: "0" }, redundant_blocks: 0, revisions: [],
} as unknown as ZoneVersionDetail;

const catalogItem = (id: string, over: Partial<ZoneMatrixPolicyItem> = {}): ZoneMatrixPolicyItem => ({
  id, name: `POLICY-${id}`, vendor: "CP", source_id: `src-${id}`, source_name: "FW-TANGO-04", container_id: null, container_name: null,
  collected_at: "2026-12-10T06:00:00Z", rule_count: MIXED, target_count: 1, ...over,
});

function serveCatalogue(policies: readonly ZoneMatrixPolicyItem[]) {
  const reply = (status: number, body: unknown) =>
    new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url === "/session/status") return reply(200, { csrf_token: "synthetic-token" });
    const path = url.split("?")[0];
    if (path === "/api/v2/zone-matrix/draft") return reply(200, { active: ACTIVE_SUMMARY, draft: null, diff: null, publish_check: null, can: CAN });
    if (path === "/api/v2/zone-matrix/versions/v-active") return reply(200, { ...ACTIVE_DETAIL, can: CAN });
    if (path === "/api/v2/zone-matrix/versions") return reply(200, { versions: [ACTIVE_SUMMARY], can: CAN });
    if (path === "/api/v2/zone-matrix/policies") return reply(200, { policies, not_evaluated: [], can: CAN });
    return reply(404, { error: "NOT_FOUND", reason: "no such route" });
  }));
}

async function openEvaluate(policies: readonly ZoneMatrixPolicyItem[]) {
  serveCatalogue(policies);
  render(<ZoneMatrixScreen />);
  fireEvent.click(await screen.findByRole("tab", { name: "Evaluate" }));
  const picker = await screen.findByRole("combobox", { name: /Stored policy/ });
  await vi.waitFor(() => expect(picker.textContent ?? "").toMatch(/POLICY-/));
  return picker;
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  window.history.replaceState(null, "", "/");
});

describe("Zone matrix rule counts by rulebase: the adapter", () => {
  it("builds the brief from the three numbers and is UNKNOWN when any is null or absent", () => {
    expect(zoneMatrixRuleCountsText({ access_rule_count: 3000, nat_rule_count: 200, other_rule_count: 0 })).toBe("3,000 access · 200 NAT rules");
    expect(zoneMatrixRuleCountsText({ access_rule_count: 3000, nat_rule_count: 200, other_rule_count: 7 })).toBe("3,000 access · 200 NAT rules · 7 other");
    expect(zoneMatrixRuleCountsText({ access_rule_count: 0, nat_rule_count: 0, other_rule_count: 0 })).toBe("0 access · 0 NAT rules");
    expect(zoneMatrixRuleCountsText({})).toBe("rule counts UNKNOWN");
    expect(zoneMatrixRuleCountsText({ access_rule_count: null, nat_rule_count: null, other_rule_count: null })).toBe("rule counts UNKNOWN");
    expect(zoneMatrixRuleCountsText({ access_rule_count: 5, nat_rule_count: null, other_rule_count: 0 })).toBe("rule counts UNKNOWN");
    expect(zoneMatrixRuleCounts({ access_rule_count: 5, nat_rule_count: 1 })).toBeUndefined();
  });
});

describe("Zone matrix Coverage tab: access and NAT rules apart", () => {
  it("shows the split and never the mixed rule_count", () => {
    const { container } = render(<CoverageTab summary={handle(summary([
      summaryPolicy("SPLIT", { access_rule_count: 3000, nat_rule_count: 200, other_rule_count: 0 }),
    ]))} />);
    expect(container).toHaveTextContent("CP · FW-TANGO-04 · 3,000 access · 200 NAT rules");
    expect(container.textContent).not.toMatch(MIXED_TEXT);
  });

  it("says rule counts UNKNOWN when the policy was not counted by rulebase (null or absent), never 0 and never the mixed number", () => {
    const { container } = render(<CoverageTab summary={handle(summary([
      summaryPolicy("NULLED", { access_rule_count: null, nat_rule_count: null, other_rule_count: null }),
      summaryPolicy("ABSENT"),
    ]))} />);
    const text = container.textContent ?? "";
    expect(text.match(/rule counts UNKNOWN/g)?.length).toBe(2);
    expect(text).not.toMatch(MIXED_TEXT);
    expect(text).not.toMatch(/\b0 access/);
  });
});

describe("Zone matrix Evaluate tab: access and NAT rules apart", () => {
  it("shows the split in the picker and never the mixed rule_count", async () => {
    const picker = await openEvaluate([
      catalogItem("SPLIT", { access_rule_count: 3000, nat_rule_count: 200, other_rule_count: 0 }),
    ]);
    expect(picker).toHaveTextContent("CP · POLICY-SPLIT (FW-TANGO-04) · 3,000 access · 200 NAT rules");
    expect(picker.textContent).not.toMatch(MIXED_TEXT);
  });

  it("says rule counts UNKNOWN for a policy without the split, in the list as well", async () => {
    const picker = await openEvaluate([
      catalogItem("NONE"),
      catalogItem("NULLED", { access_rule_count: null, nat_rule_count: null, other_rule_count: null }),
    ]);
    expect(picker).toHaveTextContent("CP · POLICY-NONE (FW-TANGO-04) · rule counts UNKNOWN");
    fireEvent.mouseDown(picker);
    const options = within(await screen.findByRole("listbox")).getAllByRole("option");
    expect(options).toHaveLength(2);
    for (const option of options) {
      expect(option).toHaveTextContent("rule counts UNKNOWN");
      expect(option.textContent).not.toMatch(MIXED_TEXT);
    }
  });
});
