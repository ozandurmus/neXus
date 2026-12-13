import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ZoneMatrixScreen } from "../src/product-modules/policy/zonematrix/ZoneMatrixScreen";
import { RUN_FAILURE_REASONS, runFailureWords } from "../src/product-modules/policy/zonematrix/zoneMatrixRunFailureWords";
import type { SummaryFinding, SummaryHeadline, SummaryPolicy, ZoneMatrixSummaryResponse } from "../src/product-modules/policy/zonematrix/zoneMatrixApi";

/** Zone matrix Coverage tab: a FAILED run says why (backlog zone_matrix_step_4b2). Synthetic values only. */
const HASH = "a".repeat(64);
const INTERIM = "interim value set by the Product Owner (2026-11-23) until the bank answers; not the bank's value";
const CAN = { view_blocks: false, edit: false, publish: false };
const activeSummary = { version_id: "v-active", number: 3, state: "ACTIVE", revision: 4, content_sha256: HASH,
  created_at: "2026-11-10T08:00:00Z", updated_at: "2026-11-12T08:00:00Z", published_by: "USER-2", published_at: "2026-11-12T08:00:00Z" };
const activeDetail = { ...activeSummary, zones: [], unassigned_addresses: { IPV4: "0", IPV6: "0" }, redundant_blocks: 0, revisions: [] };

const run = (over: Record<string, unknown> = {}) => ({
  run_id: "run-1", state: "COMPLETE", failure_reason: null, version_id: "v-active", version_number: 3, content_sha256: HASH,
  started_at: "2026-11-25T07:00:00Z", finished_at: "2026-11-25T07:05:00Z", snapshot_collected_at: "2026-11-25T06:00:00Z",
  coverage: "COMPLETE", counts: null, ...over,
});
const policy = (over: Partial<SummaryPolicy> = {}): SummaryPolicy => ({
  policy_id: "pol-1", policy_name: "POLICY-ALFA", vendor: "check_point", source_id: "src-1", source_name: "FW-TANGO-04",
  container_id: null, container_name: null, collected_at: "2026-11-25T06:00:00Z", rule_count: 12,
  access_rule_count: 10, nat_rule_count: 2, other_rule_count: 0,
  staleness: { verdict: "CURRENT", reasons: [], snapshot_age_seconds: 5400, snapshot_age_known: true },
  coverage: "COMPLETE", coverage_items: [], collection_failures: 0, has_complete_run: true,
  latest_complete_run: run(), latest_run: run(), ...over,
});
const finding = (over: Partial<SummaryFinding> = {}): SummaryFinding => ({
  policy_source_id: "pol-1", policy_name: "POLICY-ALFA", rule_uid: "uid-7", inline_parent_path: [], rule_id: "rule-7", rule_number: 7,
  rule_name: "RULE-ECHO", target_device_ids: [], outcome: "VIOLATION", reason: null, highest_severity: "HIGH", flags: [],
  covering_rule_id: null, undecided_parts: [],
  violated_pairs: [{ source_zone_id: "z1", destination_zone_id: "z2", source_name: "ZONE-ALFA", destination_name: "ZONE-BRAVO",
    statement: "DENY_ALL", severity: "HIGH", not_allowed_services: [] }],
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
const summary = (over: Partial<ZoneMatrixSummaryResponse> = {}): ZoneMatrixSummaryResponse => ({
  evaluated_at: "2026-11-25T08:00:00Z", state: "READY", state_text: "findings of the latest complete run of each policy",
  masked: false, policy_names_masked: false, witnesses_included: false,
  staleness_threshold: { seconds: 86400, hours: 24, interim: true, source: "PO 2026-11-23", label: INTERIM },
  active_version: { version_id: "v-active", version_number: 3, content_sha256: HASH, published_at: "2026-11-12T08:00:00Z" },
  headline: headline(), headline_absent_reason: null, policies: [policy()], not_evaluated: [],
  filters: { policy_id: null, outcome: null, limit: 200 }, unfiltered_findings: 1, total_findings: 1, returned: 1, more: 0, capped: false,
  findings: [finding()],
  resolved_by_version_change: { window_days: 7, total_last_7_days: 0, returned: 0, more: 0, capped: false, last_7_days: [], by_version: [] },
  ...over,
});

interface Served { readonly gets: string[]; summaryStatus: number; body: unknown; answer: (url: string) => unknown }
function serve(init: { status?: number; body?: unknown; answer?: (url: string) => unknown } = {}): Served {
  const served: Served = { gets: [], summaryStatus: init.status ?? 200, body: init.body ?? summary(), answer: init.answer ?? (() => undefined) };
  const reply = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url === "/session/status") return reply(200, { csrf_token: "synthetic-token" });
    served.gets.push(url);
    const path = url.split("?")[0];
    if (path === "/api/v2/zone-matrix/summary") {
      const custom = served.answer(url);
      return custom !== undefined ? reply(served.summaryStatus, custom) : reply(served.summaryStatus, served.body);
    }
    if (path === "/api/v2/zone-matrix/draft") return reply(200, { active: activeSummary, draft: null, diff: null, publish_check: null, can: CAN });
    if (path === "/api/v2/zone-matrix/versions/v-active") return reply(200, { ...activeDetail, can: CAN });
    if (path === "/api/v2/zone-matrix/versions") return reply(200, { versions: [activeSummary], can: CAN });
    return reply(404, { error: "NOT_FOUND", reason: "no such route in this test" });
  }));
  return served;
}


afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); window.history.replaceState(null, "", "/"); });

const failedPolicy = (reason: string | null, over: Partial<SummaryPolicy> = {}) => policy({
  staleness: { verdict: "STALE", reasons: ["LAST_RUN_FAILED"], snapshot_age_seconds: 5400, snapshot_age_known: true },
  latest_run: run({ run_id: "run-2", state: "FAILED", failure_reason: reason, finished_at: "2026-11-25T07:10:00Z" }),
  ...over,
});

async function coverageRow(policies: readonly SummaryPolicy[]) {
  serve({ body: summary({ policies }) });
  render(<ZoneMatrixScreen />);
  fireEvent.click(await screen.findByRole("tab", { name: "Coverage" }));
  const table = await screen.findByRole("table", { name: "Policy coverage" });
  return within(table).getByText("POLICY-ALFA").closest("tr")!;
}

describe("Zone matrix Coverage: why a run failed", () => {
  it("pins the seven closed reasons and gives each a sentence that names no token", () => {
    expect([...RUN_FAILURE_REASONS]).toEqual([
      "TIME_LIMIT", "HEAP_LIMIT", "POOL_SATURATED", "INTERRUPTED_AT_STARTUP", "ENGINE_ERROR", "SNAPSHOT_MISSING", "STORE_ERROR",
    ]);
    const sentences = new Set<string>();
    for (const reason of RUN_FAILURE_REASONS) {
      const words = runFailureWords(reason);
      expect(words).not.toBeNull();
      expect(words!.token).toBe(reason);
      expect(words!.sentence.length).toBeGreaterThan(20);
      for (const other of RUN_FAILURE_REASONS) expect(words!.sentence).not.toContain(other);
      expect(words!.sentence).not.toMatch(/[A-Z]{3,}_[A-Z_]+/);
      sentences.add(words!.sentence);
    }
    expect(sentences.size).toBe(7);
  });

  it("returns no words for a value outside the seven, an empty value or a lower-case near miss", () => {
    for (const other of ["snapshot unreadable", "", "heap_limit", "TIME_LIMIT ", null, undefined]) expect(runFailureWords(other)).toBeNull();
  });

  it("shows the sentence and the token HEAP_LIMIT in Latest run while Latest complete run keeps its own state", async () => {
    const row = await coverageRow([failedPolicy("HEAP_LIMIT")]);
    const cells = within(row).getAllByTestId("run-cell");
    expect(cells).toHaveLength(2);
    expect(cells[0]).toHaveTextContent("Latest run: Failed · version 3 · finished");
    expect(cells[0]).toHaveTextContent("The evaluation passed its memory ceiling and was ended.");
    expect(cells[0]).toHaveTextContent("(HEAP_LIMIT)");
    expect(cells[1]).toHaveTextContent("Latest complete run: Complete · version 3 · finished");
    expect(cells[1]).not.toHaveTextContent("HEAP_LIMIT");
    expect(cells[1]).not.toHaveTextContent("memory ceiling");
  });

  it("words INTERRUPTED_AT_STARTUP and POOL_SATURATED differently, each with its token", async () => {
    const interrupted = await coverageRow([failedPolicy("INTERRUPTED_AT_STARTUP")]);
    const interruptedText = within(interrupted).getAllByTestId("run-failure")[0].textContent;
    expect(interruptedText).toContain("The service restarted while the run was in progress.");
    expect(interruptedText).toContain("(INTERRUPTED_AT_STARTUP)");
    expect(interruptedText).not.toContain("queue");
    cleanup();
    const saturated = await coverageRow([failedPolicy("POOL_SATURATED")]);
    const saturatedText = within(saturated).getAllByTestId("run-failure")[0].textContent;
    expect(saturatedText).toContain("The evaluation queue was full, so the evaluation did not start.");
    expect(saturatedText).toContain("(POOL_SATURATED)");
    expect(saturatedText).not.toContain("restarted");
    expect(saturatedText).not.toEqual(interruptedText);
  });

  it("prints a free-text reason verbatim, without a sentence, token or UNKNOWN", async () => {
    const row = await coverageRow([failedPolicy("disk went away")]);
    const failure = within(row).getByTestId("run-failure");
    expect(failure.textContent).toBe("disk went away");
    // The failure line itself carries no UNKNOWN; the run's own counts line says UNKNOWN for a FAILED run (Amendment 2026-12-13).
    expect(failure).not.toHaveTextContent("UNKNOWN");
  });

  it("prints Failure reason UNKNOWN for a FAILED run whose reason is null", async () => {
    const row = await coverageRow([failedPolicy(null)]);
    expect(within(row).getByTestId("run-failure")).toHaveTextContent("Failure reason UNKNOWN");
  });

  it("keeps today's output for a run that is not FAILED and carries a reason, and prints nothing for a clean COMPLETE run", async () => {
    const row = await coverageRow([policy({ latest_run: run({ state: "RUNNING", failure_reason: "TIME_LIMIT", finished_at: null }) })]);
    const cells = within(row).getAllByTestId("run-cell");
    expect(within(cells[0]).getByTestId("run-failure").textContent).toBe("TIME_LIMIT");
    expect(within(cells[1]).queryByTestId("run-failure")).not.toBeInTheDocument();
  });
});
