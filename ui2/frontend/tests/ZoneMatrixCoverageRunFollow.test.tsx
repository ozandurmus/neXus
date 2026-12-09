import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { CoverageTab } from "../src/product-modules/policy/zonematrix/CoverageTab";
import { FOLLOW_INTERVAL_MS, FOLLOW_MAX_MS } from "../src/product-modules/policy/zonematrix/zoneMatrixRunFollow";
import type { SummaryPolicy, ZoneMatrixSummaryResponse } from "../src/product-modules/policy/zonematrix/zoneMatrixApi";
import { useZoneSummary } from "../src/product-modules/policy/zonematrix/zoneMatrixSummaryUi";

/** Coverage tab follows a run it started or found RUNNING (contract 5.1). Fake clock only; synthetic values only. */
const HASH = "a".repeat(64);
const NOW = "2026-11-25T08:00:00Z";
const CAN = { view_blocks: false, edit: false, publish: false, confirm_reference: false, evaluate: true };

const makeRun = (over: Record<string, unknown> = {}) => ({
  run_id: "run-1", state: "COMPLETE", failure_reason: null, version_id: "v-active", version_number: 3, content_sha256: HASH,
  started_at: "2026-11-25T07:00:00Z", finished_at: "2026-11-25T07:05:00Z", snapshot_collected_at: "2026-11-25T06:00:00Z",
  coverage: "COMPLETE", counts: null, ...over,
});

const makePolicy = (over: Record<string, unknown> = {}): SummaryPolicy => ({
  policy_id: "pol-cp-1", policy_name: "POLICY-ALFA", vendor: "check_point", source_id: "src-1", source_name: "FW-TANGO-04",
  container_id: null, container_name: null, collected_at: "2026-11-25T06:00:00Z", rule_count: 12,
  staleness: { verdict: "CURRENT", reasons: [], snapshot_age_seconds: 5400, snapshot_age_known: true },
  coverage: "COMPLETE", coverage_items: [], collection_failures: 0, has_complete_run: true,
  latest_complete_run: makeRun(), latest_run: makeRun(), ...over,
}) as unknown as SummaryPolicy;

const makeSummary = (policy: SummaryPolicy): ZoneMatrixSummaryResponse => ({
  can: CAN, evaluated_at: NOW, state: "READY", state_text: "findings of the latest complete run of each policy",
  masked: false, policy_names_masked: false, witnesses_included: false,
  staleness_threshold: { seconds: 86400, hours: 24, interim: true, source: "PO 2026-11-23", label: "interim value" },
  active_version: { version_id: "v-active", version_number: 3, content_sha256: HASH, published_at: "2026-11-12T08:00:00Z" },
  headline: null, headline_absent_reason: null, policies: [policy], not_evaluated: [],
  filters: { policy_id: null, outcome: null, limit: 200 }, unfiltered_findings: 0, total_findings: 0, returned: 0, more: 0,
  capped: false, findings: [],
  resolved_by_version_change: { window_days: 7, total_last_7_days: 0, returned: 0, more: 0, capped: false, last_7_days: [], by_version: [] },
}) as unknown as ZoneMatrixSummaryResponse;

const running = (id = "run-2", over: Record<string, unknown> = {}) =>
  makePolicy({ latest_run: makeRun({ run_id: id, state: "RUNNING", finished_at: null, started_at: "2026-11-25T07:48:00Z", ...over }) });
const complete = (id = "run-2") =>
  makePolicy({ latest_run: makeRun({ run_id: id, finished_at: "2026-11-25T07:59:00Z" }), latest_complete_run: makeRun({ run_id: id, finished_at: "2026-11-25T07:59:00Z" }) });

const jsonReply = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

type Answer = Response | Promise<Response>;
let reads = 0;
/** Each summary read takes the next answer; the last answer repeats. */
function stubSummary(answers: readonly (() => Answer)[], extra?: (url: string, init?: RequestInit) => Answer | null) {
  reads = 0;
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const other = extra?.(url, init) ?? null;
    if (other !== null) return other;
    if (url === "/session/status") return jsonReply(200, { csrf_token: "synthetic-token" });
    if (url.split("?")[0] === "/api/v2/zone-matrix/summary") {
      const answer = answers[Math.min(reads, answers.length - 1)];
      reads += 1;
      return answer();
    }
    return jsonReply(404, { error: "NOT_FOUND", reason: "unexpected route" });
  }));
}
const ok = (policy: SummaryPolicy) => () => jsonReply(200, makeSummary(policy));

function Harness() {
  const summary = useZoneSummary();
  return <CoverageTab summary={summary} />;
}

async function flush(ms: number) {
  await act(async () => { await vi.advanceTimersByTimeAsync(ms); });
}

function setVisibility(state: "visible" | "hidden") {
  Object.defineProperty(document, "visibilityState", { configurable: true, get: () => state });
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"] });
  vi.setSystemTime(new Date(NOW));
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  delete (document as unknown as Record<string, unknown>).visibilityState;
});

describe("Coverage tab follows a RUNNING run", () => {
  it("uses the documented cadence constants", () => {
    expect(FOLLOW_INTERVAL_MS).toBe(5000);
    expect(FOLLOW_MAX_MS).toBe(15 * 60 * 1000);
  });

  it("re-reads after exactly one interval until the answer says COMPLETE, then stops", async () => {
    stubSummary([ok(running()), ok(running()), ok(complete())]);
    render(<Harness />);
    await flush(0);
    expect(reads).toBe(1);
    expect(screen.getByTestId("zone-run-follow-line")).toHaveTextContent("Refreshing every 5 s while a run is in progress.");
    expect(screen.getByTestId("run-policy-pol-cp-1")).toBeDisabled();

    await flush(FOLLOW_INTERVAL_MS - 1);
    expect(reads).toBe(1);
    await flush(1);
    expect(reads).toBe(2);
    await flush(FOLLOW_INTERVAL_MS);
    expect(reads).toBe(3);

    expect(screen.getByTestId("zone-run-finished-notice")).toHaveTextContent("Run run-2 finished COMPLETE; the stored findings were updated.");
    expect(screen.queryByTestId("zone-run-follow-line")).toBeNull();
    expect(screen.getByTestId("run-policy-pol-cp-1")).toBeEnabled();
    await flush(10 * FOLLOW_INTERVAL_MS);
    expect(reads).toBe(3);
  });

  it("says FAILED in the closed words with the age of the previous complete run", async () => {
    const failed = makePolicy({ latest_run: makeRun({ run_id: "run-2", state: "FAILED", failure_reason: "TIME_LIMIT", finished_at: "2026-11-25T07:59:00Z" }) });
    stubSummary([ok(running()), ok(failed)]);
    render(<Harness />);
    await flush(0);
    await flush(FOLLOW_INTERVAL_MS);
    const text = screen.getByTestId("zone-run-finished-notice").textContent ?? "";
    expect(text).toContain("Run run-2 FAILED: The evaluation ran past the hard time limit and was ended.");
    expect(text).toContain("(TIME_LIMIT)");
    expect(text).toContain("the stored findings still show the previous complete run (age 55 min)");
    expect(text).not.toContain("COMPLETE;");
    expect(reads).toBe(2);
  });

  it("says no complete run exists when a failed run has no complete predecessor", async () => {
    const failed = makePolicy({
      latest_run: makeRun({ run_id: "run-2", state: "FAILED", failure_reason: "ENGINE_ERROR" }),
      latest_complete_run: null, has_complete_run: false, coverage: "UNKNOWN", collection_failures: null,
    });
    stubSummary([ok(running()), ok(failed)]);
    render(<Harness />);
    await flush(0);
    await flush(FOLLOW_INTERVAL_MS);
    const text = screen.getByTestId("zone-run-finished-notice").textContent ?? "";
    expect(text).toContain("Run run-2 FAILED:");
    expect(text).toContain("no complete run exists");
    expect(text).not.toMatch(/age 0|\b0 s\b/);
  });

  it("stops following on a failed read and shows the read-failure panel", async () => {
    stubSummary([ok(running()), () => jsonReply(500, { error: "INTERNAL", reason: "synthetic failure" })]);
    render(<Harness />);
    await flush(0);
    await flush(FOLLOW_INTERVAL_MS);
    expect(reads).toBe(2);
    expect(screen.getByTestId("summary-read-failure")).toBeInTheDocument();
    expect(screen.queryByTestId("zone-run-follow-line")).toBeNull();
    await flush(12 * FOLLOW_INTERVAL_MS);
    expect(reads).toBe(2);
  });

  it("clears the timer on unmount: no read after unmount", async () => {
    stubSummary([ok(running())]);
    const view = render(<Harness />);
    await flush(0);
    expect(reads).toBe(1);
    view.unmount();
    await flush(6 * FOLLOW_INTERVAL_MS);
    expect(reads).toBe(1);
  });

  it("makes no read while the page is hidden and one immediate read when it is visible again", async () => {
    setVisibility("hidden");
    stubSummary([ok(running())]);
    render(<Harness />);
    await flush(0);
    expect(reads).toBe(1);
    await flush(6 * FOLLOW_INTERVAL_MS);
    expect(reads).toBe(1);

    setVisibility("visible");
    act(() => { document.dispatchEvent(new Event("visibilitychange")); });
    await flush(0);
    expect(reads).toBe(2);
    await flush(FOLLOW_INTERVAL_MS);
    expect(reads).toBe(3);
  });

  it("does not double a read that is still in flight when the interval elapses", async () => {
    let release!: (r: Response) => void;
    const slow = new Promise<Response>((resolve) => { release = resolve; });
    stubSummary([ok(running()), () => slow]);
    render(<Harness />);
    await flush(0);
    await flush(FOLLOW_INTERVAL_MS);
    expect(reads).toBe(2);
    // Three more intervals elapse while the read is held; the client's own 20 s read limit is not reached.
    await flush(3 * FOLLOW_INTERVAL_MS);
    expect(reads).toBe(2);
    await act(async () => { release(jsonReply(200, makeSummary(complete()))); await vi.advanceTimersByTimeAsync(0); });
    await flush(0);
    await flush(0);
    expect(reads).toBe(2);
    expect(screen.getByTestId("zone-run-finished-notice")).toHaveTextContent("finished COMPLETE");
    await flush(3 * FOLLOW_INTERVAL_MS);
    expect(reads).toBe(2);
  });

  it("stops after 15 minutes with its sentence and never claims the run failed or finished", async () => {
    stubSummary([ok(running())]);
    render(<Harness />);
    await flush(0);
    for (let i = 0; i < FOLLOW_MAX_MS / FOLLOW_INTERVAL_MS + 1; i += 1) await flush(FOLLOW_INTERVAL_MS);
    const readsAtCap = reads;
    expect(screen.getByTestId("zone-run-follow-capped")).toHaveTextContent("Stopped refreshing after 15 minutes. Reload to see the latest state.");
    expect(screen.queryByTestId("zone-run-follow-line")).toBeNull();
    expect(screen.queryByTestId("zone-run-finished-notice")).toBeNull();
    expect(document.body.textContent ?? "").not.toMatch(/FAILED|finished COMPLETE/);
    await flush(6 * FOLLOW_INTERVAL_MS);
    expect(reads).toBe(readsAtCap);
  });

  it("follows a run found RUNNING at first render and words it as in progress, not as queued by this operator", async () => {
    stubSummary([ok(running("run-7")), ok(complete("run-7"))]);
    render(<Harness />);
    await flush(0);
    const note = screen.getByTestId("zone-run-in-progress-notice");
    expect(note).toHaveTextContent("Run run-7 is in progress (started 12 min ago)");
    expect(screen.queryByTestId("zone-run-submission-notice")).toBeNull();
    expect(document.body.textContent ?? "").not.toMatch(/queued/);
    await flush(FOLLOW_INTERVAL_MS);
    expect(screen.getByTestId("zone-run-finished-notice")).toHaveTextContent("Run run-7 finished COMPLETE");
    expect(screen.queryByTestId("zone-run-in-progress-notice")).toBeNull();
  });

  it("follows a run started here to its end and keeps the queued notice", async () => {
    stubSummary(
      [ok(complete("run-0")), ok(running("run-9")), ok(complete("run-9"))],
      (url, init) => (url === "/api/v2/zone-matrix/runs" && init?.method === "POST"
        ? jsonReply(202, { run_id: "run-9", already_running: false, state: "RUNNING" })
        : null),
    );
    render(<Harness />);
    await flush(0);
    fireEvent.click(screen.getByTestId("run-policy-pol-cp-1"));
    await flush(0);
    await flush(0);
    expect(screen.getByTestId("zone-run-submission-notice")).toHaveTextContent("Run run-9 queued (RUNNING).");
    expect(screen.queryByTestId("zone-run-in-progress-notice")).toBeNull();
    expect(screen.getByTestId("zone-run-follow-line")).toBeInTheDocument();
    await flush(FOLLOW_INTERVAL_MS);
    expect(screen.getByTestId("zone-run-finished-notice")).toHaveTextContent("Run run-9 finished COMPLETE; the stored findings were updated.");
    expect(screen.getByTestId("run-policy-pol-cp-1")).toBeEnabled();
  });
});
