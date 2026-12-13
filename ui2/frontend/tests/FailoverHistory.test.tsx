import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { CpFailoverRun, CpFailoverUnit } from "../src/auth/adminApi";

const api = vi.hoisted(() => ({ detail: vi.fn() }));
vi.mock("../src/auth/adminApi", () => ({ getCpFailoverRun: api.detail, resumeCpFailoverReturn: vi.fn(), approveCpFailoverResume: vi.fn() }));
const csv = vi.hoisted(() => ({ download: vi.fn() }));
vi.mock("../src/ui-kit/csv", async importOriginal => ({ ...(await importOriginal<typeof import("../src/ui-kit/csv")>()), downloadText: csv.download }));
const { FailoverHistory, runOutcomeWord, runOutcomeFilterValue, UNRECOGNISED_OUTCOME } = await import("../src/product-modules/operations/failover/FailoverHistory");

const unit = { clusterId: "c", unitId: "c", cluster_member_ref: "CLS-ROMEO-01", vendor: "check_point", canApprove: true, canStart: true, canSchedule: false, masked: false, members: [] } as unknown as CpFailoverUnit;
const run = (n: number, over: Partial<CpFailoverRun> = {}): CpFailoverRun => ({ runId: `run-${n}`, approvalId: "a", scheduledFor: `2026-11-${String(10 + n).padStart(2, "0")}T09:00:00Z`,
  state: "DONE", step: "DONE", outcome: "SUCCESS", failedCheck: null, message: null, steps: [], kind: "FAILOVER", ...over });
beforeEach(() => { api.detail.mockReset(); csv.download.mockReset(); });
afterEach(cleanup);

it("lists failover runs newest first as given, ten rows, then Show all", () => {
  const runs = Array.from({ length: 12 }, (_, i) => run(i + 1));
  render(<FailoverHistory runs={runs} unit={unit} />);
  expect(document.querySelectorAll("[data-history-run]")).toHaveLength(10);
  fireEvent.click(screen.getByRole("button", { name: "Show all (12)" }));
  expect(document.querySelectorAll("[data-history-run]")).toHaveLength(12);
});

it("keeps pre-check runs behind a toggle and words each outcome", () => {
  render(<FailoverHistory runs={[run(1, { state: "STOPPED", outcome: null, message: "OPEN_INCIDENT" }), run(2, { kind: "READINESS" })]} unit={unit} />);
  expect(document.querySelectorAll("[data-history-run]")).toHaveLength(1);
  expect(screen.getByText("Failover")).toBeInTheDocument();
  expect(runOutcomeWord(run(1, { state: "STOPPED", outcome: null, message: "OPEN_INCIDENT" }))).toBe("Open failover incident");
  expect(runOutcomeWord(run(3))).toBe(runOutcomeWord(run(4)));
  fireEvent.click(screen.getByRole("button", { name: "Show pre-check runs (1)" }));
  expect(document.querySelectorAll("[data-history-run]")).toHaveLength(2);
  expect(screen.getByText("Pre-check run")).toBeInTheDocument();
});

it("Open run reads that run's detail and shows it under its row, without offering to act on it", async () => {
  api.detail.mockResolvedValue({ ...run(1, { state: "STOPPED", outcome: "STOPPED", mutationPossible: true, incidentRef: "incident-opaque", message: "POSTCHECK_FAILED",
    resume: { eligible: true, refusal: null, canResume: true, businessHoursInside: false, businessHours: "08:00-20:00" } }), checks: [] });
  render(<FailoverHistory runs={[run(1), run(2)]} unit={unit} />);
  fireEvent.click(within(document.querySelector("[data-history-run='run-1']") as HTMLElement).getByRole("button", { name: "Open run" }));
  await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent("Stopped after the switch - action needed"));
  expect(api.detail).toHaveBeenCalledWith("run-1", "check_point");
  expect(screen.queryByRole("button", { name: "Resume return step" })).toBeNull();
});

const rowText = (n: number) => (document.querySelector(`[data-history-run='run-${n}']`) as HTMLElement).textContent ?? "";
const stopped = (n: number, over: Partial<CpFailoverRun> = {}) => run(n, { state: "STOPPED", outcome: null, message: "POSTCHECK_FAILED", ...over });

it("prints on every stopped failover row whether anything may have been sent", () => {
  render(<FailoverHistory runs={[stopped(1, { mutationPossible: false }), stopped(2, { mutationPossible: true }), stopped(3, { mutationPossible: null }), stopped(4)]} unit={unit} />);
  const marks = (n: number) => document.querySelector(`[data-history-run='run-${n}'] [data-run-stop-severity]`);
  expect(marks(1)).toHaveTextContent(/^nothing sent$/);
  expect(marks(1)).toHaveAttribute("data-run-stop-severity", "nothing-sent");
  expect(marks(2)).toHaveTextContent(/^action needed$/);
  expect(marks(2)).toHaveAttribute("data-run-stop-severity", "action-needed");
  expect(marks(3)).toHaveTextContent(/^action needed - not known whether anything was sent$/);
  expect(marks(4)).toHaveTextContent(/^action needed - not known whether anything was sent$/);
});

it("prints nothing extra on done, running and pre-check rows", () => {
  render(<FailoverHistory runs={[run(1, { mutationPossible: false }), run(2, { state: "FAILING_OVER", step: "FAILING_OVER", outcome: null, mutationPossible: true }),
    run(3, { kind: "READINESS", state: "STOPPED", outcome: null, message: "POSTCHECK_FAILED", mutationPossible: true })]} unit={unit} />);
  fireEvent.click(screen.getByRole("button", { name: "Show pre-check runs (1)" }));
  expect(document.querySelectorAll("[data-history-run]")).toHaveLength(3);
  expect(document.querySelectorAll("[data-run-stop-severity]")).toHaveLength(0);
  for (const n of [1, 2, 3]) expect(rowText(n)).not.toMatch(/nothing sent|action needed/);
});

it("says so when there is no earlier run", () => {
  render(<FailoverHistory runs={[]} unit={unit} />);
  expect(screen.getByText("No earlier failover runs of this unit.")).toBeInTheDocument();
});

it("says that pre-check runs are hidden when they are the only runs, and stops saying it once they are shown", () => {
  render(<FailoverHistory runs={[run(1, { kind: "READINESS" }), run(2, { kind: "READINESS" })]} unit={unit} />);
  expect(screen.getByText("No failover runs of this unit. 2 pre-check runs are hidden - show them with the button below.")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Show pre-check runs (2)" }));
  expect(document.querySelector("[data-history-empty]")).toBeNull();
  expect(document.querySelectorAll("[data-history-run]")).toHaveLength(2);
});

it("uses the singular for one hidden pre-check run", () => {
  render(<FailoverHistory runs={[run(1, { kind: "READINESS" })]} unit={unit} />);
  expect(screen.getByText("No failover runs of this unit. 1 pre-check run is hidden - show them with the button below.")).toBeInTheDocument();
});

const filterButtons = () => Array.from(document.querySelectorAll("[data-outcome-filter]")).map(e => e.textContent);
const listedRuns = () => Array.from(document.querySelectorAll("[data-history-run]")).map(e => e.getAttribute("data-history-run"));
const countLine = () => document.querySelector("[data-history-count]")?.textContent;
const mixed = () => [run(1), run(2, { outcome: "FAILED", state: "STOPPED" }), run(3, { outcome: "NOT_READY", state: "STOPPED" }),
  run(4, { state: "STOPPED", outcome: null, message: "OPEN_INCIDENT" }), run(5, { outcome: "UNKNOWN", state: "STOPPED" }), run(6, { outcome: "ODD_NEW_CODE", state: "STOPPED" }), run(7)];

it("builds the outcome filter from the words each run is shown with, with counts, UNKNOWN and the unrecognised value last", () => {
  render(<FailoverHistory runs={mixed()} unit={unit} />);
  expect(filterButtons()).toEqual(["Completed (2)", "Failed (1)", "Not ready (1)", "Open failover incident (1)", "UNKNOWN (1)", `${UNRECOGNISED_OUTCOME} (1)`]);
  expect(screen.getByRole("button", { name: "All outcomes (7)" })).toHaveAttribute("aria-pressed", "true");
  expect(countLine()).toBe("Showing 7 of 7 runs");
});

it.each([
  ["Completed", ["run-1", "run-7"]], ["Failed", ["run-2"]], ["Not ready", ["run-3"]], ["Open failover incident", ["run-4"]],
  ["UNKNOWN", ["run-5"]], [UNRECOGNISED_OUTCOME, ["run-6"]],
])("filters the history to outcome %s and says what it counts", (value, ids) => {
  render(<FailoverHistory runs={mixed()} unit={unit} />);
  fireEvent.click(document.querySelector(`[data-outcome-filter="${value}"]`) as HTMLElement);
  expect(listedRuns()).toEqual(ids);
  expect(countLine()).toBe(`Showing ${ids.length} of ${ids.length} runs with outcome ${value} (7 listed in all)`);
  fireEvent.click(screen.getByRole("button", { name: "All outcomes (7)" }));
  expect(listedRuns()).toHaveLength(7);
});

it("keeps an unknown or unreadable outcome apart from Completed and Failed", () => {
  expect(runOutcomeFilterValue(run(1, { outcome: "UNKNOWN", state: "STOPPED" }))).toBe("UNKNOWN");
  expect(runOutcomeFilterValue(run(1, { outcome: null, state: "STOPPED", message: null }))).not.toBe("Completed");
  expect(runOutcomeFilterValue(run(1, { outcome: "ODD_NEW_CODE", state: "STOPPED" }))).toBe(UNRECOGNISED_OUTCOME);
  expect(runOutcomeFilterValue(run(1))).toBe("Completed");
  expect(runOutcomeFilterValue(run(1, { outcome: "FAILED", state: "STOPPED" }))).toBe("Failed");
});

const wordy = () => [run(1, { outcome: "FAILED_PRECHECK", state: "STOPPED", message: "ANSWERED_BY_SECONDARY" }),
  run(2, { outcome: "OUTCOME_UNKNOWN", state: "STOPPED", message: "SENT_NOT_CONFIRMED" }), run(3, { outcome: "ODD_NEW_CODE", state: "STOPPED" }), run(4)];

it("words a run that stopped at the pre-checks and a run with an unknown outcome in the row, never as a raw code", () => {
  render(<FailoverHistory runs={wordy()} unit={unit} />);
  expect(rowText(1)).toContain("Stopped at the pre-checks");
  expect(rowText(1)).not.toContain("FAILED_PRECHECK");
  expect(rowText(2)).toContain("Outcome UNKNOWN");
  expect(rowText(2)).not.toContain("OUTCOME_UNKNOWN");
  expect(runOutcomeWord(run(1, { outcome: "FAILED_PRECHECK" }))).toBe("Stopped at the pre-checks");
  expect(runOutcomeWord(run(1, { outcome: "OUTCOME_UNKNOWN" }))).toBe("Outcome UNKNOWN");
  expect(runOutcomeWord(run(1, { outcome: "FAILED" }))).toBe("Failed");
});

it("files those runs under their own filter chips; only a truly unknown word is Outcome not recognised", () => {
  render(<FailoverHistory runs={wordy()} unit={unit} />);
  expect(filterButtons()).toEqual(["Completed (1)", "Stopped at the pre-checks (1)", "Outcome UNKNOWN (1)", `${UNRECOGNISED_OUTCOME} (1)`]);
  expect(runOutcomeFilterValue(run(1, { outcome: "FAILED_PRECHECK" }))).toBe("Stopped at the pre-checks");
  expect(runOutcomeFilterValue(run(1, { outcome: "OUTCOME_UNKNOWN" }))).toBe("Outcome UNKNOWN");
  expect(runOutcomeFilterValue(run(1, { outcome: "ODD_NEW_CODE" }))).toBe(UNRECOGNISED_OUTCOME);
  fireEvent.click(document.querySelector("[data-outcome-filter='Stopped at the pre-checks']") as HTMLElement);
  expect(listedRuns()).toEqual(["run-1"]);
  fireEvent.click(document.querySelector(`[data-outcome-filter="${UNRECOGNISED_OUTCOME}"]`) as HTMLElement);
  expect(listedRuns()).toEqual(["run-3"]);
});

it("writes those outcomes and the FortiGate stop code as words in the CSV", () => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date("2026-12-05T10:30:00Z"));
  try {
    render(<FailoverHistory runs={wordy()} unit={unit} />);
    fireEvent.click(screen.getByRole("button", { name: "Export failover history as CSV" }));
    const body = (csv.download.mock.calls[0] as [string, string])[1];
    expect(body).toContain("Stopped at the pre-checks");
    expect(body).toContain("Outcome UNKNOWN");
    expect(body).not.toMatch(/FAILED_PRECHECK|OUTCOME_UNKNOWN|ANSWERED_BY_SECONDARY/);
    expect(body).toContain("The unit answering on the cluster address is the secondary");
  } finally { vi.useRealTimers(); }
});

it("prints '+N more' past the cap and counts the filtered list, with Show all", () => {
  const runs = [...Array.from({ length: 12 }, (_, i) => run(i + 1)), run(20, { outcome: "FAILED", state: "STOPPED" })];
  render(<FailoverHistory runs={runs} unit={unit} />);
  expect(countLine()).toBe("Showing 10 of 13 runs · +3 more");
  fireEvent.click(document.querySelector("[data-outcome-filter='Completed']") as HTMLElement);
  expect(countLine()).toBe("Showing 10 of 12 runs with outcome Completed (13 listed in all) · +2 more");
  fireEvent.click(screen.getByRole("button", { name: "Show all (12)" }));
  expect(countLine()).toBe("Showing 12 of 12 runs with outcome Completed (13 listed in all)");
});

it("counts the pre-check runs only when the toggle shows them, and a filter that no longer applies reads as All", () => {
  const runs = [run(1), run(2, { kind: "READINESS", outcome: "NOT_READY", state: "DONE" })];
  render(<FailoverHistory runs={runs} unit={unit} />);
  expect(countLine()).toBe("Showing 1 of 1 runs");
  fireEvent.click(screen.getByRole("button", { name: "Show pre-check runs (1)" }));
  expect(countLine()).toBe("Showing 2 of 2 runs");
  fireEvent.click(document.querySelector("[data-outcome-filter='Not ready']") as HTMLElement);
  expect(listedRuns()).toEqual(["run-2"]);
  fireEvent.click(screen.getByRole("button", { name: "Hide pre-check runs" }));
  expect(listedRuns()).toEqual(["run-1"]);
  expect(screen.getByRole("button", { name: "All outcomes (1)" })).toHaveAttribute("aria-pressed", "true");
});

it("offers Export CSV only when the unit has runs", () => {
  const { unmount } = render(<FailoverHistory runs={[]} unit={unit} />);
  expect(screen.queryByRole("button", { name: "Export failover history as CSV" })).toBeNull();
  unmount();
  render(<FailoverHistory runs={[run(1)]} unit={unit} />);
  expect(screen.getByRole("button", { name: "Export failover history as CSV" })).toHaveTextContent("Export CSV");
});

it("Export CSV downloads every run once, past the ten-row page and the pre-check toggle, and changes nothing on screen", () => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date("2026-12-05T10:30:00Z"));
  try {
    const runs = [...Array.from({ length: 11 }, (_, i) => run(i + 1)), run(12, { kind: "READINESS" })];
    render(<FailoverHistory runs={runs} unit={unit} />);
    const before = document.body.innerHTML;
    expect(document.querySelectorAll("[data-history-run]")).toHaveLength(10);
    fireEvent.click(screen.getByRole("button", { name: "Export failover history as CSV" }));
    expect(csv.download).toHaveBeenCalledTimes(1);
    const [fileName, body] = csv.download.mock.calls[0] as [string, string];
    expect(fileName).toBe("failover-history-check_point-CLS-ROMEO-01-2026-12-05.csv");
    const lines = body.trimEnd().split("\r\n");
    expect(lines).toHaveLength(13);
    expect(lines.filter(line => line.includes(",Pre-check,"))).toHaveLength(1);
    expect(lines[1]).toContain("2026-12-05T10:30:00.000Z");
    expect(document.body.innerHTML).toBe(before);
    expect(document.querySelectorAll("[data-history-run]")).toHaveLength(10);
    expect(screen.getByRole("button", { name: "Show pre-check runs (1)" })).toHaveAttribute("aria-pressed", "false");
    expect(api.detail).not.toHaveBeenCalled();
  } finally { vi.useRealTimers(); }
});

const WORDED = ["ADMISSION_UNAVAILABLE", "PRECHECK_UNAVAILABLE", "PRE_CONTACT_RECORD_FAILED", "PRE_CONTACT_UNCERTAIN", "ATTEMPT_RECORD_FAILED", "ENDPOINT_MISSING",
  "IDENTITY_NOT_VERIFIED", "COMMAND_GATE_MISMATCH", "AUTH_UNAVAILABLE", "FLEET_MUTATION_ACTIVE", "UNRESOLVED_DISPATCH"];

it.each(WORDED)("a run stopped by %s (outcome and message are the code) reads in words and is not filed under the unrecognised outcome", code => {
  const stopped = run(1, { state: "STOPPED", outcome: code, message: code });
  const word = runOutcomeWord(stopped);
  expect(word).not.toBe(code);
  expect(runOutcomeFilterValue(stopped)).toBe(word);
  expect(runOutcomeFilterValue(stopped)).not.toBe(UNRECOGNISED_OUTCOME);
  // Message only (no outcome recorded) reads the same.
  expect(runOutcomeWord(run(2, { state: "STOPPED", outcome: null, message: code }))).toBe(word);
});

it("a stop code with no words still lands in the unrecognised outcome bucket, beside a worded one in its own chip", () => {
  const runs = [run(1, { state: "STOPPED", outcome: "ENDPOINT_MISSING", message: "ENDPOINT_MISSING" }), run(2, { state: "STOPPED", outcome: "ODD_NEW_CODE", message: "ODD_NEW_CODE" })];
  expect(runOutcomeFilterValue(runs[1])).toBe(UNRECOGNISED_OUTCOME);
  render(<FailoverHistory runs={runs} unit={unit} />);
  const chips = filterButtons();
  expect(chips).toContain(`${UNRECOGNISED_OUTCOME} (1)`);
  expect(chips.filter(c => c?.startsWith("A member has no management endpoint"))).toHaveLength(1);
  expect(chips).not.toContain("ENDPOINT_MISSING (1)");
});

it("the History CSV row of a worded stop carries the words in the Outcome and Stop reason columns", () => {
  render(<FailoverHistory runs={[run(1, { state: "STOPPED", outcome: "UNRESOLVED_DISPATCH", message: "UNRESOLVED_DISPATCH", mutationPossible: null })]} unit={unit} />);
  fireEvent.click(screen.getByRole("button", { name: "Export failover history as CSV" }));
  expect(csv.download).toHaveBeenCalledTimes(1);
  const text = (csv.download.mock.calls[0] as [string, string])[1];
  expect(text).toContain("outcome is not resolved");
  expect(text).not.toContain("UNRECOGNISED");
});

it("each row says when the run ended and how long it took, or why not", () => {
  render(<FailoverHistory runs={[run(1, { startedAt: "2026-12-01T10:00:00Z", finishedAt: "2026-12-01T10:01:35Z", durationSeconds: 95 }),
    run(2, { state: "FAILING_OVER", step: "FAILING_OVER", startedAt: "2026-12-01T10:00:00Z", finishedAt: null, durationSeconds: null }),
    run(3, { state: "STOPPED", startedAt: null, finishedAt: null })]} unit={unit} />);
  const text = (id: string) => (document.querySelector(`[data-history-run='${id}'] [data-history-run-times]`) as HTMLElement).textContent;
  expect(text("run-1")).toMatch(/^ended .* · took 1 min 35 s$/);
  expect(text("run-2")).toBe("ended not ended yet · took not ended yet");
  expect(text("run-3")).toBe("ended not recorded · took not recorded");
});

it.each(["fortinet", "palo_alto"] as const)("a %s run row carries the same times", vendor => {
  render(<FailoverHistory runs={[run(1, { startedAt: "2026-12-01T10:00:00Z", finishedAt: "2026-12-01T10:00:07Z", durationSeconds: 7 })]} unit={{ ...unit, vendor } as CpFailoverUnit} />);
  expect((document.querySelector("[data-history-run-times]") as HTMLElement).textContent).toMatch(/· took 7 s$/);
});
