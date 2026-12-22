import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { CLEANUP_ROWS_SHOWN, PolicyCleanupRunsPanel } from "../src/product-modules/policy/PolicyCleanupRunsPanel";

const RUN = "aaaaaaaa-2222-4333-8444-555555555555";
const header = { runId: RUN, flow: "UNUSED", runState: "OPEN", thresholdDays: 90, waitDays: 7, createdAt: "2026-12-01T10:00:00Z", createdBy: "USR-1" };
const defaults = { unusedThresholdDays: 180, minimumUnusedDays: 90, waitDays: 7, disabledCleanupEnabled: false, disabledCleanupDays: 90 };
const statement = "Overwatch has not changed any firewall or management server.";
const candidate = (n: number, extra: object = {}) => ({ ruleId: `r${n}`, number: n, ruleName: `RULE-TANGO-${n}`, options: ["DISABLE_RULE", "DELETE_RULE", "KEEP_WITH_REASON"],
  defaultOption: "DISABLE_RULE", preselected: true, warnings: [], hits: 0, lastHit: null, observedDays: 120, logWord: "LOGS_UNKNOWN", ...extra });
const detail = (extra: object) => ({ ...header, phase: "SELECTION", stageCount: 2, flowEnabled: true, statement, steps: [], ...extra });

function mount(run: object, may = true) {
  const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
    const list = { cleanupRuns: [header], cleanupRunDefaults: defaults, cleanupRunsNote: "All stored cleanup runs of this policy.", may_write: may, may_approve: may };
    const body = String(url).endsWith("/cleanup-runs") && (init?.method ?? "GET") === "GET" ? list : { cleanupRun: run, may_write: may, may_approve: may };
    return new Response(JSON.stringify(body), { status: 200 });
  });
  vi.stubGlobal("fetch", fetchMock);
  render(<ThemeProvider theme={m3Theme}><PolicyCleanupRunsPanel policyId="p1" /></ThemeProvider>);
  return fetchMock;
}
const open = async () => fireEvent.click(await screen.findByRole("button", { name: "Open" }));
const sent = (fetchMock: ReturnType<typeof mount>, suffix: string) => {
  const call = fetchMock.mock.calls.find(([url]) => String(url).endsWith(suffix));
  return call ? JSON.parse(String((call[1] as RequestInit).body)) : null;
};
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

it("approves only the selected rules; a rule seen in logs is warned about and not pre-selected", async () => {
  const fetchMock = mount(detail({ candidates: [candidate(1), candidate(2, { preselected: false, warnings: ["SEEN_IN_LOGS"] })], candidatesTotal: 2,
    excluded: { TIMED_RULE: 1, UNDER_OBSERVATION: 3 } }));
  await open();
  expect(await screen.findByText(/Seen in traffic logs/)).toBeInTheDocument();
  expect(screen.getByText(/1 timed rules · 3 still under observation/)).toBeInTheDocument();
  expect(screen.getByText(statement)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Approve stage 1 (1 rules)" }));
  await waitFor(() => expect(sent(fetchMock, "/approve-stage")).toEqual({ stage: 1, selections: [{ ruleId: "r1", option: "DISABLE_RULE" }] }));
});

it("caps the list and counts the rest", async () => {
  mount(detail({ candidates: Array.from({ length: CLEANUP_ROWS_SHOWN }, (_, i) => candidate(i + 1)), candidatesTotal: CLEANUP_ROWS_SHOWN + 5 }));
  await open();
  expect(await screen.findByText(/\+5 more eligible rules are not listed/)).toBeInTheDocument();
});

it("leaves a held rule out until it is overridden with a reason", async () => {
  const gate = [
    { itemId: "i1", number: 1, ruleName: "RULE-TANGO-1", result: "PASS", reason: null, note: null, earliestNextStage: "2026-12-10T00:00:00Z", overridable: true, hits: 0, lastHit: null },
    { itemId: "i2", number: 2, ruleName: "RULE-TANGO-2", result: "UNKNOWN", reason: "NO_COUNTER", note: null, earliestNextStage: null, overridable: true, hits: null, lastHit: null },
  ];
  const fetchMock = mount(detail({ runState: "STAGE_APPROVED", phase: "GATE_READY", gate }));
  await open();
  expect(await screen.findByText("UNKNOWN: no counter")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("checkbox", { name: "Override rule 2" }));
  const approve = screen.getByRole("button", { name: "Approve stage 2: delete 2 rules" });
  expect(approve).toBeDisabled();
  fireEvent.change(screen.getByLabelText("Override reason for rule 2"), { target: { value: "checked with the rule owner" } });
  fireEvent.click(approve);
  await waitFor(() => expect(sent(fetchMock, "/approve-stage")).toEqual({ stage: 2, overrides: [{ itemId: "i2", reason: "checked with the rule owner" }], excludeItemIds: [] }));
});

it("is read-only for a session that may not write", async () => {
  mount(detail({ candidates: [candidate(1)], candidatesTotal: 1 }), false);
  await open();
  expect(await screen.findByText(/RULE-TANGO-1/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /Approve stage|Start run|Cancel run|Generate/ })).toBeNull();
});
