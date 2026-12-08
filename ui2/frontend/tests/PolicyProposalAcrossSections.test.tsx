import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyProposalPanel } from "../src/product-modules/policy/PolicyProposalPanel";
import { loadChangeList } from "../src/product-modules/policy/policyInsightActions";
import { ACROSS_LABEL, ACROSS_NOTE, ACROSS_NOT_OFFERED, CROSSING_HEADING, crossingStepCount, proposalChangeItems, refusalItems, refusalWords, resultWord, stepSentence } from "../src/product-modules/policy/policyProposalModel";
import { getPolicyProposal } from "../src/modules/policy/api";
import type { PolicyProposalResponse } from "../src/auth/adminApi";

const ref = (id: string, number: number, name: string) => ({ ruleId: id, ruleName: name, ruleNumber: number });
const base: PolicyProposalResponse = { vendor: "CP", supported: true, acrossSections: false, days: 90, collectedAt: "2026-11-23T08:00:00Z", complete: true, packageVerdict: "NO_MOVES",
  label: null, accepted: 0, refused: { CROSSES_SECTION: 2 }, inspectionChanges: 0, budgetStopped: false, emptyReason: null, maxSubjects: 25, candidatesTotal: 2, tried: 2, notTried: 0,
  truncated: false, notTriedNote: null, steps: [
    { subject: ref("r2", 2, "RULE-ALPHA-02"), above: ref("r1", 1, "RULE-ALPHA-01"), result: "CROSSES_SECTION", accepted: false, equivalence: null, crossedRules: 0, inspectionChanges: false },
    { subject: ref("r4", 4, "RULE-ALPHA-04"), above: ref("r3", 3, "RULE-ALPHA-03"), result: "CROSSES_SECTION", accepted: false, equivalence: null, crossedRules: 0, inspectionChanges: false }],
  order: [], caveat: "Moves are stacked in the order shown.", insightCaveats: ["INSTALL_STATE_NOT_VERIFIED"] };
const across: PolicyProposalResponse = { ...base, acrossSections: true, packageVerdict: "EQUIVALENT", label: "no behaviour change", accepted: 1, refused: { CROSSES_SECTION: 1 },
  steps: [{ subject: ref("r2", 2, "RULE-ALPHA-02"), above: ref("r1", 1, "RULE-ALPHA-01"), result: "SAFE", accepted: true, equivalence: "EQUIVALENT", crossedRules: 0, inspectionChanges: false,
    crossesSection: true, leavesSection: { sectionId: "s2", sectionName: "OBJ-SECTION-BRAVO" }, entersSection: { sectionId: "s1", sectionName: "OBJ-SECTION-ALPHA" } },
  base.steps![1]],
  order: [{ sectionId: "s1", offset: 0, totalRules: 1, before: ["r1"], after: ["r2", "r1"], moreRules: 0 }, { sectionId: "s2", offset: 0, totalRules: 2, before: ["r2", "r3"], after: ["r3"], moreRules: 0 }] };

/** Answers the request by its acrossSections parameter, as the route does. */
function mount(plain: unknown, crossing: unknown) {
  const fetchMock = vi.fn(async (url: unknown) => new Response(JSON.stringify(String(url).includes("acrossSections=true") ? crossing : plain), { status: 200 }));
  vi.stubGlobal("fetch", fetchMock);
  render(<ThemeProvider theme={m3Theme}><PolicyProposalPanel policy="p1" /></ThemeProvider>);
  return fetchMock;
}
const open = () => { fireEvent.click(screen.getByRole("button", { name: "Reorder proposal" })); fireEvent.click(screen.getByRole("button", { name: "Show reorder proposal" })); };
const urls = (m: ReturnType<typeof vi.fn>) => m.mock.calls.map(c => String((c as unknown[])[0]));
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); window.localStorage.clear(); });

it("the checkbox is off by default, the first request is the default mode and the note is shown", async () => {
  const fetchMock = mount(base, across); open();
  const box = await screen.findByRole("checkbox", { name: ACROSS_LABEL });
  expect(box).not.toBeChecked();
  expect(screen.getByText(ACROSS_NOTE)).toBeInTheDocument();
  expect(urls(fetchMock)).toEqual(["/api/v2/policy/policies/p1/proposal?days=90"]);
  expect(document.querySelector("[data-proposal-crossing]")).toBeNull();
  expect(screen.getByText(/2 moves refused: would leave its section/)).toBeInTheDocument();
});
it("checking it refetches with acrossSections=true, labels the crossing step, says so in the heading and counts what stayed refused", async () => {
  const fetchMock = mount(base, across); open();
  fireEvent.click(await screen.findByRole("checkbox", { name: ACROSS_LABEL }));
  await waitFor(() => expect(document.querySelector("[data-proposal-crossing]")).toHaveTextContent(CROSSING_HEADING));
  expect(urls(fetchMock)).toEqual(["/api/v2/policy/policies/p1/proposal?days=90", "/api/v2/policy/policies/p1/proposal?days=90&acrossSections=true"]);
  expect(screen.getByRole("checkbox", { name: ACROSS_LABEL })).toBeChecked();
  expect(document.querySelector("[data-step='1']")).toHaveTextContent("(leaves section OBJ-SECTION-BRAVO)");
  expect(document.querySelector("[data-step='1']")?.getAttribute("data-crosses-section")).toBe("true");
  expect(document.querySelector("[data-step='2']")?.getAttribute("data-crosses-section")).toBeNull();
  expect(document.querySelector("[data-proposal-mode]")).not.toBeNull();
  // The count that remained refused in this mode, with the words of this mode.
  expect(screen.getByText(/1 move refused: would leave its layer \(not offered even when sections may be crossed\)/)).toBeInTheDocument();
  expect(screen.queryByText(/2 moves refused/)).toBeNull();
  // Unchecking goes back to the default mode and its answer.
  fireEvent.click(screen.getByRole("checkbox", { name: ACROSS_LABEL }));
  await waitFor(() => expect(screen.getByText(/2 moves refused: would leave its section/)).toBeInTheDocument());
  expect(urls(fetchMock)[2]).toBe("/api/v2/policy/policies/p1/proposal?days=90");
  expect(document.querySelector("[data-proposal-crossing]")).toBeNull();
});
it("the heading appears only when an accepted step really leaves a section", async () => {
  mount(base, { ...across, steps: [{ ...across.steps![0], crossesSection: undefined, leavesSection: undefined, entersSection: undefined }, across.steps![1]] }); open();
  fireEvent.click(await screen.findByRole("checkbox", { name: ACROSS_LABEL }));
  await waitFor(() => expect(document.querySelector("[data-proposal-mode]")).not.toBeNull());
  expect(document.querySelector("[data-proposal-crossing]")).toBeNull();
});
it("a Palo Alto package gets no checkbox and one sentence saying why", async () => {
  mount({ ...base, vendor: "PAN" }, across); open();
  expect(await screen.findByText(ACROSS_NOT_OFFERED)).toBeInTheDocument();
  expect(screen.queryByRole("checkbox")).toBeNull();
});
it("an unsupported package gets no checkbox and no across sentence", async () => {
  mount({ vendor: "ASA", supported: false }, across); open();
  await screen.findByText(/not evaluated in this phase/);
  expect(screen.queryByRole("checkbox")).toBeNull();
  expect(screen.queryByText(ACROSS_NOT_OFFERED)).toBeNull();
});
it("a masked caller sees the masked section title and nothing else of it", async () => {
  mount(base, across); open();
  fireEvent.click(await screen.findByRole("checkbox", { name: ACROSS_LABEL }));
  await screen.findByText(/leaves section OBJ-SECTION-BRAVO/);
  expect(document.body.textContent).not.toMatch(/SEC-ALPHA|SEC-BRAVO/);
});
it("adding the crossing proposal to the change list keeps the section the step leaves", async () => {
  mount(base, across); open();
  fireEvent.click(await screen.findByRole("checkbox", { name: ACROSS_LABEL }));
  fireEvent.click(await screen.findByRole("button", { name: "Add the proposal to the change list" }));
  await waitFor(() => expect(loadChangeList("p1", false)).toHaveLength(1));
  expect(loadChangeList("p1", false)[0].plan).toBe("Move rule 2 RULE-ALPHA-02 above rule 1 RULE-ALPHA-01 (leaves section OBJ-SECTION-BRAVO)");
});

it("model: a default answer reads as before, a crossing step says it leaves its section", () => {
  expect(crossingStepCount(base)).toBe(0);
  expect(crossingStepCount(across)).toBe(1);
  expect(stepSentence(base.steps![0])).toBe("Move rule 2 RULE-ALPHA-02 above rule 1 RULE-ALPHA-01");
  expect(stepSentence({ ...across.steps![0], leavesSection: null })).toMatch(/\(leaves section UNKNOWN\)$/);
  expect(proposalChangeItems(across, null)[0].plan).toMatch(/leaves section OBJ-SECTION-BRAVO/);
  expect(refusalWords("CP")).toBe(refusalWords("CP", false));
  expect(refusalWords("CP", true).CROSSES_SECTION).toMatch(/layer.*even when sections may be crossed/);
  expect(refusalWords("PAN", true).CROSSES_SECTION).toMatch(/phase.*device group.*not offered even when sections may be crossed/);
  expect(resultWord("CROSSES_SECTION", "PAN", true)).toMatch(/not offered even when sections may be crossed/);
  expect(refusalItems({ CROSSES_SECTION: 1 }, "CP", true)[0].text).toMatch(/layer/);
  expect(refusalItems({ CROSSES_SECTION: 1 }, "CP")[0].text).toBe("would leave its section");
});
it("api: no parameter in the default mode, acrossSections=true only on request", async () => {
  const fetchMock = vi.fn(async () => new Response(JSON.stringify(base), { status: 200 }));
  vi.stubGlobal("fetch", fetchMock);
  await getPolicyProposal("p1", 30);
  await getPolicyProposal("p1", 30, false);
  await getPolicyProposal("p1", 30, true);
  expect(urls(fetchMock)).toEqual(["/api/v2/policy/policies/p1/proposal?days=30", "/api/v2/policy/policies/p1/proposal?days=30", "/api/v2/policy/policies/p1/proposal?days=30&acrossSections=true"]);
});
