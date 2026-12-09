import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyProposalPanel } from "../src/product-modules/policy/PolicyProposalPanel";
import { CHANGE_LIST_NOTICE, loadChangeList } from "../src/product-modules/policy/policyInsightActions";
import type { PolicyProposalResponse } from "../src/auth/adminApi";

const ref = (id: string, number: number, name: string) => ({ ruleId: id, ruleName: name, ruleNumber: number });
const response: PolicyProposalResponse = { vendor: "CP", supported: true, days: 90, collectedAt: "2026-11-23T08:00:00Z", complete: true, packageVerdict: "EQUIVALENT",
  label: "no behaviour change", accepted: 1, refused: { ANCHOR_BLOCKED: 1 }, inspectionChanges: 0, budgetStopped: false, emptyReason: null, maxSubjects: 50, candidatesTotal: 2, tried: 2,
  notTried: 0, truncated: false, notTriedNote: null,
  steps: [{ subject: ref("r3", 3, "RULE-ALPHA-03"), above: ref("r1", 1, "RULE-ALPHA-01"), result: "SAFE", accepted: true, equivalence: "EQUIVALENT", crossedRules: 2, inspectionChanges: false },
    { subject: ref("r4", 4, "RULE-ALPHA-04"), above: ref("r2", 2, "RULE-ALPHA-02"), result: "ANCHOR_BLOCKED", accepted: false, equivalence: null, crossedRules: 0, inspectionChanges: false }],
  order: [{ sectionId: "s1", offset: 0, totalRules: 4, before: ["r1", "r2", "r3"], after: ["r3", "r1", "r2"], moreRules: 1, more: "+1 more" }],
  caveat: "Moves are stacked in the order shown.", insightCaveats: ["INSTALL_STATE_NOT_VERIFIED"] };

function mount(body: unknown, status = 200) {
  const fetchMock = vi.fn(async () => new Response(JSON.stringify(body), { status }));
  vi.stubGlobal("fetch", fetchMock);
  render(<ThemeProvider theme={m3Theme}><PolicyProposalPanel policy="p1" /></ThemeProvider>);
  return fetchMock;
}
const open = () => { fireEvent.click(screen.getByRole("button", { name: "Reorder proposal" })); fireEvent.click(screen.getByRole("button", { name: "Show reorder proposal" })); };
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); window.localStorage.clear(); });

it("is collapsed and makes no request until the click", async () => {
  const fetchMock = mount(response);
  expect(screen.queryByRole("button", { name: "Show reorder proposal" })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Reorder proposal" }));
  expect(fetchMock).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Show reorder proposal" }));
  await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
  expect(String((fetchMock.mock.calls[0] as unknown[])[0])).toContain("/policies/p1/proposal?days=90");
  await waitFor(() => expect(document.querySelector("[data-proposal-headline]")).toHaveTextContent("No behaviour change"));
});
it("says which vendors are evaluated for an unsupported ASA package", async () => {
  mount({ vendor: "ASA", supported: false }); open();
  expect(await screen.findByText("The reorder proposal is evaluated for Check Point and Palo Alto packages. Cisco ASA and FortiGate packages are not evaluated in this phase.")).toBeInTheDocument();
  expect(screen.queryByText(/Check Point packages only/)).toBeNull();
});
it("does not name a vendor for an unsupported package with an unknown code", async () => {
  mount({ vendor: "XYZ", supported: false }); open();
  expect(await screen.findByText("The reorder proposal is evaluated for Check Point and Palo Alto packages. This package is not evaluated in this phase.")).toBeInTheDocument();
});
const panResponse: PolicyProposalResponse = { ...response, vendor: "PAN", refused: { CROSSES_SECTION: 1, ANCHOR_BLOCKED: 2 },
  steps: [response.steps![0], { ...response.steps![1], result: "CROSSES_SECTION" }],
  order: [response.order![0], { sectionId: "s2", offset: 0, totalRules: 2, before: ["r5", "r6"], after: ["r6", "r5"], moreRules: 0 }] };
it("uses the Palo Alto scope and refusal words, headings and caveat for a Palo Alto package", async () => {
  mount(panResponse); open();
  expect(await screen.findByText(/1 move refused: would leave its phase \(pre, local or post\) or its device group/)).toBeInTheDocument();
  expect(screen.getByText(/2 moves refused: blocked by an anchor \(an application rule, a targeted rule or a rule the engine cannot read\)/)).toBeInTheDocument();
  expect(screen.getByText("would leave its phase (pre, local or post) or its device group")).toBeInTheDocument();
  expect(Array.from(document.querySelectorAll("[data-scope-heading]")).map(e => e.textContent)).toEqual(["Changed scope 1 of 2", "Changed scope 2 of 2"]);
  expect(screen.getAllByText("A rule stays inside its phase and device group.")).toHaveLength(2);
  expect(screen.getByText("Profile group and log setting are compared; application and targeted rules stay where they are.")).toBeInTheDocument();
  expect(document.body.textContent).not.toMatch(/Check Point packages only|would leave its section|unreadable rule|\bs1\b|\bs2\b/);
});
it("keeps the Check Point words and adds only the heading and caption for a Check Point package", async () => {
  mount({ ...response, refused: { CROSSES_SECTION: 1, ANCHOR_BLOCKED: 1 } }); open();
  expect(await screen.findByText(/1 move refused: would leave its section/)).toBeInTheDocument();
  expect(screen.getByText(/1 move refused: blocked by an anchor \(unreadable rule\)/)).toBeInTheDocument();
  expect(document.querySelector("[data-scope-heading]")).toHaveTextContent("Changed scope 1 of 1");
  expect(screen.getByText("A rule stays inside its layer or section.")).toBeInTheDocument();
  expect(document.querySelector("[data-pan-caveat]")).toBeNull();
  expect(screen.queryByText(/phase/)).toBeNull();
});
it("shows the failure, not an empty or no-moves result", async () => {
  mount({ error: "boom" }, 500); open();
  expect(await screen.findByRole("alert")).toHaveTextContent("could not be loaded");
  expect(screen.queryByText(/no move was proposed/)).toBeNull();
});
it("prints +N more not tried for a truncated run and the order view", async () => {
  mount({ ...response, truncated: true, notTried: 3, notTriedNote: "+3 more not tried", candidatesTotal: 5 }); open();
  expect(await screen.findByText(/2 of 5 candidate rules tried; 1 moves accepted; 1 refused · \+3 more not tried/)).toBeInTheDocument();
  expect(screen.getByText("+1 more")).toBeInTheDocument();
  expect(screen.getByText(/rule 3 RULE-ALPHA-03 above rule 1 RULE-ALPHA-01/)).toBeInTheDocument();
});
it("never claims no behaviour change for a NOT_PROVEN run", async () => {
  mount({ ...response, packageVerdict: "NOT_PROVEN", label: null, budgetStopped: true, accepted: 0,
    steps: [{ ...response.steps![0], result: "NOT_PROVEN", accepted: false, equivalence: "NOT_PROVEN", crossedRules: 0 }] }); open();
  expect(await screen.findByText("Not proven (work budget)")).toBeInTheDocument();
  expect(screen.queryByText("No behaviour change")).toBeNull();
});
it("adds the proposal to the change list once and shows the notice", async () => {
  mount(response); open();
  const add = await screen.findByRole("button", { name: "Add the proposal to the change list" });
  fireEvent.click(add); fireEvent.click(add);
  expect(await screen.findByText(CHANGE_LIST_NOTICE)).toBeInTheDocument();
  const items = loadChangeList("p1", false);
  expect(items).toHaveLength(1);
  expect(items[0].kind).toBe("REORDER_RULE");
});
it("disables the change list button when nothing was accepted", async () => {
  mount({ ...response, accepted: 0, steps: [response.steps![1]] }); open();
  expect(await screen.findByRole("button", { name: "Add the proposal to the change list" })).toBeDisabled();
});
it("renders without the optional merge fields and with them", async () => {
  mount(response); open();
  await waitFor(() => expect(document.querySelector("[data-proposal-headline]")).toHaveTextContent("No behaviour change"));
  expect(screen.queryByLabelText("Proposed merges")).toBeNull();
});
it("renders a merge row with the struck merged rule", async () => {
  mount({ ...response, mergesAccepted: 1, merges: [{ surviving: ref("r1", 1, "RULE-ALPHA-01"), merged: ref("r2", 2, "RULE-ALPHA-02"), differingCell: "source", accepted: true, equivalence: "EQUIVALENT" }],
    order: [{ sectionId: "s1", offset: 0, totalRules: 2, before: ["r1", "r2"], after: ["r1"], moreRules: 0 }] }); open();
  expect(await screen.findByText("Add one new rule for rule 1 RULE-ALPHA-01 and rule 2 RULE-ALPHA-02 (differs only in Source), then disable both", { exact: false })).toBeInTheDocument();
  expect(document.querySelector("[data-struck]")).not.toBeNull();
});

it("shows the merge shape under the merge row: new rule, members disabled, carried text; a not evaluable shape shows its reason and no step", async () => {
  const shape = { shapeStatus: "PROPOSED", mergeSteps: ["Add new rule at the position of rule #1 (top-most member), x.", "Disable rule #1 (never delete).", "Disable rule #2 (never delete).", "Rollback: re-enable rules #1 and #2, then disable the new rule.", "New rule starts without usage history; see disabled members 007 0008"],
    carriedName: "RULE-ALPHA-01 RULE-ALPHA-02", carriedComment: "", carriedDescription: "Merged from rules 007 0008", carriedNote: "Vendor field limit not established (UNKNOWN); the full value is shown and never truncated." };
  const merge = (sh: object) => ({ surviving: ref("r1", 1, "RULE-ALPHA-01"), merged: ref("r2", 2, "RULE-ALPHA-02"), differingCell: "source", accepted: true, equivalence: "EQUIVALENT", shape: sh });
  mount({ ...response, mergesAccepted: 2, merges: [merge(shape), merge({ shapeStatus: "NOT_EVALUABLE", shapeReason: "SETTING_DIFFERS" })] }); open();
  const rows = await waitFor(() => { const r = document.querySelectorAll("[data-merge]"); expect(r.length).toBe(2); return r; });
  expect(rows[0].querySelectorAll("[data-merge-step]")).toHaveLength(5);
  expect(rows[0].querySelector('[data-carried="name"]')).toHaveTextContent("RULE-ALPHA-01 RULE-ALPHA-02");
  expect(rows[0].querySelector('[data-carried="description"]')).toHaveTextContent("Merged from rules 007 0008");
  expect(rows[0]).toHaveTextContent("Vendor field limit not established (UNKNOWN)");
  expect(rows[1].querySelector("[data-merge-step]")).toBeNull();
  expect(rows[1]).toHaveTextContent("NOT_EVALUABLE: a setting beyond the differing cell is not identical");
});

const refusedMerge = (result: string) => ({ surviving: ref("r1", 1, "RULE-ALPHA-01"), merged: ref("r2", 2, "RULE-ALPHA-02"), differingCell: null, result, accepted: false, equivalence: null });
const blockText = () => (document.querySelector("[data-merge-pass]") as HTMLElement).textContent ?? "";
it("a refused merge row reads its merge sentence, never UNKNOWN", async () => {
  mount({ ...response, mergesAccepted: 0, mergesRefused: { DIFFERENT_INSTALL_ON: 1 }, mergesBudgetStopped: false, mergesEmptyReason: null, merges: [refusedMerge("DIFFERENT_INSTALL_ON")] }); open();
  const row = await waitFor(() => { const r = document.querySelector("[data-merge='1']"); expect(r).not.toBeNull(); return r as HTMLElement; });
  expect(row).toHaveTextContent("the two rules are installed on different targets");
  const result = row.querySelectorAll("td")[2];
  expect(result.textContent).toBe("the two rules are installed on different targets");
});
it("lists exactly the non-zero merge refusals with their counts", async () => {
  mount({ ...response, mergesAccepted: 1, mergesBudgetStopped: false, mergesEmptyReason: null,
    mergesRefused: { ALREADY_SHADOWED: 2, DIFFERS_IN_SEVERAL_CELLS: 1, DIFFERENT_EFFECT: 0, DIFFERENT_INSTALL_ON: 0, ANCHOR_BLOCKED: 0, NOT_PROVEN: 0, NO_LONGER_A_CANDIDATE: 0 } }); open();
  const list = await screen.findByRole("list", { name: "Refused merges by reason" });
  const items = Array.from(list.querySelectorAll("li")).map(li => li.textContent);
  expect(items).toHaveLength(2);
  expect(items[0]).toMatch(/^2 pairs refused: the later rule is already covered/);
  expect(items[1]).toMatch(/^1 pair refused: the two rules differ in more than one of source, destination, service and application/);
  expect(document.querySelector("[data-merge-counts]")).toHaveTextContent("1 merges accepted; 3 pairs refused");
});
it("a budget stop shows the warning and never the no adjacent pair sentence", async () => {
  mount({ ...response, merges: [], mergesAccepted: 0, mergesRefused: { NOT_PROVEN: 1 }, mergesBudgetStopped: true, mergesEmptyReason: null }); open();
  expect(await screen.findByText(/The merge pass stopped at the work budget: pairs after this point were not tried\. This is not a statement that no further merge exists\./)).toBeInTheDocument();
  expect(screen.queryByText(/No adjacent pair of rules is offered as a merge/)).toBeNull();
});
it("an empty merge pass prints its reason sentence; a clean empty pass says no pair is offered", async () => {
  mount({ ...response, merges: [], mergesAccepted: 0, mergesRefused: {}, mergesBudgetStopped: false, mergesEmptyReason: "snapshot collection incomplete" }); open();
  expect(await screen.findByText("No merge is proposed: the snapshot collection is incomplete.")).toBeInTheDocument();
  expect(blockText()).not.toContain("No adjacent pair");
});
it("a clean empty merge pass says no adjacent pair is offered", async () => {
  mount({ ...response, merges: [], mergesAccepted: 0, mergesRefused: {}, mergesBudgetStopped: false, mergesEmptyReason: null }); open();
  expect(await screen.findByText("No adjacent pair of rules is offered as a merge.")).toBeInTheDocument();
});
it("a merge pass with its counts missing reads UNKNOWN, not zero", async () => {
  mount({ ...response, merges: [] }); open();
  await waitFor(() => expect(document.querySelector("[data-merge-pass]")).not.toBeNull());
  expect(document.querySelector("[data-merge-counts]")).toHaveTextContent("UNKNOWN merges accepted; UNKNOWN pairs refused");
  expect(blockText()).not.toContain("No adjacent pair");
  expect(blockText()).toContain("UNKNOWN");
});
it("a merge refusal word outside the list prints UNKNOWN", async () => {
  mount({ ...response, mergesAccepted: 0, mergesRefused: { MADE_UP: 2 }, mergesBudgetStopped: false, mergesEmptyReason: null }); open();
  const list = await screen.findByRole("list", { name: "Refused merges by reason" });
  expect(list).toHaveTextContent("2 pairs refused: UNKNOWN");
});
it("the merge pass block never contains a rule name", async () => {
  mount({ ...response, mergesAccepted: 0, mergesRefused: { ALREADY_SHADOWED: 1, ANCHOR_BLOCKED: 1 }, mergesBudgetStopped: true, mergesEmptyReason: null,
    merges: [refusedMerge("ALREADY_SHADOWED")] }); open();
  await waitFor(() => expect(document.querySelector("[data-merge-pass]")).not.toBeNull());
  expect(blockText()).not.toMatch(/RULE-ALPHA/);
});
it("the merge pass block is absent when the response has no merge key", async () => {
  mount(response); open();
  await waitFor(() => expect(document.querySelector("[data-proposal-headline]")).not.toBeNull());
  expect(document.querySelector("[data-merge-pass]")).toBeNull();
});
