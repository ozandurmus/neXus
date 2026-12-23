import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { CLEANUP_ROWS_SHOWN, PolicyCleanupRunsPanel } from "../src/product-modules/policy/PolicyCleanupRunsPanel";
import { SCHEDULE_EXTENSION_NOTICE } from "../src/product-modules/policy/policyInsightActions";

const RUN = "aaaaaaaa-2222-4333-8444-555555555555";
const header = { runId: RUN, flow: "UNUSED", runState: "OPEN", thresholdDays: 90, waitDays: 7, createdAt: "2026-12-01T10:00:00Z", createdBy: "USR-1" };
const defaults = { unusedThresholdDays: 180, minimumUnusedDays: 90, waitDays: 7, disabledCleanupEnabled: false, disabledCleanupDays: 90, expiringHorizonDays: 14 };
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
  expect(screen.getByText(/1 timed rules · 3 with no hit recorded, no date showing the age and watched for too few days/)).toBeInTheDocument();
  expect(screen.getByText(statement)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Approve stage 1 (1 rules)" }));
  await waitFor(() => expect(sent(fetchMock, "/approve-stage")).toEqual({ stage: 1, selections: [{ ruleId: "r1", option: "DISABLE_RULE" }] }));
});

it("lists rules with no hit as their own sub-list, not pre-selected, and says why each rule is offered", async () => {
  mount(detail({ vendor: "CP", candidatesTotal: 2, candidates: [
    candidate(1, { preselected: false, hits: 0, lastHit: null, warnings: ["NO_HIT_RECORDED"], unusedBasis: "VENDOR_RULE_MODIFIED", modifiedAt: "2025-01-05T00:00:00Z" }),
    candidate(2, { hits: 4, lastHit: "2025-02-01T00:00:00Z", unusedBasis: "VENDOR_LAST_HIT" }),
  ] }));
  await open();
  const heading = await waitFor(() => { const el = document.querySelector("[data-cleanup-no-hit]"); expect(el).not.toBeNull(); return el!; });
  expect(heading).toHaveTextContent("No hit recorded by the management server. Never pre-selected. Not proven: that the counter was never reset, or that the server keeps hit data for the whole window");
  expect(heading).toHaveTextContent("1 of the listed rules.");
  // The rule with a last hit comes first, the sub-list after it.
  expect([...document.querySelectorAll("[data-cleanup-candidate]")].map(e => e.getAttribute("data-cleanup-candidate"))).toEqual(["2", "1"]);
  expect(screen.getByText(/offered: last hit older than the window/)).toBeInTheDocument();
  expect(screen.getByText(/offered: rule last changed/)).toBeInTheDocument();
  expect(screen.getByRole("checkbox", { name: "Select rule 1" })).not.toBeChecked();
  expect(screen.getByRole("checkbox", { name: "Select rule 2" })).toBeChecked();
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

it("lists timed rules by schedule and answers an extension request with the future-release notice", async () => {
  const timed = (n: number, scheduleSubKind: string, extra: object = {}) => candidate(n, { scheduleSubKind, scheduleEnd: "2026-11-20T00:00:00Z",
    timezoneKnown: false, usedByRules: 2, defaultOption: "DISABLE_RULE", ...extra });
  const fetchMock = mount(detail({ flow: "TIMED", thresholdDays: 14, candidatesTotal: 2,
    candidates: [timed(1, "EXPIRED"), timed(2, "EXPIRING_14D", { preselected: false, warnings: ["SCHEDULE_NOT_ENDED"] })] }));
  await open();
  expect(await screen.findByText(/1 expired · 1 expiring within 14 days/)).toBeInTheDocument();
  expect(screen.getByText(/Schedule has not ended yet/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Request extension for rule 1" }));
  expect(screen.getByText(SCHEDULE_EXTENSION_NOTICE)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Approve stage 1 (1 rules)" }));
  await waitFor(() => expect(sent(fetchMock, "/approve-stage")).toEqual({ stage: 1, selections: [{ ruleId: "r1", option: "DISABLE_RULE" }] }));
});

it("holds a shadowed rule that still shows hits until a reason is given", async () => {
  const fetchMock = mount(detail({ flow: "SHADOWED", thresholdDays: null, candidatesTotal: 1,
    candidates: [candidate(3, { preselected: false, warnings: ["SHADOWED_BUT_HIT"], hits: 4, category: "REDUNDANT", covering: [1, 2], moreCovering: 3,
      moveTargetNumber: 1, options: ["DELETE_RULE", "DISABLE_RULE", "REORDER_RULE", "KEEP_WITH_REASON"], defaultOption: "DELETE_RULE" })] }));
  await open();
  expect(await screen.findByText(/covered by #1, #2 \+3 more/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("checkbox", { name: "Select rule 3" }));
  const approve = screen.getByRole("button", { name: "Approve stage 1 (1 rules)" });
  expect(approve).toBeDisabled();
  fireEvent.change(screen.getByLabelText("Reason for rule 3"), { target: { value: "confirmed with the rule owner" } });
  fireEvent.click(approve);
  await waitFor(() => expect(sent(fetchMock, "/approve-stage")).toEqual(
    { stage: 1, selections: [{ ruleId: "r3", option: "DELETE_RULE", reason: "confirmed with the rule owner" }] }));
});

const member = (n: number) => ({ ruleId: `r${n}`, number: n, ruleName: `RULE-TANGO-${n}`, source: ["OBJ-SRC"], destination: ["OBJ-DST"],
  service: [`SVC-${n}`], application: ["Any"], users: [], action: "Accept", comment: "CHG-100" });

it("approves a ticked consolidation group without a dropped member and with the edited name", async () => {
  const group = { groupId: "g1", differingCell: "service", groupSize: 3, placement: "ADJACENT", crossedRules: 0, mergedRuleName: "RULE-TANGO-NEW",
    mergedComment: "CHG-100", mergedSource: ["OBJ-SRC"], mergedDestination: ["OBJ-DST"], mergedService: ["SVC-1", "SVC-2", "SVC-3"], mergedUsers: [],
    members: [member(1), member(2), member(3)] };
  const fetchMock = mount(detail({ flow: "CONSOLIDATION", thresholdDays: null, stageCount: 3, groups: [group], groupsTotal: 3 }));
  await open();
  expect(await screen.findByText(/3 rules can merge · service differs · adjacent/)).toBeInTheDocument();
  expect(screen.getByText(/\+2 more groups are not listed/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("checkbox", { name: "Select group 1" }));
  fireEvent.click(screen.getByRole("checkbox", { name: "Keep rule 3 in group 1" }));
  fireEvent.change(screen.getByLabelText("New rule name of group 1"), { target: { value: "RULE-TANGO-MERGED" } });
  fireEvent.click(screen.getByRole("button", { name: "Approve stage 1 (1 groups)" }));
  await waitFor(() => expect(sent(fetchMock, "/approve-stage")).toEqual({ stage: 1, groups: [{ groupId: "g1", dropRuleIds: ["r3"], name: "RULE-TANGO-MERGED" }] }));
});

it("disables the members of a passing group in stage 2", async () => {
  const gate = [1, 2].map((n) => ({ itemId: `i${n}`, group: 1, number: n, ruleName: `RULE-TANGO-${n}`, result: "PASS", reason: null, note: null,
    earliestNextStage: null, overridable: true, hits: 0, lastHit: null }));
  const fetchMock = mount(detail({ flow: "CONSOLIDATION", thresholdDays: null, stageCount: 3, runState: "STAGE_APPROVED", phase: "GATE_READY", gateStage: 2, gate }));
  await open();
  fireEvent.click(await screen.findByRole("button", { name: "Approve stage 2: disable 2 rules" }));
  await waitFor(() => expect(sent(fetchMock, "/approve-stage")).toEqual({ stage: 2, overrides: [], excludeItemIds: [] }));
});

const object = (n: number, grade: "PROVEN" | "INDICATED") => ({ objectId: `o${n}`, objectName: `FW-TANGO-0${n}`, objectType: "host", grade,
  ruleCount: 0, groupCount: 0, preselected: grade === "PROVEN", warnings: grade === "PROVEN" ? [] : ["UNCOUNTED_REFERENCES"] });
const objectRun = (extra: object) => detail({ flow: "UNUSED_OBJECTS", thresholdDays: null, waitDays: null, scopeName: "Synthetic domain",
  objectCountBefore: 3, objectCount: 3, ...extra });

it("pre-ticks only objects the management reports unused and counts what is not offered", async () => {
  const fetchMock = mount(objectRun({ objects: [object(1, "PROVEN"), object(2, "INDICATED")], objectsTotal: 2,
    excluded: { DYNAMIC_OR_UNRESOLVED: 4 }, uncounted: ["VPN, gateway topology and threat prevention references are not collected."] }));
  await open();
  expect(await screen.findByText(/4 dynamic or unresolved objects/)).toBeInTheDocument();
  expect(screen.getByText(/VPN, gateway topology/)).toBeInTheDocument();
  expect(screen.getByRole("checkbox", { name: "Select object FW-TANGO-02" })).not.toBeChecked();
  const approveObjects = screen.getByRole("button", { name: "Approve stage 1 (1 objects)" });
  await waitFor(() => expect(approveObjects).toBeEnabled());
  fireEvent.click(approveObjects);
  await waitFor(() => expect(sent(fetchMock, "/approve-stage")).toEqual({ stage: 1, selections: [{ objectId: "o1", option: "REMOVE_OBJECT" }] }));
});

it("sends the chosen canonical object of a duplicate set", async () => {
  const member = (n: number, referenceCount: number) => ({ objectId: `o${n}`, objectName: `FW-TANGO-0${n}`, objectType: "host", referenceCount });
  const fetchMock = mount(objectRun({ flow: "DUPLICATE_OBJECTS", clustersTotal: 3,
    clusters: [{ clusterId: "c1", objectType: "host", canonicalId: "o1", members: [member(1, 3), member(2, 1)] }] }));
  await open();
  expect(await screen.findByText(/\+2 more sets are not listed/)).toBeInTheDocument();
  const pickSet = screen.getByRole("checkbox", { name: "Select set 1" });
  await waitFor(() => expect(pickSet).toBeEnabled());
  fireEvent.click(pickSet);
  const approveSets = screen.getByRole("button", { name: "Approve stage 1 (1 sets)" });
  await waitFor(() => expect(approveSets).toBeEnabled());
  fireEvent.click(approveSets);
  await waitFor(() => expect(sent(fetchMock, "/approve-stage"))
    .toEqual({ stage: 1, clusters: [{ clusterId: "c1", canonicalId: "o1", option: "CONSOLIDATE_OBJECT" }] }));
});

it("holds a duplicate that is still referenced until it is overridden with a reason", async () => {
  const gate = [{ itemId: "i1", number: 1, objectName: "FW-TANGO-02", canonicalName: "FW-TANGO-01", result: "HOLD", reason: "STILL_REFERENCED",
    referenceCount: 2, overridable: true }];
  const fetchMock = mount(objectRun({ flow: "DUPLICATE_OBJECTS", runState: "STAGE_APPROVED", phase: "GATE_READY", gateStage: 2, gate }));
  await open();
  expect(await screen.findByText("HOLD: still referenced")).toBeInTheDocument();
  const overrideObject = screen.getByRole("checkbox", { name: "Override object 1" });
  await waitFor(() => expect(overrideObject).toBeEnabled());
  fireEvent.click(overrideObject);
  fireEvent.change(screen.getByLabelText("Override reason for object 1"), { target: { value: "checked with the object owner" } });
  const approveDelete = screen.getByRole("button", { name: "Approve stage 2: delete 1 objects" });
  await waitFor(() => expect(approveDelete).toBeEnabled());
  fireEvent.click(approveDelete);
  await waitFor(() => expect(sent(fetchMock, "/approve-stage"))
    .toEqual({ stage: 2, overrides: [{ itemId: "i1", reason: "checked with the object owner" }], excludeItemIds: [] }));
});

it("removes only the ticked unseen members, and choosing an object ticks its removals", async () => {
  const unseen = (memberId: string, memberName: string) => ({ memberId, memberName, cell: "source", notSeenCoveredDays: 90, coveredDays: 90 });
  const fetchMock = mount(detail({ flow: "LOG_FINDINGS", thresholdDays: null, candidatesTotal: 1,
    logCandidates: [{ ruleId: "r1", number: 1, ruleName: "RULE-TANGO-1", members: [unseen("m1", "FW-TANGO-01"), unseen("m2", "FW-TANGO-02")] }],
    logObjects: [{ objectId: "m2", objectName: "FW-TANGO-02", memberIds: ["m2"], ruleCount: 1 }] }));
  await open();
  expect(await screen.findByText(/This is not proof that the object is unused/)).toBeInTheDocument();
  expect(screen.getByRole("checkbox", { name: "Remove FW-TANGO-01 from rule 1" })).not.toBeChecked();
  const object = screen.getByRole("checkbox", { name: "Delete object FW-TANGO-02" });
  await waitFor(() => expect(object).toBeEnabled());
  fireEvent.click(object);
  fireEvent.click(screen.getByRole("button", { name: "Approve stage 1 (1 rules)" }));
  await waitFor(() => expect(sent(fetchMock, "/approve-stage"))
    .toEqual({ stage: 1, selections: [{ ruleId: "r1", option: "REMOVE_MEMBER", memberIds: ["m2"] }], objectIds: ["m2"] }));
});

it("narrows only the ticked broad rules", async () => {
  const fetchMock = mount(detail({ flow: "NARROWING", thresholdDays: null, stageCount: 3, candidatesTotal: 1,
    narrowCandidates: [{ ruleId: "r7", number: 7, ruleName: "RULE-TANGO-7", observedDays: 90,
      cells: [{ cell: "source", currentEntries: 1, objectNames: [], entries: ["192.0.2.0/24"] }] }] }));
  await open();
  const pick = await screen.findByRole("checkbox", { name: "Narrow rule 7" });
  expect(pick).not.toBeChecked();
  expect(screen.getByText(/observed 90 days · source: 192\.0\.2\.0\/24/)).toBeInTheDocument();
  await waitFor(() => expect(pick).toBeEnabled());
  fireEvent.click(pick);
  fireEvent.click(screen.getByRole("button", { name: "Approve stage 1 (1 rules)" }));
  await waitFor(() => expect(sent(fetchMock, "/approve-stage")).toEqual({ stage: 1, selections: [{ ruleId: "r7", option: "NARROW_RULE" }] }));
});

it("downloads the Check Point script of the latest approved stage and lists what is not in it", async () => {
  const run = detail({ vendor: "CP", runState: "STAGE_APPROVED", phase: "WAITING_OBSERVATION", steps: [{ seq: 1, kind: "ACTION", stage: 1 }] });
  const script = { fileName: "cleanup.sh", script: "#!/bin/sh\n", sha256: "a".repeat(64), commandCount: 2, keptCount: 0,
    omitted: [{ number: 7, option: "MERGE_RULES", reason: "NEW_RULE_NOT_SCRIPTED" }] };
  const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
    const list = { cleanupRuns: [header], cleanupRunDefaults: defaults, cleanupRunsNote: "All stored cleanup runs of this policy.", may_write: true };
    const body = String(url).endsWith("/vendor-script") ? script
      : String(url).endsWith("/cleanup-runs") && (init?.method ?? "GET") === "GET" ? list : { cleanupRun: run, may_write: true };
    return new Response(JSON.stringify(body), { status: 200 });
  });
  vi.stubGlobal("fetch", fetchMock);
  const saved = URL.createObjectURL, revoked = URL.revokeObjectURL;
  URL.createObjectURL = vi.fn(() => "blob:synthetic");
  URL.revokeObjectURL = vi.fn();
  const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
  render(<ThemeProvider theme={m3Theme}><PolicyCleanupRunsPanel policyId="p1" /></ThemeProvider>);
  await open();
  fireEvent.click(await screen.findByRole("button", { name: "Download Check Point script (stage 1)" }));
  expect(await screen.findByText(/a new rule is written by hand/)).toBeInTheDocument();
  expect(screen.getByRole("status")).toHaveTextContent("2 commands · 1 items not in the script");
  expect(click).toHaveBeenCalled();
  URL.createObjectURL = saved;
  URL.revokeObjectURL = revoked;
});
