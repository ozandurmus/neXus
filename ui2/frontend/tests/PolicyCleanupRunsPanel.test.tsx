import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyCleanupRunsPanel } from "../src/product-modules/policy/PolicyCleanupRunsPanel";
import { SCHEDULE_EXTENSION_NOTICE } from "../src/product-modules/policy/policyInsightActions";
import { ItemReason } from "../src/product-modules/policy/PolicySavedProposals";

const RUN = "aaaaaaaa-2222-4333-8444-555555555555";
const header = { runId: RUN, flow: "UNUSED", runState: "OPEN", thresholdDays: 90, waitDays: 7, createdAt: "2026-12-01T10:00:00Z", createdBy: "USR-1" };
const defaults = { unusedThresholdDays: 180, minimumUnusedDays: 90, waitDays: 7, disabledCleanupEnabled: false, disabledCleanupDays: 90, expiringHorizonDays: 14 };
const statement = "Overwatch has not changed any firewall or management server.";
const candidate = (n: number, extra: object = {}) => ({ ruleId: `r${n}`, number: n, ruleName: `RULE-TANGO-${n}`, options: ["DISABLE_RULE", "DELETE_RULE", "KEEP_WITH_REASON"],
  defaultOption: "DISABLE_RULE", preselected: true, warnings: [], hits: 0, lastHit: null, observedDays: 120, logWord: "LOGS_UNKNOWN", ...extra });
const detail = (extra: object) => ({ ...header, phase: "SELECTION", stageCount: 2, flowEnabled: true, statement, steps: [], ...extra });

type Run = { flow?: string; candidates?: ReturnType<typeof candidate>[]; [key: string]: unknown };
/** The page the server would answer: its order, its counts over all candidates and its filters. */
function paged(run: Run, url: string, filterScope: string) {
  const [, search] = url.split("?");
  if (!search || !run.candidates) return run;
  const query = new URLSearchParams(search);
  const noHit = (c: { warnings: string[] }) => c.warnings.includes("NO_HIT_RECORDED");
  const unused = (run.flow ?? "UNUSED") === "UNUSED";
  const all = unused ? [...run.candidates.filter((c) => !noHit(c)), ...run.candidates.filter(noHit)] : run.candidates;
  const text = (query.get("q") ?? "").toLowerCase(), lastHit = query.get("lastHit");
  const filtered = all.filter((c) => (!lastHit || noHit(c) === (lastHit === "none"))
    && (String(c.number).includes(text) || c.ruleName.toLowerCase().includes(text)));
  const offset = Number(query.get("offset")), limit = Number(query.get("limit"));
  const subKinds: Record<string, number> = {};
  for (const c of all as { scheduleSubKind?: string }[]) if (c.scheduleSubKind) subKinds[c.scheduleSubKind] = (subKinds[c.scheduleSubKind] ?? 0) + 1;
  return {
    ...run, candidates: filtered.slice(offset, offset + limit), candidatesTotal: all.length, candidatesFiltered: filtered.length,
    candidatesOffset: offset, candidatesFilterScope: filterScope,
    ...(unused ? { candidatesNoHit: all.filter(noHit).length, candidatesOldLastHit: all.length - all.filter(noHit).length } : {}),
    ...(run.flow === "TIMED" ? { candidatesBySubKind: subKinds } : {}),
    ...(query.get("preselected") ? { preselectedCandidates: all.filter((c) => c.preselected) } : {}),
  };
}

function mount(run: Run, may = true, filterScope = "NUMBER_AND_NAME") {
  const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
    const list = { cleanupRuns: [header], cleanupRunDefaults: defaults, cleanupRunsNote: "All stored cleanup runs of this policy.", may_write: may, may_approve: may };
    const body = String(url).endsWith("/cleanup-runs") && (init?.method ?? "GET") === "GET" ? list
      : { cleanupRun: paged(run, String(url), filterScope), may_write: may, may_approve: may };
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
  fireEvent.click(await screen.findByRole("button", { name: "Approve stage 1 (1 rules)" }));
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
  expect(heading).toHaveTextContent("1 rules in all.");
  // The rule with a last hit comes first, the sub-list after it.
  expect([...document.querySelectorAll("[data-cleanup-candidate]")].map(e => e.getAttribute("data-cleanup-candidate"))).toEqual(["2", "1"]);
  expect(screen.getByText(/offered: last hit older than the window/)).toBeInTheDocument();
  expect(screen.getByText(/offered: rule last changed/)).toBeInTheDocument();
  expect(screen.getByRole("checkbox", { name: "Select rule 1" })).not.toBeChecked();
  expect(screen.getByRole("checkbox", { name: "Select rule 2" })).toBeChecked();
});

/** 3,431 rules: the first 3,000 have an old last hit (only the first 2 and rule 2,950 pre-selected), the rest no hit. */
const many = () => Array.from({ length: 3431 }, (_, i) => candidate(i + 1, i < 3000
  ? { preselected: i < 2 || i === 2949 }
  : { preselected: false, warnings: ["NO_HIT_RECORDED"] }));
// A page holds 100 rows: label and text queries, role queries are slow on a DOM of that size.
const button = (text: string) => screen.getAllByText(text)[0].closest("button")!;
const next = () => fireEvent.click(button("Next page"));
const box = (n: number) => screen.getByLabelText(`Select rule ${n}`) as HTMLInputElement;
const tick = async (n: number) => fireEvent.click(await screen.findByLabelText(`Select rule ${n}`));
/** Three thousand rules make these slower than the default time limit allows on a loaded test pod. */
const SLOW = 90_000;

it("pages through every candidate and keeps the ticks of all pages for one approval", async () => {
  const fetchMock = mount(detail({ candidates: many(), candidatesTotal: 3431 }));
  await open();
  expect(await screen.findAllByText("1-100 of 3,431")).not.toHaveLength(0);
  expect(screen.getByText("3,431 rules offered: 3,000 with an old last hit, 431 with no hit recorded.")).toBeInTheDocument();
  expect(screen.getByText(/Rules you do not approve are not changed/)).toBeInTheDocument();
  // The pre-selected rule of a later page is selected before that page is opened.
  expect(screen.getByText("3 rules selected in all.")).toBeInTheDocument();
  await tick(3);
  next();
  expect(await screen.findAllByText("101-200 of 3,431")).not.toHaveLength(0);
  await tick(150);
  next();
  expect(await screen.findAllByText("201-300 of 3,431")).not.toHaveLength(0);
  await tick(250);
  fireEvent.click(button("Previous page"));
  expect(await screen.findByLabelText("Select rule 150")).toBeChecked();
  fireEvent.click(button("Show selected"));
  expect(box(2950)).toBeChecked();
  expect(document.querySelectorAll("[data-cleanup-candidate]")).toHaveLength(6);
  fireEvent.click(button("Approve stage 1 (6 rules)"));
  await waitFor(() => expect(sent(fetchMock, "/approve-stage").selections.map((s: { ruleId: string }) => s.ruleId))
    .toEqual(["r1", "r2", "r3", "r150", "r250", "r2950"]));
}, SLOW);

it("filters by text and by last hit and reaches the last page", async () => {
  mount(detail({ candidates: many(), candidatesTotal: 3431 }));
  await open();
  fireEvent.change(await screen.findByLabelText("Filter by rule number or name"), { target: { value: "tango-34" } });
  expect(await screen.findByText("43 of 3,431 rules match the filter.")).toBeInTheDocument();
  expect(box(3431)).toBeInTheDocument();
  expect(screen.getByText("3 rules selected in all.")).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Filter by rule number or name"), { target: { value: "" } });
  const lastHit = screen.getByText("Last hit", { selector: "label" }).parentElement!;
  fireEvent.mouseDown(within(lastHit).getByRole("combobox", { name: /Last hit/ }));
  fireEvent.click(await screen.findByText("No hit recorded", { selector: "li" }));
  expect(await screen.findAllByText("1-100 of 431")).not.toHaveLength(0);
  for (let i = 0; i < 4; i += 1) {
    next();
    expect(await screen.findAllByText(`${i + 1}01-${i === 3 ? "431" : `${i + 2}00`} of 431`)).not.toHaveLength(0);
  }
  expect(box(3431)).toBeInTheDocument();
  expect(button("Next page")).toBeDisabled();
}, SLOW);

it("does not approve more than 1,000 rules and says so", async () => {
  const fetchMock = mount(detail({ candidates: Array.from({ length: 1001 }, (_, i) => candidate(i + 1)), candidatesTotal: 1001 }));
  await open();
  expect(await screen.findByText("One approval holds at most 1,000 rules and 1,001 are selected. Untick some to approve.")).toBeInTheDocument();
  expect(button("Approve stage 1 (1,001 rules)")).toBeDisabled();
  fireEvent.click(button("Keep the first 1,000 selected"));
  fireEvent.click(button("Approve stage 1 (1,000 rules)"));
  await waitFor(() => expect(sent(fetchMock, "/approve-stage").selections).toHaveLength(1000));
}, SLOW);

it("searches numbers only where names are masked", async () => {
  mount(detail({ candidates: [candidate(1)], candidatesTotal: 1 }), true, "NUMBER");
  await open();
  expect(await screen.findByLabelText("Filter by rule number")).toBeInTheDocument();
  expect(screen.getByText("Rule names are masked in this view, so only numbers are searched")).toBeInTheDocument();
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
  await screen.findByRole("checkbox", { name: "Select rule 1" });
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
  expect(screen.getByRole("checkbox", { name: "Select rule 3" })).not.toBeChecked();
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
  expect(screen.getByText(/may also allow combinations of source, destination and service that were never seen/)).toBeInTheDocument();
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

const planned = [{ position: 1, source: ["192.0.2.10/32"], destination: ["198.51.100.10/32"], service: ["tcp/443"] }];
const uploaded = (extra: object = {}) => detail({ flow: "NARROWING", thresholdDays: null, stageCount: 3, narrowingSource: "UPLOADED_LOG", ...extra });
const uploadedCandidate = { ruleId: "r7", number: 7, ruleName: "RULE-TANGO-7", observedDays: 40, mayAllowUnobserved: false, cells: [], choice: "SEVERAL",
  plannedRules: planned, coveredRelations: 3, leftOutRelations: 1, warnings: ["OBSERVATION_TOO_SHORT", "PARTIAL_COVERAGE"],
  operatorReason: "Synthetic reason for the test" };
const uploadedPlan = { ruleId: "r7", number: 7, ruleName: "RULE-TANGO-7", plannedRules: planned, warnings: ["NOT_PROOF_OF_UNUSED"],
  observedRules: { found: 1, planned: 2 }, observation: "NOT_OBSERVED_YET", operatorReason: "Synthetic reason for the test" };

it("shows the planned rules of an uploaded-log run and approves the one broad rule", async () => {
  const fetchMock = mount(uploaded({ candidatesTotal: 1, narrowCandidates: [uploadedCandidate], excluded: {} }));
  await open();
  const table = await screen.findByRole("table", { name: "Planned rules" });
  expect(within(table).getByText("198.51.100.10/32")).toBeInTheDocument();
  expect(screen.getByText("The log has traffic on 40 days. A cleanup run normally asks for 90.")).toBeInTheDocument();
  expect(screen.getByText(/3 observed .* covered · 1 left out/)).toBeInTheDocument();
  expect(screen.getByText(/Part of the observed traffic is left out/)).toBeInTheDocument();
  expect(screen.getByText(/Too few days with traffic/)).toBeInTheDocument();
  expect(screen.getByText("Reason given: Synthetic reason for the test")).toBeInTheDocument();
  expect(screen.queryByText(/may also allow combinations/)).not.toBeInTheDocument();
  const approve = screen.getByRole("button", { name: "Approve stage 1 (1 rule)" });
  await waitFor(() => expect(approve).toBeEnabled());
  fireEvent.click(approve);
  await waitFor(() => expect(sent(fetchMock, "/approve-stage")).toEqual({ stage: 1, selections: [{ ruleId: "r7", option: "NARROW_RULE" }] }));
});

// Product Owner, 2026-12-25, Q31 (a), condition 1: the approver reads the days of the log, and never 0 for an unknown number.
it.each<[number | null, string]>([
  [null, "It is not known on how many days the log has traffic. A cleanup run normally asks for 90."],
  [0, "It is not known on how many days the log has traffic. A cleanup run normally asks for 90."],
  [1, "The log has traffic on 1 day. A cleanup run normally asks for 90."],
  [120, "The log has traffic on 120 days."],
])("tells the approver about %s days with traffic", async (observedDays, words) => {
  mount(uploaded({ candidatesTotal: 1, narrowCandidates: [{ ...uploadedCandidate, observedDays }], excluded: {} }));
  await open();
  expect(await screen.findByText(words)).toBeInTheDocument();
});

it("says why a stored choice can no longer be used", async () => {
  mount(uploaded({ candidatesTotal: 0, narrowCandidates: [], excluded: { RULE_CHANGED: 1 } }));
  await open();
  expect(await screen.findByText(/changed since the analysis.*Run a new analysis/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /Approve stage 1/ })).not.toBeInTheDocument();
});

it("counts the planned rules seen and offers no override for a missing one", async () => {
  mount(uploaded({ phase: "WAITING_OBSERVATION", uploadedPlan, gateStage: 2, gate: [{ itemId: "i7", number: 7, ruleName: "RULE-TANGO-7", result: "HOLD",
    reason: "MERGED_RULE_NOT_OBSERVED", note: null, earliestNextStage: null, overridable: false }] }));
  await open();
  expect(await screen.findByText(/1 of 2 new rules seen on the firewall/)).toBeInTheDocument();
  expect(screen.getByText("Not every planned rule is seen yet.")).toBeInTheDocument();
  expect(screen.getByText(/Traffic that is not in the log is not proven to be unused/)).toBeInTheDocument();
  expect(screen.getByText(/every planned rule must be present, enabled and unchanged/)).toBeInTheDocument();
  expect(screen.queryByRole("checkbox", { name: "Override rule 7" })).not.toBeInTheDocument();
});

it("keeps a ledger narrowing run as it was", async () => {
  mount(detail({ flow: "NARROWING", phase: "WAITING_OBSERVATION", gateStage: 2, gate: [{ itemId: "i7", number: 7, ruleName: "RULE-TANGO-7",
    result: "HOLD", reason: "MERGED_RULE_NOT_OBSERVED", note: null, earliestNextStage: null, overridable: false }] }));
  await open();
  expect(await screen.findByText(/Stage 2 gate/)).toBeInTheDocument();
  expect(screen.queryByText(/every planned rule must be present/)).not.toBeInTheDocument();
  expect(screen.queryByRole("table", { name: "Planned rules" })).not.toBeInTheDocument();
});

it("shows withheld values of a masked view", async () => {
  const hidden = "Withheld in AIView";
  mount(uploaded({ phase: "WAITING_OBSERVATION", uploadedPlan: { ...uploadedPlan, operatorReason: "reason present",
    plannedRules: [{ position: 1, source: [hidden], destination: [hidden], service: ["tcp/443"] }] } }));
  await open();
  const table = await screen.findByRole("table", { name: "Planned rules" });
  expect(within(table).getAllByText(hidden)).toHaveLength(2);
  expect(screen.getByText("Reason given: reason present")).toBeInTheDocument();
});

it("shows a long planned list short, with its count, until asked for", async () => {
  const source = Array.from({ length: 300 }, (_, i) => i < 150 ? `192.0.2.${i}/32` : `198.51.100.${i - 150}/32`);
  mount(uploaded({ phase: "WAITING_OBSERVATION", uploadedPlan: { ...uploadedPlan,
    plannedRules: [{ position: 1, source, destination: ["203.0.113.10/32"], service: ["tcp/443"] }] } }));
  await open();
  const table = await screen.findByRole("table", { name: "Planned rules" });
  expect(table).toHaveTextContent("192.0.2.11/32");
  expect(table).not.toHaveTextContent("192.0.2.12/32");
  fireEvent.click(within(table).getByRole("button", { name: "Show all 300 source of planned rule 1" }));
  expect(table).toHaveTextContent("198.51.100.149/32");
  fireEvent.click(within(table).getByRole("button", { name: "Show fewer source of planned rule 1" }));
  expect(table).not.toHaveTextContent("192.0.2.12/32");
});

it("shows a narrowing plan in a saved proposal short until asked for, and a reason whole", () => {
  const plan = `Rule 1: source ${"192.0.2.10, ".repeat(300)}192.0.2.99; destination 203.0.113.10; service tcp/443`;
  const { container } = render(<><ItemReason text="Synthetic reason for the test" /><ItemReason text={plan} /></>);
  expect(container).toHaveTextContent("Synthetic reason for the test");
  expect(container).not.toHaveTextContent("192.0.2.99");
  fireEvent.click(screen.getByRole("button", { name: /^Show all .* characters$/ }));
  expect(container).toHaveTextContent("192.0.2.99");
});

it("opens the run it is asked to show", async () => {
  const fetchMock = vi.fn(async (url: string) => new Response(JSON.stringify(String(url).endsWith("/cleanup-runs")
    ? { cleanupRuns: [], cleanupRunDefaults: defaults, cleanupRunsNote: "All stored cleanup runs of this policy." }
    : { cleanupRun: uploaded({ narrowCandidates: [uploadedCandidate], candidatesTotal: 1 }) }), { status: 200 }));
  vi.stubGlobal("fetch", fetchMock);
  const request = { runId: RUN };
  render(<ThemeProvider theme={m3Theme}><PolicyCleanupRunsPanel policyId="p1" openRun={request} /></ThemeProvider>);
  expect(await screen.findByRole("table", { name: "Planned rules" })).toBeInTheDocument();
  expect(fetchMock.mock.calls.some(([url]) => String(url).endsWith(`/cleanup-runs/${RUN}`))).toBe(true);
});
