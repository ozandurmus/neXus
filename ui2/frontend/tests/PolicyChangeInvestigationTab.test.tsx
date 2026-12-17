import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyChangeInvestigationTab } from "../src/product-modules/policy/PolicyChangeInvestigationTab";
import { ChangesScreen } from "../src/product-modules/policy/ChangesScreen";
import { FILTER_CHOICES, browserZone, defaultRange, gradeWord, statementWords, validOffsets, zonedStamp } from "../src/product-modules/policy/policyChangeInvestigationModel";
import type { InvestigationDefinition, InvestigationRow, PolicyInvestigationResponse, PolicyMetadata, PolicyTarget } from "../src/auth/adminApi";

// Synthetic data only: FW-TANGO-04, POLICY-A, ADMIN-X, 192.0.2.x. Dates are fixed strings; the one clock read is the faked Date.
const NOW = "2026-10-09T12:00:00Z";
const policyA: PolicyMetadata = { id: "pol-a", sourceId: "src-1", sourceName: "MGR-ALPHA-01", vendor: "CP", containerId: "dom-1", containerName: "DOMAIN-ALPHA-01", name: "POLICY-A",
  collectedAt: "2026-10-09T10:00:00Z", artefactRef: "a1", targets: [{ deviceId: "dev-1", name: "FW-TANGO-04", context: "", syncStatus: "UNKNOWN" }, { deviceId: "tok-9", name: "FW-TANGO-09", context: "", syncStatus: "UNKNOWN" }] };
const policyTwin: PolicyMetadata = { ...policyA, id: "pol-b", sourceId: "src-2", sourceName: "MGR-BRAVO-02", containerId: "dom-2", containerName: "DOMAIN-BRAVO-02", targets: [] };
const devices: PolicyTarget[] = [{ deviceId: "dev-1", name: "FW-TANGO-04", context: "", syncStatus: "UNKNOWN" }];

const cell = (name: string, resolution = "NAME_AT_CAPTURE") => ({ negated: false, refs: [{ id: `id-${name}`, name, resolution }] });
function row(over: Partial<InvestigationRow> = {}): InvestigationRow {
  return {
    revisionId: "101", policyId: "pol-a", policyName: "POLICY-A", sourceId: "src-1", sourceName: "MGR-ALPHA-01", containerId: "dom-1", containerName: "DOMAIN-ALPHA-01", vendor: "check_point",
    targets: [{ deviceId: "dev-1", label: "FW-TANGO-04", enrolled: "UNKNOWN" }], ruleKey: "uuid:r1", identityFallback: false, ruleId: "r1", ruleName: "RULE-BRAVO-02", position: 7,
    positionBasis: "RECORDED_AT_REVISION", moved: "NONE", sectionName: null, container: null, layerName: null, layerId: null, layerIdStatus: "LAYER_ID_NOT_RECORDED",
    changeType: "modified", initialCapture: false, indirectDiff: false, netOfEdits: true, beforeState: "PRESENT", afterState: "PRESENT",
    changedAt: "2026-10-09T09:30:00Z", changedAtLocal: "2026-10-09T11:30+02:00", vendorDate: null, timeBasis: "VENDOR_STAMP", timeStatus: "OK",
    eventWindow: { after: "2026-10-09T09:30:00Z", afterLocal: "2026-10-09T11:30+02:00", notAfter: "2026-10-09T09:30:00Z", notAfterLocal: "2026-10-09T11:30+02:00" },
    observedAt: "2026-10-09T10:00:00Z", observedAtLocal: "2026-10-09T12:00+02:00", lowerBoundBasis: null, fallbackHorizonHours: null, observedAfterRangeEnd: false,
    actor: "ADMIN-X", grade: "LAST_MODIFIER_ONLY", actorReason: null, ambiguousCount: 0, changedFields: ["source"], contextStatus: "REPLAYED",
    cells: [
      { cell: "source", before: cell("NET-192.0.2.0-24"), after: cell("NET-192.0.2.0-25"), fieldStatus: "CHANGED" },
      { cell: "action", before: "accept", after: "accept", fieldStatus: "UNCHANGED", contextStatus: "REPLAYED" },
      { cell: "service", before: null, after: null, fieldStatus: "UNAVAILABLE", contextStatus: "UNAVAILABLE" },
    ],
    comment: null, configurationStatus: "MANAGEMENT_CONFIGURED_AT_COLLECTION", installationStatus: "NOT_EVALUATED", installationAtChange: "UNKNOWN", enforcementStatus: "NOT_EVALUATED",
    sharedRule: { shared: false, policies: 1 },
    ...over,
  };
}
function payload(over: Partial<PolicyInvestigationResponse> = {}): PolicyInvestigationResponse {
  const rows = over.rows ?? [row()];
  return {
    contract: "POLICY_CHANGE_INVESTIGATION_CONTRACT_2026_12_16", projection: "RAW",
    range: { start: "2026-10-02T12:00:00Z", end: NOW, startLocal: "2026-10-02T14:00+02:00", endLocal: "2026-10-09T14:00+02:00", zone: "Europe/Berlin", halfOpen: true },
    selection: { policies: ["pol-a"], actors: [], filters: { includeInitial: false } },
    summary: { rows: rows.length, rowsCountOnce: rows.length, byChangeType: { modified: rows.length }, byGrade: { LAST_MODIFIER_ONLY: rows.length }, byTimeStatus: { OK: rows.length } },
    rows, rowsNotListed: 0, actorPicker: { values: ["ADMIN-X"], more: 0 },
    coverage: {
      completeness: "NOT_PROVEN", statement: rows.length === 0 ? "NO_RECORDED_CHANGES_COMPLETENESS_NOT_PROVEN" : "RECORDED_CHANGES_COMPLETENESS_NOT_PROVEN",
      policies: [{ policyId: "pol-a", policyName: "POLICY-A", vendor: "check_point", status: "READ", historyStart: "2026-09-01T00:00:00Z", historyStartLocal: "2026-09-01T02:00+02:00", beforeHistoryStart: "NOT_RECORDED",
        lastSnapshotAt: "2026-10-09T10:00:00Z", lastSnapshotAtLocal: "2026-10-09T12:00+02:00", snapshotRuleComplete: true, failureReasons: [], historyCapture: "CAPTURING", historyNotCapturedSince: null,
        incompleteRunsInRange: 0, collection: "NO_INCOMPLETE_RUN_RECORDED", skipsAndAmbiguousKeys: "NOT_PROVEN", vendorLimits: ["CP_NAT_NO_TIME_OR_ACTOR"] }],
      counts: { initialCapturesHidden: 2, candidatesNotRead: 0, nameFallbackRows: 0, indirectDiffs: 0, budgetLimitedRows: 0, sharedRuleDuplicates: 0 }, budget: { maxSpanDays: 31, maxPolicies: 20, maxChains: 2000, chainsEvaluated: 1 },
    },
    ...over,
  };
}

type Handler = (url: string) => Response | Promise<Response>;
function stub(handler: Handler) {
  const calls: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => { const url = String(input); calls.push(url); return handler(url); }));
  return calls;
}
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
const runUrls = (calls: string[]) => calls.filter(c => c.startsWith("/api/v2/policy/change-investigation?")).map(c => new URL(c, "http://synthetic.invalid"));
const themed = (node: React.ReactElement) => <ThemeProvider theme={m3Theme}>{node}</ThemeProvider>;
function mount(policies: PolicyMetadata[] = [policyA]) {
  const openRule = vi.fn(), openPolicy = vi.fn();
  render(themed(<PolicyChangeInvestigationTab policies={policies} devices={devices} openRule={openRule} openPolicy={openPolicy} />));
  return { openRule, openPolicy };
}
async function runIt(policyName = "POLICY-A") {
  fireEvent.click(screen.getByRole("checkbox", { name: new RegExp(policyName) }));
  await waitFor(() => expect(screen.getByRole("button", { name: "Run investigation" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Run investigation" }));
}

beforeEach(() => { vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(new Date(NOW)); });
afterEach(() => { cleanup(); vi.useRealTimers(); vi.unstubAllGlobals(); vi.restoreAllMocks(); window.history.replaceState(null, "", "/"); });

describe("the model helpers", () => {
  it("builds the default range from the clock it is given, in the zone it is given", () => {
    expect(defaultRange(new Date(NOW), "UTC")).toEqual({ start: "2026-10-02T12:00", end: "2026-10-09T12:00" });
    expect(defaultRange(new Date(NOW), "Europe/Berlin")).toEqual({ start: "2026-10-02T14:00", end: "2026-10-09T14:00" });
  });
  it("finds the offsets at which a local time exists: none in a gap, two in an overlap, one otherwise", () => {
    expect(validOffsets("2026-03-29T02:30", "Europe/Berlin")).toEqual([]);
    expect(validOffsets("2026-10-25T02:30", "Europe/Berlin")).toEqual(["+02:00", "+01:00"]);
    expect(validOffsets("2026-10-09T12:00", "Europe/Berlin")).toEqual(["+02:00"]);
  });
  it("prints the zone offset as the server gave it and an absent time as UNKNOWN", () => {
    expect(zonedStamp("2026-10-09T14:00+02:00")).toBe("2026-10-09 14:00 +02:00");
    expect(zonedStamp(null)).toBe("UNKNOWN");
  });
  it("words the statement without ever saying nothing changed", () => {
    expect(statementWords("NO_RECORDED_CHANGES_COMPLETENESS_NOT_PROVEN", "NOT_PROVEN")).toBe("No recorded changes; completeness NOT_PROVEN");
    expect(statementWords("SOMETHING_NEW", "NOT_PROVEN")).not.toMatch(/no changes/i);
  });
  it("starts from the browser zone when the server would accept it", () => { expect(browserZone()).toMatch(/^(UTC|[A-Za-z]+\/[A-Za-z0-9_+-]+)$/); });
});

describe("the request", () => {
  it("opens with a default range from the faked clock, runs nothing by itself and sends only the typed parameters", async () => {
    const calls = stub(() => json(payload()));
    mount();
    const expected = defaultRange(new Date(), browserZone());
    expect((screen.getByLabelText("Start (local)") as HTMLInputElement).value).toBe(expected.start);
    expect((screen.getByLabelText("End (local, not included)") as HTMLInputElement).value).toBe(expected.end);
    expect(screen.getByText(/Nothing has been read yet/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Run investigation" })).toBeDisabled();
    expect(calls).toEqual([]);
    fireEvent.change(screen.getByLabelText("Zone (IANA id)"), { target: { value: "Europe/Berlin" } });
    await runIt();
    await waitFor(() => expect(runUrls(calls)).toHaveLength(1));
    const url = runUrls(calls)[0];
    expect([...url.searchParams.keys()].sort()).toEqual(["end", "policy", "start", "zone"]);
    expect(url.searchParams.get("zone")).toBe("Europe/Berlin");
    expect(url.searchParams.getAll("policy")).toEqual(["pol-a"]);
  });

  it("prints the range header [start, end) <zone> from the response", async () => {
    stub(() => json(payload()));
    mount(); await runIt();
    expect(await screen.findByText("[2026-10-02 14:00 +02:00, 2026-10-09 14:00 +02:00) Europe/Berlin")).toBeInTheDocument();
  });

  it("says in plain words that a local time in the daylight-saving gap does not exist", async () => {
    stub(() => json({ error: "LOCAL_TIME_NOT_IN_ZONE" }, 400));
    mount();
    fireEvent.change(screen.getByLabelText("Zone (IANA id)"), { target: { value: "Europe/Berlin" } });
    fireEvent.change(screen.getByLabelText("Start (local)"), { target: { value: "2026-03-29T02:30" } });
    await runIt();
    expect(await screen.findByText(/does not exist in this zone/)).toBeInTheDocument();
    expect(screen.getByText("LOCAL_TIME_NOT_IN_ZONE")).toBeInTheDocument();
    expect(screen.getByText(/Start 2026-03-29 02:30 does not exist in Europe\/Berlin/)).toBeInTheDocument();
  });

  it("offers the two offsets of an ambiguous local time and re-runs with the one picked", async () => {
    const calls = stub(url => url.includes("%2B0") ? json(payload()) : json({ error: "LOCAL_TIME_AMBIGUOUS" }, 400));
    mount();
    fireEvent.change(screen.getByLabelText("Zone (IANA id)"), { target: { value: "Europe/Berlin" } });
    fireEvent.change(screen.getByLabelText("Start (local)"), { target: { value: "2026-10-25T02:30" } });
    await runIt();
    expect(await screen.findByText(/happens twice in this zone/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Use the later one (+01:00)" }));
    await screen.findByText(/Europe\/Berlin$/);
    const url = runUrls(calls)[1];
    expect(url.searchParams.get("start")).toBe("2026-10-25T02:30+01:00");
  });

  it.each([
    ["RANGE_EXCEEDS_BUDGET", 400, /longer than 31 days/],
    ["POLICY_SCOPE_EXCEEDS_BUDGET", 400, /More than 20 policies/],
    ["INVALID_INVESTIGATION_FILTERS", 400, /was not accepted/],
    ["ACCESS_AUDIT_UNAVAILABLE", 503, /Nothing was served/],
  ])("shows the server refusal %s in plain words", async (code, status, words) => {
    stub(() => json({ error: code }, status));
    mount(); await runIt();
    expect(await screen.findByText(words)).toBeInTheDocument();
    expect(screen.getByText(code)).toBeInTheDocument();
  });

  it("warns about more than 20 policies without refusing to ask", () => {
    const many = Array.from({ length: 21 }, (_, i) => ({ ...policyA, id: `p-${i}`, name: `POLICY-${String(i).padStart(2, "0")}` }));
    stub(() => json(payload()));
    mount(many);
    for (const item of many) fireEvent.click(screen.getByRole("checkbox", { name: new RegExp(`${item.name} —`) }));
    expect(screen.getByText(/21 policies are chosen; one run accepts at most 20/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Run investigation" })).toBeEnabled();
  });
});

describe("the scope picker", () => {
  it("lists two policies with the same label as two candidates, each with its source and container, and labels an unenrolled target", () => {
    stub(() => json(payload()));
    mount([policyA, policyTwin]);
    const list = screen.getByRole("list", { name: "Candidate policies" });
    const items = within(list).getAllByRole("listitem");
    expect(items).toHaveLength(2);
    expect(items[0]).toHaveTextContent("Source MGR-ALPHA-01 · container DOMAIN-ALPHA-01");
    expect(items[1]).toHaveTextContent("Source MGR-BRAVO-02 · container DOMAIN-BRAVO-02");
    expect(items[0]).toHaveTextContent("FW-TANGO-09 (not enrolled)");
    expect(items[0]).not.toHaveTextContent("FW-TANGO-04 (not enrolled)");
  });

  it("narrows by source and by search text, and picks by identity", async () => {
    const calls = stub(() => json(payload()));
    mount([policyA, policyTwin]);
    fireEvent.change(screen.getByLabelText("Search policies"), { target: { value: "policy-a" } });
    expect(within(screen.getByRole("list", { name: "Candidate policies" })).getAllByRole("listitem")).toHaveLength(2);
    fireEvent.click(screen.getByRole("checkbox", { name: /MGR-BRAVO-02/ }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Run investigation" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Run investigation" }));
    await waitFor(() => expect(runUrls(calls)).toHaveLength(1));
    expect(runUrls(calls)[0].searchParams.getAll("policy")).toEqual(["pol-b"]);
  });
});

describe("what a run says", () => {
  it("never says there were no changes while completeness is NOT_PROVEN, and prints the server's statement", async () => {
    stub(() => json(payload({ rows: [] })));
    mount(); await runIt();
    expect(await screen.findByText("No recorded changes; completeness NOT_PROVEN")).toBeInTheDocument();
    expect(screen.queryByText(/no changes/i)).toBeNull();
    expect(screen.getByText(/never reported as free of changes/)).toBeInTheDocument();
    expect(document.querySelector('[data-state="not_evaluated"]')).not.toBeNull();
  });

  it("shows an installation status of NOT_EVALUATED as a word, never as OK", async () => {
    stub(() => json(payload()));
    mount(); await runIt();
    expect(await screen.findByText("Installation now: Not evaluated")).toBeInTheDocument();
    expect(screen.getByText("Installation at the change: Unknown")).toBeInTheDocument();
    expect(screen.getByText("Enforcement: Not evaluated")).toBeInTheDocument();
    expect(screen.queryByText(/Installation now: OK/)).toBeNull();
    expect(screen.queryByText(/^OK$/)).toBeNull();
  });

  it("shows the P1 state word now and the enrolment truth of a target, and never reads UNKNOWN as installed", async () => {
    stub(() => json(payload({ rows: [
      row({ revisionId: "201", installationStatus: "OUT_OF_DATE", targets: [{ deviceId: "tok-9", label: "FW-TANGO-09", enrolled: false }] }),
      row({ revisionId: "202", installationStatus: "UNKNOWN", targets: [{ deviceId: "dev-1", label: "FW-TANGO-04", enrolled: "UNKNOWN" }] }),
    ] })));
    mount(); await runIt();
    expect(await screen.findByText("Installation now: Out of date")).toBeInTheDocument();
    expect(screen.getByText("FW-TANGO-09 · not enrolled")).toBeInTheDocument();
    expect(screen.getByText("Installation now: Unknown")).toBeInTheDocument();
    expect(screen.getByText("FW-TANGO-04 · enrollment UNKNOWN")).toBeInTheDocument();
    expect(screen.getAllByText("Installation at the change: Unknown")).toHaveLength(2);
    expect(screen.queryByText(/Installation now: Installed/)).toBeNull();
    expect(screen.queryByText(/Installation now: OK/)).toBeNull();
    expect(document.querySelector('[data-revision="202"] [data-installation="UNKNOWN"]')).not.toBeNull();
  });

  it("prints UNAVAILABLE cells and the age of the evidence, not the age of the page", async () => {
    stub(() => json(payload()));
    mount(); await runIt();
    expect(await screen.findByText(/Service: UNAVAILABLE/)).toBeInTheDocument();
    expect(screen.getByText(/Evidence observed 2 h ago \(2026-10-09 12:00 \+02:00\)/)).toBeInTheDocument();
    expect(screen.getByText("Changed at 2026-10-09 11:30 +02:00")).toBeInTheDocument();
  });

  it("shows an observed window, not a changed-at, for a row without a vendor time", async () => {
    stub(() => json(payload({ rows: [row({ timeBasis: "OBSERVED_AT_COLLECTION", timeStatus: "TIME_UNCERTAIN", changedAt: null, changedAtLocal: null, lowerBoundBasis: "LOWER_BOUND_CONSERVATIVE", grade: "UNKNOWN", actor: null, actorReason: "NO_LINK_RECORDED",
      eventWindow: { after: null, afterLocal: null, notAfter: "2026-10-09T10:00:00Z", notAfterLocal: "2026-10-09T12:00+02:00" } })] })));
    mount(); await runIt();
    expect(await screen.findByText(/Observed window: after UNKNOWN · not after 2026-10-09 12:00 \+02:00/)).toBeInTheDocument();
    expect(screen.getByText(/Time not proven/)).toBeInTheDocument();
    expect(screen.getByText("No actor shown")).toBeInTheDocument();
    expect(screen.queryByText(/^Changed at/)).toBeNull();
  });

  it("words the last modifier before a removal as that and never as who removed the rule", async () => {
    stub(() => json(payload({ rows: [row({ changeType: "removed", afterState: "RULE_ABSENT", grade: "LAST_MODIFIER_BEFORE_REMOVAL", actor: "ADMIN-X", actorReason: null,
      timeBasis: "OBSERVED_AT_COLLECTION", timeStatus: "TIME_UNCERTAIN", changedAt: null, changedAtLocal: null, lowerBoundBasis: "LOWER_BOUND_EXACT", cells: [],
      layerId: "layer-ref-1", layerIdStatus: "RECORDED", contextStatus: "RECORDED",
      eventWindow: { after: "2026-10-09T09:00:00Z", afterLocal: "2026-10-09T11:00+02:00", notAfter: "2026-10-09T10:00:00Z", notAfterLocal: "2026-10-09T12:00+02:00" } })],
      summary: { rows: 1, rowsCountOnce: 1, byChangeType: { removed: 1 }, byGrade: { LAST_MODIFIER_BEFORE_REMOVAL: 1 }, byTimeStatus: { TIME_UNCERTAIN: 1 } } })));
    mount(); await runIt();
    expect(await screen.findByText("Names who last touched the rule before it disappeared, not who removed it.")).toBeInTheDocument();
    expect(screen.getAllByText("Last modifier before removal").length).toBeGreaterThan(0);
    expect(document.querySelector("[data-actor]")?.textContent).toBe("ADMIN-X");
    expect(screen.getByText(/Observed window: after 2026-10-09 11:00 \+02:00/)).toBeInTheDocument();
    expect(screen.queryByText(/removed by/i)).toBeNull();
    expect(screen.queryByText(/^Changed at/)).toBeNull();
  });

  it("offers the last-modifier-before-removal grade in the grade filter and knows its words", () => {
    expect(FILTER_CHOICES.grade).toContain("LAST_MODIFIER_BEFORE_REMOVAL");
    expect(gradeWord("LAST_MODIFIER_BEFORE_REMOVAL")).toEqual({ label: "Last modifier before removal",
      sentence: "Names who last touched the rule before it disappeared, not who removed it." });
    mount();
    fireEvent.mouseDown(screen.getByRole("combobox", { name: "Grade" }));
    expect(screen.getByRole("option", { name: "Last modifier before removal" })).toBeInTheDocument();
  });

  it("prints +N more for the rows not listed and for the actor picker", async () => {
    stub(() => json(payload({ rowsNotListed: 7, actorPicker: { values: ["ADMIN-X", "ADMIN-Y"], more: 3 } })));
    mount(); await runIt();
    expect(await screen.findByText(/\+7 more rule revisions not listed/)).toBeInTheDocument();
    expect(document.querySelector("[data-picker-more]")).toHaveTextContent("+3 more actors not listed");
  });

  it("prints the coverage line only when the run carries an actor filter", async () => {
    let withActor = false;
    const calls = stub(() => json(withActor
      ? payload({ selection: { policies: ["pol-a"], actors: ["ADMIN-X"] }, coverageLine: { selectedActors: 1, notAttributedInScope: 4, byGrade: { UNKNOWN: 3, NOT_ATTRIBUTABLE: 1 }, unknownByReason: { NO_LINK_RECORDED: 3 } } })
      : payload()));
    mount(); await runIt();
    await screen.findByText(/Actors seen in this scope and range/);
    expect(screen.queryByRole("note", { name: "Rows not attributed" })).toBeNull();
    withActor = true;
    fireEvent.click(screen.getByRole("button", { name: "ADMIN-X" }));
    fireEvent.click(screen.getByRole("button", { name: "Run again for the selected actors" }));
    expect(await screen.findByText(/4 rule revisions in this scope and range are not attributed to anyone/)).toBeInTheDocument();
    expect(screen.getByText("Unknown, by reason: NO_LINK_RECORDED 3")).toBeInTheDocument();
    expect(runUrls(calls)[1].searchParams.getAll("actor")).toEqual(["ADMIN-X"]);
  });

  it("lists an unsupported policy as UNSUPPORTED, never as unchanged, and names the history limits", async () => {
    const unsupported = { policyId: "pol-asa", policyName: "POLICY-ASA", vendor: "cisco_asa", status: "UNSUPPORTED" };
    const base = payload({ rows: [] });
    stub(() => json({ ...base, coverage: { ...base.coverage, policies: [...base.coverage.policies, unsupported] } }));
    mount(); await runIt();
    expect(await screen.findByText(/UNSUPPORTED: this kind of policy has no stored change history/)).toBeInTheDocument();
    expect(document.querySelector('[data-coverage-status="UNSUPPORTED"]')).not.toBeNull();
    expect(screen.getByText(/Check Point NAT rules carry no change time and no modifier/)).toBeInTheDocument();
    expect(screen.getByText(/Skipped captures and ambiguous keys: NOT_PROVEN/)).toBeInTheDocument();
    expect(screen.getByText(/2 initial-capture rows hidden/)).toBeInTheDocument();
  });

  it("counts a shared rule once on request and keeps every row", async () => {
    const shared = { shared: true, policies: 2 };
    stub(() => json(payload({ rows: [row({ revisionId: "1", sharedRule: shared }), row({ revisionId: "2", policyId: "pol-b", sharedRule: shared })], summary: { rows: 2, rowsCountOnce: 1 } })));
    mount(); await runIt();
    await screen.findAllByText("Shared rule · 2 policies");
    const figure = () => document.querySelector("[data-kpi] [data-kpi-figure]")?.textContent;
    expect(figure()).toBe("2");
    fireEvent.click(screen.getByLabelText("Count a shared rule once (1 instead of 2)"));
    expect(figure()).toBe("1");
    expect(screen.getByText("Distinct rule changes")).toBeInTheDocument();
    expect(within(screen.getByRole("table", { name: "Policy change investigation rows" })).getAllByRole("row")).toHaveLength(3);
  });

  it("opens the rule and the policy through the existing navigation", async () => {
    stub(() => json(payload()));
    const { openRule, openPolicy } = mount(); await runIt();
    fireEvent.click(await screen.findByRole("button", { name: "7 · RULE-BRAVO-02" }));
    expect(openRule).toHaveBeenCalledWith("pol-a", "r1");
    fireEvent.click(screen.getByRole("button", { name: "POLICY-A" }));
    expect(openPolicy).toHaveBeenCalledWith("pol-a");
  });
});

describe("object definitions at the change", () => {
  const recorded = (id: string, name: string, definition: InvestigationDefinition | string) => ({ id, name, resolution: "DEFINITION_AT_CHANGE", definitionStatus: "RECORDED", definition });
  const withDefinitions = (over: Partial<InvestigationRow> = {}) => row({
    cells: [
      { cell: "source", before: { negated: false, refs: [recorded("id-a", "NET-SYN-A", { type: "address", values: ["ip-netmask: 192.0.2.0/24"] })] },
        after: { negated: false, refs: [
          recorded("id-b", "GRP-SYN-B", { type: "address-group", members: ["m-1", "m-2"] }),
          recorded("id-c", "SVC-SYN-C", { type: "service", protocol: ["tcp"], ports: ["protocol/tcp/port: 443"] }),
        ] }, fieldStatus: "CHANGED" },
    ],
    objectCoverage: { status: "RECORDED", reason: null, objectsStored: 3, objectsNotStored: 0 },
    ...over,
  });

  it("shows the stored definition of a reference under its name with the label definition at change, beside the diff and not inside it", async () => {
    stub(() => json(payload({ rows: [withDefinitions()] })));
    mount(); await runIt();
    const list = await screen.findByRole("list", { name: "Object definitions at change" });
    expect(within(list).getByText(/Source \(before\) NET-SYN-A: definition at change: type address · values ip-netmask: 192\.0\.2\.0\/24/)).toBeInTheDocument();
    expect(within(list).getByText(/Source \(after\) GRP-SYN-B: definition at change: type address-group · 2 members: m-1, m-2/)).toBeInTheDocument();
    expect(within(list).getByText(/Source \(after\) SVC-SYN-C: definition at change: type service · protocol tcp · ports protocol\/tcp\/port: 443/)).toBeInTheDocument();
    expect(document.querySelectorAll('[data-definition-status="RECORDED"]')).toHaveLength(3);
    expect(screen.getByText("Object definitions stored for the referenced objects: 3.")).toBeInTheDocument();
    // the diff line carries the names, not the definition keys
    expect(document.body.textContent).not.toMatch(/"definitionStatus"|"definition"/);
  });

  it("words a reference the cap left out and one the snapshot did not carry, never blank and never OK, and says the revision is incomplete", async () => {
    stub(() => json(payload({ rows: [row({
      cells: [{ cell: "source", before: null, after: { negated: false, refs: [
        { id: "id-d", name: "NET-SYN-D", resolution: "NAME_AT_CAPTURE", definitionStatus: "CAP_REACHED" },
        { id: "id-e", name: "NET-SYN-E", resolution: "UNRESOLVED_AT_CAPTURE", definitionStatus: "UNRESOLVED" },
        { id: "id-f", name: "NET-SYN-F", resolution: "NAME_AT_CAPTURE", definitionStatus: "UNRESOLVED" },
      ] }, fieldStatus: "CHANGED" }],
      objectCoverage: { status: "INCOMPLETE", reason: "OBJECT_CAP_REACHED", objectsStored: 1, objectsNotStored: 2 },
    })] })));
    mount(); await runIt();
    const list = await screen.findByRole("list", { name: "Object definitions at change" });
    expect(within(list).getByText(/NET-SYN-D: definition at change: not stored \(the object cap of this change was reached\)/)).toBeInTheDocument();
    expect(within(list).getByText(/NET-SYN-E: definition at change: not available \(the stored snapshot did not carry it\)/)).toBeInTheDocument();
    expect(within(list).getByText(/NET-SYN-F: definition at change: not available/)).toBeInTheDocument();
    expect(document.querySelector('[data-definition-status="CAP_REACHED"]')).not.toBeNull();
    expect(document.querySelector('[data-definition-status="UNRESOLVED"]')).not.toBeNull();
    const coverage = screen.getByText(/Object definitions are incomplete: 1 stored, 2 objects not stored because the per-change object cap was reached\./);
    expect(coverage).toHaveAttribute("data-object-coverage", "INCOMPLETE");
    expect(screen.queryByText(/^OK$/)).toBeNull();
    expect(screen.queryByText(/Object definitions are complete/)).toBeNull();
    expect(list.textContent).not.toMatch(/\bOK\b/);
  });

  it("prints what the aiview projection withheld as it came and shows no list for a revision captured before the rows existed", async () => {
    stub(() => json(payload({ rows: [
      withDefinitions({ revisionId: "301", cells: [{ cell: "source", before: null, after: { negated: false, refs: [
        recorded("id-g", "ADDR-SYN-G", { type: "address", values: ["ip-netmask: 198.51.100.0/24", "Withheld in AIView"], protocol: ["Withheld in AIView"] }),
        recorded("id-h", "OBJ-SYN-H", "Withheld in AIView"),
      ] }, fieldStatus: "CHANGED" }] }),
      row({ revisionId: "302" }),
    ] })));
    mount(); await runIt();
    await screen.findByRole("list", { name: "Object definitions at change" });
    expect(screen.getByText(/ADDR-SYN-G: definition at change: type address · protocol Withheld in AIView · values ip-netmask: 198\.51\.100\.0\/24, Withheld in AIView/)).toBeInTheDocument();
    expect(screen.getByText(/OBJ-SYN-H: definition at change: Withheld in AIView/)).toBeInTheDocument();
    expect(document.querySelectorAll('[data-revision="302"] [aria-label="Object definitions at change"]')).toHaveLength(0);
    expect(document.querySelector('[data-revision="302"] [data-object-coverage]')).toBeNull();
  });

  it("counts the incomplete revisions and the objects not stored in the coverage panel, with what each count counts", async () => {
    const base = payload({ rows: [withDefinitions()] });
    stub(() => json({ ...base, coverage: { ...base.coverage, counts: { ...base.coverage.counts, objectCapReachedRows: 1, objectsNotStored: 6 } } }));
    mount(); await runIt();
    expect(await screen.findByText(/1 rows whose object definitions are incomplete \(the per-change object cap was reached\)/)).toBeInTheDocument();
    expect(screen.getByText(/6 objects whose definition at the change was not stored \(the per-change object cap was reached\)/)).toBeInTheDocument();
  });
});

describe("who sees what", () => {
  const ambiguous = row({ revisionId: "202", grade: "AUDIT_AMBIGUOUS", actor: null, ambiguousCount: 3, actorReason: null });

  it("shows the CSV and the candidates to a security_admin session and sends the same parameters to the CSV twin", async () => {
    const calls = stub(url => url.includes("actor-candidates") ? json({ revision: "202", candidates: ["ADMIN-X", "ADMIN-Y"] })
      : url.includes(".csv") ? new Response("a,b", { status: 200 }) : json(payload({ rows: [ambiguous] })));
    URL.createObjectURL = vi.fn(() => "blob:synthetic"); URL.revokeObjectURL = vi.fn();
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
    mount(); await runIt();
    expect(await screen.findByText("3 administrators before the commit")).toBeInTheDocument();
    expect(screen.queryByText(/Masked view \(aiview\)/)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Show candidates" }));
    expect(await screen.findByText("Candidates: ADMIN-X, ADMIN-Y")).toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole("button", { name: "Download CSV" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Download CSV" }));
    await waitFor(() => expect(calls.some(c => c.startsWith("/api/v2/policy/change-investigation.csv?"))).toBe(true));
    const csv = new URL(calls.find(c => c.includes(".csv"))!, "http://synthetic.invalid");
    expect(csv.search).toBe(runUrls(calls)[0].search);
  });

  it("hides the CSV and the candidates from an aiview session and says the view is masked", async () => {
    stub(() => json(payload({ projection: "MASKED", rows: [ambiguous] })));
    mount(); await runIt();
    expect(await screen.findByText(/Masked view \(aiview\)/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Download CSV" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Show candidates" })).toBeNull();
    expect(screen.getByText("3 administrators before the commit")).toBeInTheDocument();
  });

  it("answers a 403 with the restricted panel", async () => {
    stub(() => json({ error: "FORBIDDEN" }, 403));
    mount(); await runIt();
    expect(await screen.findByText("This account cannot view or change it.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Run investigation" })).toBeNull();
  });

  it("says Withheld in AIView when the candidates are refused", async () => {
    stub(url => url.includes("actor-candidates") ? json({ error: "WITHHELD_IN_AIVIEW" }, 403) : json(payload({ rows: [ambiguous] })));
    mount(); await runIt();
    fireEvent.click(await screen.findByRole("button", { name: "Show candidates" }));
    expect(await screen.findByText("Withheld in AIView")).toBeInTheDocument();
  });
});

describe("the related changes panel", () => {
  const rowA = row({ revisionId: "11", ruleName: "RULE-ALPHA-01", changeType: "removed", ruleKey: "uuid:a" });
  const rowB = row({ revisionId: "12", ruleName: "RULE-CHARLIE-03", changeType: "added", ruleKey: "uuid:c" });
  const rowC = row({ revisionId: "13", ruleName: "RULE-DELTA-04", changeType: "added", ruleKey: "uuid:d" });
  const label = "Possible split/merge: a reference-level hypothesis. Not attribution. Not a traffic delta: rule order, overlapping rules and object contents are not evaluated.";

  it("renders a SPLIT HIGH hypothesis with its label, the rule names looked up by revision id and the competing and name-derived notes", async () => {
    stub(() => json(payload({ rows: [rowA, rowB, rowC], hypotheses: { status: "EVALUATED", label, counts: { candidateRows: 3, hypotheses: 1, notEvaluable: 0 }, items: [{
      kind: "SPLIT", confidence: "HIGH", policyId: "pol-a", batchObservedAt: "2026-10-09T10:00:00Z", fromRevisionIds: ["11"], toRevisionIds: ["12", "13"],
      cells: [{ cell: "source", state: "EXACT" }, { cell: "service", state: "REFS_DROPPED" }], competingHypotheses: 2, nameDerivedIdentity: true, reason: null }] } })));
    mount(); await runIt();
    const panel = await screen.findByRole("region", { name: "Related changes" });
    expect(within(panel).getByText(label)).toBeInTheDocument();
    expect(within(panel).getByText(/Possible split · confidence HIGH · POLICY-A · batch observed 2 h ago/)).toBeInTheDocument();
    expect(within(panel).getByText("From: RULE-ALPHA-01 (removed)")).toBeInTheDocument();
    expect(within(panel).getByText("Into: RULE-CHARLIE-03 (added); RULE-DELTA-04 (added)")).toBeInTheDocument();
    expect(within(panel).getByText(/Source: EXACT: the same objects on both sides · Service: REFS_DROPPED/)).toBeInTheDocument();
    expect(within(panel).getByText(/competing hypotheses: 2/)).toBeInTheDocument();
    expect(within(panel).getByText("object identity is name-derived")).toBeInTheDocument();
    // The rows are never merged or removed by a hypothesis.
    expect(within(screen.getByRole("table", { name: "Policy change investigation rows" })).getAllByRole("row")).toHaveLength(4);
  });

  it("prints NOT_EVALUABLE with its reason word, and says NOT EVALUATED when the budget was exceeded", async () => {
    stub(() => json(payload({ rows: [rowA], hypotheses: { status: "EVALUATED", label, items: [{ kind: "NOT_EVALUABLE", confidence: null, policyId: "pol-a", batchObservedAt: "2026-10-09T10:00:00Z",
      fromRevisionIds: ["11"], toRevisionIds: [], cells: [], competingHypotheses: 0, nameDerivedIdentity: false, reason: "ANY_CELL" }] } })));
    mount(); await runIt();
    expect(await screen.findByText(/NOT_EVALUABLE: a compared cell is “any”/)).toBeInTheDocument();
    cleanup();
    stub(() => json(payload({ rows: [rowA], hypotheses: { status: "NOT_EVALUATED_BUDGET", label, items: [], counts: { candidateRows: 250, hypotheses: 0, notEvaluable: 0 } } })));
    mount(); await runIt();
    expect(await screen.findByText(/NOT EVALUATED: more than 200 candidate rows in one batch/)).toBeInTheDocument();
    expect(screen.queryByText(/No split or merge hypothesis was formed/)).toBeNull();
  });

  it("prints nothing when the response has no hypotheses key", async () => {
    stub(() => json(payload()));
    mount(); await runIt();
    await screen.findByRole("region", { name: "Coverage" });
    expect(screen.queryByRole("region", { name: "Related changes" })).toBeNull();
    expect(screen.queryByText(/Possible split/)).toBeNull();
  });
});

describe("the Changes screen", () => {
  it("offers the investigation as its fourth view, writes it to the address and reads the catalog it already reads", async () => {
    const calls = stub(url => url.endsWith("/api/v2/policy/devices") ? json({ policies: [policyA], devices })
      : url.includes("/api/v2/changes/feed") ? json({ events: [], coverage: [], page: 1, page_size: 50, total: 0 }) : json({}));
    render(themed(<ChangesScreen />));
    const tabs = screen.getByRole("tablist", { name: "Changes views" });
    expect(within(tabs).getAllByRole("tab").map(t => t.textContent)).toEqual(["Timeline", "Policy rule revisions", "Policy installation status", "Policy change investigation"]);
    fireEvent.click(within(tabs).getByRole("tab", { name: "Policy change investigation" }));
    expect(new URLSearchParams(window.location.search).get("view")).toBe("investigation");
    expect(await screen.findByRole("checkbox", { name: /POLICY-A/ })).toBeInTheDocument();
    expect(calls.some(c => c.includes("change-investigation"))).toBe(false);
  });

  it("opens on the investigation from ?view=investigation", () => {
    window.history.replaceState(null, "", "/?screen=changes&view=investigation");
    stub(() => json({ policies: [], devices: [] }));
    render(themed(<ChangesScreen />));
    expect(screen.getByRole("tab", { name: "Policy change investigation" })).toHaveAttribute("aria-selected", "true");
  });
});
