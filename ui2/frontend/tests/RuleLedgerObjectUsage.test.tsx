import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { downloadText } from "../src/ui-kit/csv";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { LEDGER_ROW_STEP, RuleLedgerObjectUsage } from "../src/product-modules/policy/RuleLedgerObjectUsage";
import { RuleDetailPanel } from "../src/product-modules/policy/PolicyRuleViewer";
import { calendarFactsLine, dayText, earlierRemovedSameNameLine, ledgerReasonWords, ledgerStateWords, memberSinceLine, noYearEndSentence, notSeenWindowLine, observationLine } from "../src/product-modules/policy/ledgerObjectWords";
import type { PolicyMetadata, PolicyObject, PolicyRule, PolicySection, RuleLedgerDetail, RuleLedgerMember } from "../src/auth/adminApi";

const member = (over: Partial<RuleLedgerMember>): RuleLedgerMember => ({
  dimension: "source", objectId: "o-1", name: "OBJ-ADDRESS-01", parentId: null, depth: 0, ledgerState: "USED", ledgerReason: null, ledgerObservation: null,
  notSeenCoveredDays: null, ledgerFirstSeen: "2026-10-01", ledgerLastSeen: "2026-11-28", daysSeen: 12, flowCount: 4321, ledgerMemberSince: "2026-09-01", ledgerRemovedOn: null, ...over,
});
const detail = (over: Partial<RuleLedgerDetail> = {}): RuleLedgerDetail => ({
  policyId: "policy-1", ruleId: "rule-1", ruleName: "OBJ-RULE-01", vendor: "CP", ledgerKeyed: true, identityFallback: false,
  ledgerState: "NOT_SEEN", ledgerReason: null, ledgerObservation: "UNDER_OBSERVATION", notSeenCoveredDays: 3,
  ledgerFirstSeen: "2026-10-01", ledgerLastSeen: "2026-11-28", daysSeen: 12, flowCount: 4321,
  coveredDays: 120, calendarSpanDays: 150, countedWords: ["COVERED"], coverageDays: 150, lastCoveredDay: "2026-11-30", latestCoverageWord: "COVERED",
  candidateAfterCoveredDays: 90, memberCounts: { USED: 1, NOT_SEEN: 2, NOT_AUDITABLE: 1, UNKNOWN: 1 }, candidateMembers: 1,
  members: [
    member({}),
    member({ objectId: "o-2", name: "OBJ-ADDRESS-02", ledgerState: "NOT_SEEN", ledgerObservation: "UNDER_OBSERVATION", notSeenCoveredDays: 89, ledgerLastSeen: null, ledgerFirstSeen: null, daysSeen: 0, flowCount: 0 }),
    member({ objectId: "o-3", name: "OBJ-ADDRESS-03", ledgerState: "NOT_SEEN", ledgerObservation: "CANDIDATE", notSeenCoveredDays: 90, ledgerLastSeen: null, ledgerFirstSeen: null, daysSeen: 0, flowCount: 0 }),
    member({ objectId: "o-4", name: "ANY", dimension: "destination", ledgerState: "NOT_AUDITABLE", ledgerReason: "any", ledgerLastSeen: null, ledgerFirstSeen: null, daysSeen: 0, flowCount: 0 }),
    member({ objectId: "o-5", name: "OBJ-SERVICE-01", dimension: "service", ledgerState: "UNKNOWN", ledgerReason: "rule does not log", ledgerLastSeen: null, ledgerFirstSeen: null, daysSeen: 0, flowCount: 0 }),
  ],
  membersNotShown: 0, membersNotShownIsLowerBound: false, removedMembers: [], ...over,
});
vi.mock("../src/ui-kit/csv", async importOriginal => ({ ...(await importOriginal<typeof import("../src/ui-kit/csv")>()), downloadText: vi.fn() }));
function mount(element: React.ReactNode) { return render(<ThemeProvider theme={m3Theme}>{element}</ThemeProvider>); }
const answer = (body: unknown, status = 200) => vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(body), { status })));
afterEach(() => { vi.unstubAllGlobals(); vi.useRealTimers(); vi.mocked(downloadText).mockClear(); });

it("shows loading, then the per-object rows with the closed words, days and the two D1 lines", async () => {
  answer(detail());
  mount(<RuleLedgerObjectUsage policyId="policy-1" ruleId="rule-1" />);
  expect(screen.getByRole("status")).toHaveTextContent("Loading what the uploaded logs say");
  expect(await screen.findByRole("heading", { name: "Seen in logs, per object" })).toBeInTheDocument();
  expect(String(vi.mocked(fetch).mock.calls[0][0])).toBe("/api/v2/policy/policies/policy-1/rule-usage-ledger/rule-detail?rule=rule-1");
  const summary = document.querySelector("[data-ledger-summary]")!;
  expect(summary).toHaveTextContent("120 covered days (days on which every gateway was uploaded and the rule logs) over a calendar span of 150 days · last covered day 2026-11-30");
  const used = document.querySelector('[data-object="o-1"]') as HTMLElement;
  expect(used).toHaveAttribute("data-state", "USED");
  expect(used.querySelector('[data-cell="last-seen"]')).toHaveTextContent("2026-11-28");
  expect(used.querySelector('[data-cell="days-seen"]')).toHaveTextContent("12");
  expect(used.querySelector('[data-cell="flows"]')).toHaveTextContent("4,321");
  expect(within(document.querySelector('[data-object="o-2"]') as HTMLElement).getByText("Under observation, not seen for 89 covered days")).toBeInTheDocument();
  expect(within(document.querySelector('[data-object="o-3"]') as HTMLElement).getByText("Not seen for 90 covered days - candidate")).toBeInTheDocument();
  expect(document.querySelector("[data-ledger-counts]")).toHaveTextContent("1 seen · 2 not seen (1 candidate at 90 covered days or more) · 1 not auditable · 1 UNKNOWN");
});

it("never words UNKNOWN or NOT_AUDITABLE like not seen or not used, and says why", async () => {
  answer(detail());
  mount(<RuleLedgerObjectUsage policyId="policy-1" ruleId="rule-1" />);
  await screen.findByRole("heading", { name: "Seen in logs, per object" });
  const unknown = document.querySelector('[data-object="o-5"]') as HTMLElement;
  expect(unknown).toHaveTextContent("UNKNOWN");
  expect(unknown).toHaveTextContent("The rule does not log, so its objects cannot be audited from logs.");
  expect(unknown.textContent).not.toMatch(/not seen|unused|not used|candidate/i);
  expect(unknown.querySelector("[data-ledger-observation]")).toBeNull();
  const any = document.querySelector('[data-object="o-4"]') as HTMLElement;
  expect(any.textContent).toMatch(/Not auditable/);
  expect(any.textContent).not.toMatch(/not seen|candidate/i);
  expect(observationLine(member({ ledgerState: "UNKNOWN", notSeenCoveredDays: 200, ledgerObservation: "CANDIDATE" }))).toBe("");
  expect(observationLine(member({ ledgerState: "NOT_AUDITABLE", notSeenCoveredDays: 200, ledgerObservation: "CANDIDATE" }))).toBe("");
});

it("says UNKNOWN for a rule with no uploaded day and keeps the counter wording out of it", async () => {
  answer(detail({ ledgerState: "UNKNOWN", ledgerReason: "no day uploaded for this policy", ledgerObservation: null, notSeenCoveredDays: null, coveredDays: 0, calendarSpanDays: 0, lastCoveredDay: null,
    memberCounts: { USED: 0, NOT_SEEN: 0, NOT_AUDITABLE: 0, UNKNOWN: 1 }, candidateMembers: 0,
    members: [member({ ledgerState: "UNKNOWN", ledgerReason: "no day uploaded for this policy", ledgerFirstSeen: null, ledgerLastSeen: null, daysSeen: 0, flowCount: 0 })] }));
  mount(<RuleLedgerObjectUsage policyId="policy-1" ruleId="rule-1" />);
  await screen.findByRole("heading", { name: "Seen in logs, per object" });
  expect(document.querySelector("[data-ledger-rule-reason]")).toHaveTextContent("No log day has been uploaded for this policy, so nothing is known about its objects.");
  expect(document.querySelector("[data-ledger-summary]")).toHaveTextContent("0 covered days");
  expect(document.querySelector("[data-ledger-summary]")).toHaveTextContent("no covered day yet");
  expect(document.querySelector("[data-ledger-summary]")).toHaveTextContent("Rule: UNKNOWN");
  expect(screen.getByRole("heading").textContent).not.toMatch(/Last hit/);
  expect(document.querySelector('[data-cell="days-seen"]')).toHaveTextContent("—");
});

it("shows an error and an empty state, each in its own words", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ error: "NOT_FOUND" }), { status: 404 })));
  const first = mount(<RuleLedgerObjectUsage policyId="policy-1" ruleId="rule-1" />);
  expect(await screen.findByRole("alert")).toHaveTextContent("The ledger holds no detail for this rule");
  first.unmount();
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ error: "POLICY_BUSY" }), { status: 503 })));
  const second = mount(<RuleLedgerObjectUsage policyId="policy-1" ruleId="rule-1" />);
  expect(await screen.findByRole("alert")).toHaveTextContent("busy");
  second.unmount();
  vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("offline"); }));
  const third = mount(<RuleLedgerObjectUsage policyId="policy-1" ruleId="rule-1" />);
  expect(await screen.findByRole("alert")).toHaveTextContent("could not be loaded");
  third.unmount();
  answer(detail({ ledgerState: "UNKNOWN", ledgerReason: null, members: [], removedMembers: [], memberCounts: {}, candidateMembers: 0 }));
  mount(<RuleLedgerObjectUsage policyId="policy-1" ruleId="rule-1" />);
  expect(await screen.findByText("The ledger lists no object for this rule.")).toBeInTheDocument();
});

it("caps a long list with +N more and counts what the server did not list", async () => {
  const many = Array.from({ length: LEDGER_ROW_STEP + 25 }, (_, i) => member({ objectId: `bulk-${i}`, name: `OBJ-BULK-${i}` }));
  answer(detail({ members: many, membersNotShown: 7, membersNotShownIsLowerBound: true, memberCounts: { USED: many.length } }));
  mount(<RuleLedgerObjectUsage policyId="policy-1" ruleId="rule-1" />);
  await screen.findByRole("heading", { name: "Seen in logs, per object" });
  expect(document.querySelectorAll("tbody tr")).toHaveLength(LEDGER_ROW_STEP);
  expect(screen.getByRole("button", { name: "+25 more" })).toBeInTheDocument();
  expect(document.querySelector("[data-ledger-unlisted]")).toHaveTextContent("+7 or more more not listed by the server");
  fireEvent.click(screen.getByRole("button", { name: "+25 more" }));
  expect(document.querySelectorAll("tbody tr")).toHaveLength(LEDGER_ROW_STEP + 25);
  expect(screen.queryByRole("button", { name: /more$/ })).toBeNull();
});

it("lists a removed member apart with its history", async () => {
  answer(detail({ removedMembers: [member({ objectId: "gone", name: "OBJ-ADDRESS-09", ledgerState: "REMOVED_FROM_RULE", ledgerRemovedOn: "2026-11-10", ledgerLastSeen: "2026-10-30", daysSeen: 3, flowCount: 77 })] }));
  mount(<RuleLedgerObjectUsage policyId="policy-1" ruleId="rule-1" />);
  const removed = await screen.findByText("Removed from the rule · history kept");
  const row = removed.parentElement!.querySelector("tbody tr")!;
  expect(row).toHaveTextContent("OBJ-ADDRESS-09"); expect(row).toHaveTextContent("Removed from rule");
  expect(row).toHaveTextContent("2026-11-10"); expect(row).toHaveTextContent("2026-10-30"); expect(row).toHaveTextContent("77");
});

it("shows the first uploaded day each object was in the rule, and says not recorded where the server sent none", async () => {
  answer(detail({
    members: [member({ ledgerMemberSince: "2026-10-01" }), member({ objectId: "o-2", name: "OBJ-ADDRESS-02", ledgerMemberSince: null })],
    removedMembers: [member({ objectId: "gone", name: "OBJ-ADDRESS-09", ledgerState: "REMOVED_FROM_RULE", ledgerRemovedOn: "2026-11-10", ledgerMemberSince: "2026-09-20" }),
      member({ objectId: "gone-2", name: "OBJ-ADDRESS-10", ledgerState: "REMOVED_FROM_RULE", ledgerRemovedOn: "2026-11-11", ledgerMemberSince: null })],
  }));
  mount(<RuleLedgerObjectUsage policyId="policy-1" ruleId="rule-1" />);
  await screen.findByRole("heading", { name: "Seen in logs, per object" });
  const cell = (id: string) => document.querySelector(`[data-object="${id}"] [data-cell="member-since"]`) as HTMLElement;
  expect(cell("o-1")).toHaveTextContent("2026-10-01");
  expect(cell("o-2")).toHaveTextContent("not recorded");
  expect(cell("o-2").textContent).not.toMatch(/\d{4}-\d{2}-\d{2}/);
  expect(screen.getAllByTitle(/first uploaded day on which the object was in the rule; it restarts/).length).toBeGreaterThanOrEqual(2);
  const rows = document.querySelectorAll("[data-ledger-removed] tbody tr");
  expect(rows[0]).toHaveTextContent("2026-09-20"); expect(rows[0]).toHaveTextContent("2026-11-10");
  expect(rows[1]).toHaveTextContent("not recorded"); expect(rows[1].textContent).not.toContain("2026-09");
  expect(memberSinceLine({ ledgerMemberSince: "2026-10-01" })).toBe("In the rule since 2026-10-01");
  expect(memberSinceLine({ ledgerMemberSince: null })).toBe("Since: not recorded");
  expect(memberSinceLine({ ledgerMemberSince: "garbage" })).toBe("Since: not recorded");
});

it("words the states and reasons from the closed sets and leaves an unlisted phrase as received", () => {
  expect(ledgerStateWords("USED").word).toBe("Seen");
  expect(ledgerStateWords("nonsense").word).toBe("UNKNOWN");
  expect(ledgerReasonWords("rule does not log")).toContain("does not log");
  expect(ledgerReasonWords("a phrase nobody listed")).toBe("A phrase nobody listed.");
  expect(ledgerReasonWords(null)).toBe("No reason was given by the server.");
  expect(dayText("2026-11-30")).toBe("2026-11-30"); expect(dayText("yesterday")).toBe("—"); expect(dayText(null)).toBe("—");
  expect(observationLine(member({ ledgerState: "NOT_SEEN", ledgerObservation: "UNDER_OBSERVATION", notSeenCoveredDays: 1 }))).toBe("Under observation, not seen for 1 covered day");
});

it("is mounted in the rule detail under its own heading, apart from the counter Last hit", async () => {
  answer(detail());
  const metadata: PolicyMetadata = { id: "policy-1", name: "OBJ-POLICY-01", sourceId: "source-1", sourceName: "MGR-BRAVO-01", vendor: "CP", containerId: "domain-1", containerName: "DOM-TANGO-01", collectedAt: "2026-10-02T00:00:00Z", artefactRef: "artifact-1", targets: [] };
  const empty = { refs: [], negated: false };
  const rule: PolicyRule = { id: "rule-1", uuid: "uuid-1", name: "OBJ-RULE-01", number: 1, enabled: true, source: empty, destination: empty, service: empty, application: empty, action: "Accept", comment: "", log: "Log", extras: {} };
  const section: PolicySection = { id: "section-1", name: "OBJ-SECTION-01", source: "CP access layer", parentRuleId: null, rules: [rule], total: 1 };
  mount(<RuleDetailPanel rule={rule} section={section} metadata={metadata} objects={new Map<string, PolicyObject>()} openObject={vi.fn()} />);
  expect(await screen.findByRole("heading", { name: "Seen in logs, per object" })).toBeInTheDocument();
  expect(String(vi.mocked(fetch).mock.calls.find(call => String(call[0]).includes("rule-usage-ledger"))![0])).toContain("/policies/policy-1/rule-usage-ledger/rule-detail?rule=rule-1");
  // The counter keeps its own labels; the ledger section never reuses them as a heading.
  expect(screen.queryByRole("heading", { name: /Last hit/ })).toBeNull();
});

const EXPORT = { name: "Export seen in logs per object as CSV" };

it("offers Export CSV only once the detail is loaded, not while loading or on error", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ error: "NOT_FOUND" }), { status: 404 })));
  const failed = mount(<RuleLedgerObjectUsage policyId="policy-1" ruleId="rule-1" />);
  expect(screen.queryByRole("button", EXPORT)).toBeNull();
  await screen.findByRole("alert");
  expect(screen.queryByRole("button", EXPORT)).toBeNull();
  failed.unmount();
  answer(detail());
  mount(<RuleLedgerObjectUsage policyId="policy-1" ruleId="rule-1" />);
  expect(screen.queryByRole("button", EXPORT)).toBeNull();
  expect(await screen.findByRole("button", EXPORT)).toHaveTextContent("Export CSV");
  expect(downloadText).not.toHaveBeenCalled();
});

it("downloads one file with every member the server sent, not only the rows drawn, and does not refetch", async () => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date("2026-12-05T09:30:00Z"));
  const many = Array.from({ length: LEDGER_ROW_STEP + 25 }, (_, i) => member({ objectId: `bulk-${i}`, name: `OBJ-BULK-${i}` }));
  answer(detail({ members: many, membersNotShown: 7, membersNotShownIsLowerBound: true, memberCounts: { USED: many.length } }));
  mount(<RuleLedgerObjectUsage policyId="policy-1" ruleId="rule-1" />);
  const button = await screen.findByRole("button", EXPORT);
  expect(document.querySelectorAll("tbody tr")).toHaveLength(LEDGER_ROW_STEP);
  const fetches = vi.mocked(fetch).mock.calls.length;
  fireEvent.click(button);
  expect(downloadText).toHaveBeenCalledTimes(1);
  const [fileName, body] = vi.mocked(downloadText).mock.calls[0] as [string, string];
  expect(fileName).toBe("rule-usage-rule-1-2026-12-05.csv");
  expect(body.startsWith("Row type,Policy id,Rule id,Rule name,Object kind,Object,")).toBe(true);
  expect(body).toContain(`OBJ-BULK-${LEDGER_ROW_STEP + 24}`);
  expect(body.split("\r\n").filter(line => line.startsWith("OBJECT,"))).toHaveLength(LEDGER_ROW_STEP + 25);
  expect(body).toContain("7 or more more objects were not listed by the server");
  expect(document.querySelectorAll("tbody tr")).toHaveLength(LEDGER_ROW_STEP);
  expect(vi.mocked(fetch).mock.calls.length).toBe(fetches);
});

it("offers the export for a rule with no listed object, and it carries the note", async () => {
  answer(detail({ members: [], removedMembers: [], memberCounts: {}, candidateMembers: 0 }));
  mount(<RuleLedgerObjectUsage policyId="policy-1" ruleId="rule-1" />);
  fireEvent.click(await screen.findByRole("button", EXPORT));
  const body = vi.mocked(downloadText).mock.calls[0][1] as string;
  expect(body.split("\r\n").filter(Boolean)).toHaveLength(3);
  expect(body).toContain("NOTE,policy-1,rule-1,OBJ-RULE-01");
  expect(body).toContain("The server sent no coverage days for this rule");
});

const coverageDetail = () => detail({
  coverageDayList: [
    { day: "2026-11-30", word: "COVERED", missingGateways: 0, basis: "SNAPSHOT_IN_FORCE" },
    { day: "2026-11-29", word: "PARTIAL_GATEWAYS", missingGateways: 2, basis: "SNAPSHOT_IN_FORCE" },
    { day: "2026-11-28", word: "COUNTER_COVERED", missingGateways: 0, basis: "SNAPSHOT_NEAREST" },
    { day: "2026-11-27", word: "NOT_LOGGED", missingGateways: 0, basis: "SNAPSHOT_IN_FORCE" },
  ],
  coverageDayListNotShown: 10,
  coverageWordCounts: { COVERED: 62, PARTIAL_GATEWAYS: 9, NOT_LOGGED: 3, COUNTER_COVERED: 1 },
});

it("says what the coverage histogram counts, with every word in plain language", async () => {
  answer(coverageDetail());
  mount(<RuleLedgerObjectUsage policyId="policy-1" ruleId="rule-1" />);
  await screen.findByRole("heading", { name: "Seen in logs, per object" });
  const text = document.querySelector("[data-coverage-counts]")!.textContent!;
  expect(text).toContain("Days on record (days the ledger holds a coverage word for this rule): 62 covered · 1 covered by counters (covered by a hit counter, not counted as a covered day yet) · 9 partial gateways (not every gateway of the rule was uploaded) · 3 rule not logging (the rule does not log)");
});

it("draws one cell per day, oldest left, with the word as text in aria-label and title; only COVERED looks counted", async () => {
  answer(coverageDetail());
  mount(<RuleLedgerObjectUsage policyId="policy-1" ruleId="rule-1" />);
  await screen.findByRole("heading", { name: "Seen in logs, per object" });
  const cells = Array.from(document.querySelectorAll("[data-coverage-days] [data-day]")) as HTMLElement[];
  expect(cells.map(cell => cell.dataset.day)).toEqual(["2026-11-27", "2026-11-28", "2026-11-29", "2026-11-30"]);
  expect(screen.getByLabelText("2026-11-30: covered")).toHaveAttribute("data-counted", "true");
  const partial = screen.getByLabelText("2026-11-29: partial gateways, 2 gateways missing");
  expect(partial).toHaveAttribute("title", "2026-11-29: partial gateways, 2 gateways missing");
  expect(partial).toHaveAttribute("data-counted", "false");
  expect(screen.getByLabelText("2026-11-27: rule not logging")).toHaveAttribute("data-counted", "false");
  expect(cells.filter(cell => cell.dataset.counted === "true")).toHaveLength(1);
});

it("never draws a counter-covered day as covered and marks a nearest-snapshot day", async () => {
  answer(coverageDetail());
  mount(<RuleLedgerObjectUsage policyId="policy-1" ruleId="rule-1" />);
  await screen.findByRole("heading", { name: "Seen in logs, per object" });
  const counter = screen.getByLabelText("2026-11-28: covered by counters, attributed to the nearest earlier snapshot");
  expect(counter).toHaveAttribute("data-counted", "false");
  expect(counter).toHaveAttribute("data-basis", "SNAPSHOT_NEAREST");
  expect(screen.getByLabelText("2026-11-30: covered")).toHaveAttribute("data-basis", "SNAPSHOT_IN_FORCE");
});

it("prints +N older days and an unknown word is never drawn as counted", async () => {
  answer({ ...coverageDetail(), coverageDayList: [{ day: "2026-11-30", word: "SURPRISE", missingGateways: 0, basis: null }], coverageWordCounts: { SURPRISE: 1 } });
  mount(<RuleLedgerObjectUsage policyId="policy-1" ruleId="rule-1" />);
  await screen.findByRole("heading", { name: "Seen in logs, per object" });
  expect(document.querySelector("[data-coverage-older]")).toHaveTextContent("+10 older days");
  expect(screen.getByLabelText("2026-11-30: unknown word SURPRISE")).toHaveAttribute("data-counted", "false");
});

it("prints that no coverage day is recorded for an empty list", async () => {
  answer(detail({ coverageDayList: [], coverageDayListNotShown: 0, coverageWordCounts: {} }));
  mount(<RuleLedgerObjectUsage policyId="policy-1" ruleId="rule-1" />);
  await screen.findByRole("heading", { name: "Seen in logs, per object" });
  expect(document.querySelector("[data-coverage-empty]")).toHaveTextContent("No coverage day is recorded for this rule.");
  expect(document.querySelector("[data-coverage-days]")).toBeNull();
});

it("draws no strip and no error for an answer from a server without the coverage keys", async () => {
  answer(detail());
  mount(<RuleLedgerObjectUsage policyId="policy-1" ruleId="rule-1" />);
  await screen.findByRole("heading", { name: "Seen in logs, per object" });
  expect(document.querySelector("[data-coverage-days]")).toBeNull();
  expect(document.querySelector("[data-coverage-empty]")).toBeNull();
  expect(screen.queryByRole("alert")).toBeNull();
  expect(document.querySelector("[data-ledger-summary]")).not.toBeNull();
});

it("shows, beside a not-seen count, its window and calendar facts as words, and the no-year-end sentence only without a year end", async () => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date("2026-12-05T10:00:00Z"));
  answer(detail({ members: [
    member({ objectId: "o-2", name: "OBJ-ADDRESS-02", ledgerState: "NOT_SEEN", ledgerObservation: "CANDIDATE", notSeenCoveredDays: 91, ledgerLastSeen: null, ledgerFirstSeen: null, daysSeen: 0, flowCount: 0,
      notSeenWindowFrom: "2026-09-01", notSeenWindowTo: "2026-11-30", calendarFacts: { monthEnd: true, quarterEnd: true, yearEnd: false, spanDays: 91 } }),
    member({ objectId: "o-3", name: "OBJ-ADDRESS-03", ledgerState: "NOT_SEEN", ledgerObservation: "UNDER_OBSERVATION", notSeenCoveredDays: 30, ledgerLastSeen: null, ledgerFirstSeen: null, daysSeen: 0, flowCount: 0,
      notSeenWindowFrom: "2026-12-01", notSeenWindowTo: "2027-01-10", calendarFacts: { monthEnd: true, quarterEnd: true, yearEnd: true, spanDays: 41 } }),
    member({ objectId: "o-4", name: "OBJ-ADDRESS-04", ledgerState: "NOT_SEEN", ledgerObservation: "UNDER_OBSERVATION", notSeenCoveredDays: 3, ledgerLastSeen: null, ledgerFirstSeen: null, daysSeen: 0, flowCount: 0,
      notSeenWindowFrom: "2026-11-02", notSeenWindowTo: "2026-11-05", calendarFacts: { monthEnd: false, quarterEnd: false, yearEnd: false, spanDays: 4 } }),
  ] }));
  mount(<RuleLedgerObjectUsage policyId="policy-1" ruleId="rule-1" />);
  await screen.findByRole("heading", { name: "Seen in logs, per object" });
  const first = document.querySelector('[data-object="o-2"]') as HTMLElement;
  expect(first.querySelector("[data-ledger-window]")).toHaveTextContent("2026-09-01 - 2026-11-30, 91 calendar days");
  expect(first.querySelector("[data-ledger-calendar-facts]")).toHaveTextContent("Contains a month end, a quarter end; no year end");
  expect(first.querySelector("[data-ledger-no-year-end]")).toHaveTextContent("This window does not contain a year end; a yearly job would not show in it.");
  const second = document.querySelector('[data-object="o-3"]') as HTMLElement;
  expect(second.querySelector("[data-ledger-calendar-facts]")).toHaveTextContent("Contains a month end, a quarter end, a year end");
  expect(second.querySelector("[data-ledger-no-year-end]")).toBeNull();
  const third = document.querySelector('[data-object="o-4"]') as HTMLElement;
  expect(third.querySelector("[data-ledger-calendar-facts]")).toHaveTextContent("No month end, quarter end, year end");
  expect(third.querySelector("[data-ledger-no-year-end]")).not.toBeNull();
  expect(first.textContent).not.toMatch(/probab|%/i);
});

it("shows no window, no facts and no no-year-end sentence for a member without a window", async () => {
  answer(detail({ members: [
    member({ objectId: "o-2", name: "OBJ-ADDRESS-02", ledgerState: "NOT_SEEN", ledgerObservation: "UNDER_OBSERVATION", notSeenCoveredDays: 5, notSeenWindowFrom: null, notSeenWindowTo: null, calendarFacts: null }),
    member({ objectId: "o-3", name: "OBJ-ADDRESS-03", ledgerState: "UNKNOWN", ledgerReason: "rule does not log", notSeenWindowFrom: null, notSeenWindowTo: null, calendarFacts: null }),
    member({ objectId: "o-1" }),
  ] }));
  mount(<RuleLedgerObjectUsage policyId="policy-1" ruleId="rule-1" />);
  await screen.findByRole("heading", { name: "Seen in logs, per object" });
  for (const id of ["o-1", "o-2", "o-3"]) {
    const row = document.querySelector(`[data-object="${id}"]`) as HTMLElement;
    expect(row.querySelector("[data-ledger-window]")).toBeNull();
    expect(row.querySelector("[data-ledger-calendar-facts]")).toBeNull();
    expect(row.querySelector("[data-ledger-no-year-end]")).toBeNull();
    expect(row.textContent).not.toMatch(/year end/i);
  }
});

it("words the window helpers only for a NOT_SEEN entry that has a window", () => {
  const window = { notSeenWindowFrom: "2026-09-01", notSeenWindowTo: "2026-11-30", calendarFacts: { monthEnd: true, quarterEnd: true, yearEnd: false, spanDays: 91 } } as const;
  expect(notSeenWindowLine({ ledgerState: "NOT_SEEN", ...window })).toBe("2026-09-01 - 2026-11-30, 91 calendar days");
  expect(calendarFactsLine({ ledgerState: "NOT_SEEN", ...window })).toBe("contains a month end, a quarter end; no year end");
  expect(noYearEndSentence({ ledgerState: "NOT_SEEN", ...window })).toContain("does not contain a year end");
  expect(calendarFactsLine({ ledgerState: "USED", ...window })).toBe("");
  expect(calendarFactsLine({ ledgerState: "NOT_SEEN", notSeenWindowFrom: null, notSeenWindowTo: null, calendarFacts: null })).toBe("");
  expect(calendarFactsLine({ ledgerState: "NOT_SEEN", notSeenWindowFrom: "2026-09-01", notSeenWindowTo: "bad", calendarFacts: window.calendarFacts })).toBe("");
  expect(noYearEndSentence({ ledgerState: "NOT_SEEN", notSeenWindowFrom: null, notSeenWindowTo: null, calendarFacts: null })).toBe("");
  expect(notSeenWindowLine({ ledgerState: "UNKNOWN", ...window })).toBe("");
});

it("says, as presentation only, that a removed rule had this name: the day, a plural-safe count, no name, no history", async () => {
  answer(detail({ earlierRemovedRuleSameName: { removedOn: "2026-11-03", count: 2 } }));
  const first = mount(<RuleLedgerObjectUsage policyId="policy-1" ruleId="rule-1" />);
  await screen.findByRole("heading", { name: "Seen in logs, per object" });
  const line = document.querySelector("[data-ledger-same-name]") as HTMLElement;
  expect(line).toHaveTextContent("A removed rule had this name (removed on 2026-11-03; 2 removed rules with this name). It is a different rule: its usage history is not carried over, so this rule starts under observation.");
  expect(line.closest("[role=alert]")).toBeNull();
  expect(document.querySelectorAll("[data-ledger-same-name]")).toHaveLength(1);
  // The rows are the same ones the answer lists: the hint adds no member and no count.
  expect(document.querySelectorAll("tbody tr")).toHaveLength(5);
  expect(document.querySelector("[data-ledger-counts]")).toHaveTextContent("1 seen · 2 not seen");
  first.unmount();
  answer(detail({ earlierRemovedRuleSameName: { removedOn: "2026-11-03", count: 1 } }));
  mount(<RuleLedgerObjectUsage policyId="policy-1" ruleId="rule-1" />);
  await screen.findByRole("heading", { name: "Seen in logs, per object" });
  expect(document.querySelector("[data-ledger-same-name]")).toHaveTextContent("A removed rule had this name (removed on 2026-11-03). It is a different rule");
  expect(document.querySelector("[data-ledger-same-name]")!.textContent).not.toMatch(/removed rules with/);
});

it("shows no same-name line when the key is absent or null, and none for a value that is not a ledger day and a count", async () => {
  for (const over of [{}, { earlierRemovedRuleSameName: null }, { earlierRemovedRuleSameName: { removedOn: "yesterday", count: 2 } }, { earlierRemovedRuleSameName: { removedOn: "2026-11-03", count: 0 } }]) {
    answer(detail(over));
    const view = mount(<RuleLedgerObjectUsage policyId="policy-1" ruleId="rule-1" />);
    await screen.findByRole("heading", { name: "Seen in logs, per object" });
    expect(document.querySelector("[data-ledger-same-name]")).toBeNull();
    view.unmount();
  }
  expect(earlierRemovedSameNameLine(undefined)).toBe("");
  expect(earlierRemovedSameNameLine({ removedOn: "2026-11-03", count: 1.5 })).toBe("");
});

it("shows the same-name line also when the ledger lists no object for the rule", async () => {
  answer(detail({ ledgerState: "UNKNOWN", ledgerReason: null, members: [], removedMembers: [], memberCounts: {}, candidateMembers: 0, earlierRemovedRuleSameName: { removedOn: "2026-11-03", count: 3 } }));
  mount(<RuleLedgerObjectUsage policyId="policy-1" ruleId="rule-1" />);
  expect(await screen.findByText("The ledger lists no object for this rule.")).toBeInTheDocument();
  expect(document.querySelector("[data-ledger-same-name]")).toHaveTextContent("3 removed rules with this name");
});
