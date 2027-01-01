import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ReportsScreen } from "../src/app-shell/reports/ReportsScreen";
import { RiskyMonthsPanel } from "../src/app-shell/reports/risky/RiskyMonthsPanel";
import { resetSharedApiCache } from "../src/auth/apiClient";

// Synthetic data only.
const BASE = "/api/v2/policy/risky-months";
const figures = (risky: number, over: Record<string, unknown> = {}) => ({
  collectedAt: "2027-01-01T06:00:00Z", basis: "READ", risky, counts: {}, assessed: 10, notAssessed: 0, notEvaluable: 1, ...over,
});
const policy = (id: string, name: string, current: number | null, previous: number | null, over: Record<string, unknown> = {}) => ({
  policyId: id, name, vendor: "CP", containerName: null,
  current: current === null ? null : figures(current), previous: previous === null ? null : figures(previous),
  added: 2, removed: 1, comparable: true, reason: null, ...over,
});
const policies = [
  policy("p-down", "POLICY-ALFA", 3, 5),
  policy("p-up", "POLICY-BRAVO", 9, 4, { added: 6, removed: 1 }),
  policy("p-same", "POLICY-CHARLIE", 2, 2),
  policy("p-unread", "POLICY-DELTA", null, 7, { added: null, removed: null, comparable: false, reason: "NOT_READ" }),
];
const overview = (month: string, over: Record<string, unknown> = {}) => ({
  month, previousMonth: month === "2027-01" ? "2026-12" : "2026-11", months: ["2027-01", "2026-12"], open: month === "2027-01", marks: [],
  totals: { current: 14, previous: 11, added: 10, removed: 3, comparable: 3, notComparable: 1 }, policies, ...over,
});
const rule = (id: string, number: number, change: string, why: string | null, over: Record<string, unknown> = {}) => ({
  ruleId: id, uid: null, number, name: `RULE-${id}`, section: null, source: ["NET-TANGO"], destination: ["FW-TANGO-04"], service: ["https"],
  more: { source: 2, destination: 0, service: 0 }, marks: ["ANY_SOURCE"], previousMarks: [], change, why, changedAt: null, ...over,
});
const WHY: readonly (readonly [string, string | null, string])[] = [
  ["STAYED", "OBJECT_CHANGED", "A used object changed"],
  ["ADDED", "NEW_RULE", "New rule"],
  ["ADDED", "ENABLED", "Enabled again"],
  ["ADDED", "WIDENED", "Made wider"],
  ["REMOVED", "DELETED", "Deleted"],
  ["REMOVED", "DISABLED", "Disabled"],
  ["REMOVED", "NARROWED", "Made narrower"],
  ["ADDED", "NOW_EVALUABLE", "Could not be judged last month"],
  ["REMOVED", "NOT_EVALUABLE", "Can no longer be judged"],
  ["ADDED", "UNKNOWN", "Reason not known"],
];
const allRules = WHY.map(([change, why], index) => rule(`r${index + 1}`, index + 1, change, why,
  change === "REMOVED" ? { marks: [], previousMarks: ["BROAD_ACCESS"] } : {}));
const rulesAnswer = (month: string, id: string, rules: unknown[] = allRules) => ({
  month, previousMonth: "2026-12", policyId: id, name: policies.find(p => p.policyId === id)?.name ?? "POLICY", comparable: true, reason: null, rules,
});

type Reply = { status?: number; body: unknown } | Promise<{ status?: number; body: unknown }>;
function server(handler: (url: URL) => Reply | undefined = () => undefined): string[] {
  const calls: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const url = new URL(String(input), "http://localhost");
    if (!url.pathname.startsWith(BASE)) return new Response("{}", { status: 404 });
    calls.push(url.pathname + url.search);
    const month = url.searchParams.get("month") ?? "2027-01";
    const reply = await (handler(url) ?? (url.pathname.endsWith("/rules")
      ? { body: rulesAnswer(month, url.searchParams.get("policyId")!) } : { body: overview(month) }));
    return new Response(JSON.stringify(reply.body), { status: reply.status ?? 200 });
  }));
  return calls;
}

const table = () => screen.findByRole("table", { name: "Risky rules by policy" });
const rowNames = () => Array.from(document.querySelectorAll("[data-risky-month-policy]")).map(node => node.textContent);
const total = (label: string) => document.querySelector(`[data-risky-total="${label}"]`)?.textContent?.replace(label, "");
const comparison = () => document.querySelector("[data-risky-comparison]")?.textContent ?? "";
const excel = () => screen.getByRole("link", { name: "Download Excel" }).getAttribute("href");
const address = () => new URLSearchParams(window.location.search);
/** Every click waits for its control to be enabled: a click on a disabled button is dropped without an error. */
async function press(control: HTMLElement) {
  await waitFor(() => expect(control).toBeEnabled());
  fireEvent.click(control);
}
async function choose(label: string, option: string) {
  fireEvent.mouseDown(screen.getByRole("combobox", { name: label }));
  await press(screen.getByRole("option", { name: option }));
}
const openPicker = () => press(screen.getByRole("button", { name: /^Policies:/ }));
const closePicker = async () => {
  fireEvent.keyDown(screen.getByRole("textbox", { name: "Search policies" }), { key: "Escape" });
  await waitFor(() => expect(screen.queryByRole("dialog", { name: "Choose policies" })).toBeNull());
};
const tick = (name: string) => press(screen.getByRole("checkbox", { name }));

beforeEach(() => { window.history.replaceState(null, "", "/reports?tab=risky-months"); });
afterEach(() => { cleanup(); vi.unstubAllGlobals(); resetSharedApiCache(); window.history.replaceState(null, "", "/"); });

describe("Monthly risky rules", () => {
  it("is the sixth tab of Reports with its own address, and leaving it clears its parameters", async () => {
    server();
    window.history.replaceState(null, "", "/reports?tab=risky-months&month=2027-01&policyId=p-up");
    render(<ReportsScreen />);
    expect(screen.getByRole("tab", { name: "Monthly risky rules" }).getAttribute("aria-selected")).toBe("true");
    expect(screen.getByText(/compared with the month before, from stored policy data/)).toBeInTheDocument();
    await table();
    await press(screen.getByRole("tab", { name: "History" }));
    expect(window.location.search).toBe("");
    await press(screen.getByRole("tab", { name: "Monthly risky rules" }));
    expect(window.location.search).toBe("?tab=risky-months");
  });

  it("shows the server's totals and all policies, the biggest rise first and the unread one last", async () => {
    server();
    render(<RiskyMonthsPanel />);
    const rows = await table();
    expect(rowNames()).toEqual(["POLICY-BRAVO", "POLICY-CHARLIE", "POLICY-ALFA", "POLICY-DELTA"]);
    expect(total("Risky rules, January 2027 so far")).toBe("14");
    expect(total("Risky rules, December 2026")).toBe("11");
    expect(total("Difference")).toBe("↑ +3 more");
    expect(total("Added")).toBe("10");
    expect(total("Removed")).toBe("3");
    expect(comparison()).toContain("Policies in the comparison: 3. Not in the comparison: 1.");
    expect(within(rows).getByText("↑ +5 more")).toBeInTheDocument();
    expect(within(rows).getByText("↓ −2 fewer")).toBeInTheDocument();
    expect(within(rows).getByText("0 no change")).toBeInTheDocument();
    const unread = screen.getByRole("button", { name: "POLICY-DELTA" }).closest("tr")!;
    expect(within(unread).getAllByText("Not read this month").length).toBeGreaterThan(1);
    expect(within(unread).queryByText("0")).toBeNull();
    expect(screen.getByText(/A rule with several marks counts once/)).toBeInTheDocument();
    expect(screen.queryByText(/high-risk/i)).toBeNull();
    expect(screen.queryByText(/Rebuilt from the rule history/)).toBeNull();
    expect(excel()).toBe(`${BASE}.xlsx?month=2027-01`);
    expect(screen.getByRole("link", { name: "Download Excel" }).hasAttribute("download")).toBe(true);
  });

  it("filters by change and sorts by a column", async () => {
    server();
    render(<RiskyMonthsPanel />);
    await table();
    await choose("Change", "More");
    expect(rowNames()).toEqual(["POLICY-BRAVO"]);
    await choose("Change", "Fewer");
    expect(rowNames()).toEqual(["POLICY-ALFA"]);
    await choose("Change", "No change");
    expect(rowNames()).toEqual(["POLICY-CHARLIE"]);
    await choose("Change", "Not comparable");
    expect(rowNames()).toEqual(["POLICY-DELTA"]);
    await choose("Change", "All");
    await press(screen.getByRole("button", { name: "Policy" }));
    expect(rowNames()).toEqual(["POLICY-ALFA", "POLICY-BRAVO", "POLICY-CHARLIE", "POLICY-DELTA"]);
  });

  it("marks a month rebuilt from the rule history", async () => {
    server(() => ({ body: overview("2027-01", { policies: [policy("p-up", "POLICY-BRAVO", 9, 4, { previous: figures(4, { basis: "REBUILT" }) })] }) }));
    render(<RiskyMonthsPanel />);
    const rows = await table();
    expect(within(rows).getByText("Rebuilt from the rule history")).toBeInTheDocument();
    expect(screen.getByText(/worked out later from the stored rule changes/)).toBeInTheDocument();
  });

  it("chooses one policy: its totals, its address, its download and its rules at once", async () => {
    const calls = server();
    render(<RiskyMonthsPanel />);
    await table();
    await openPicker();
    fireEvent.change(screen.getByRole("textbox", { name: "Search policies" }), { target: { value: "bravo" } });
    expect(screen.getAllByRole("checkbox")).toHaveLength(1);
    await tick("POLICY-BRAVO");
    await closePicker();
    expect(screen.getByRole("button", { name: "Policies: 1 policy chosen" })).toBeInTheDocument();
    expect(rowNames()).toEqual(["POLICY-BRAVO"]);
    expect(total("Risky rules, January 2027 so far")).toBe("9");
    expect(total("Risky rules, December 2026")).toBe("4");
    expect(total("Added")).toBe("6");
    expect(comparison()).toContain("Policies in the comparison: 1. Not in the comparison: 0.");
    expect(address().getAll("policyId")).toEqual(["p-up"]);
    expect(excel()).toBe(`${BASE}.xlsx?month=2027-01&policyId=p-up`);
    expect(await screen.findByRole("table", { name: "Rules of the policy" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Close the rules" })).toBeNull();
    // The choice alone never asks for the month again.
    expect(calls.filter(url => !url.startsWith(`${BASE}/rules`))).toEqual([BASE]);
  });

  it("chooses several policies and returns to all with one click", async () => {
    const calls = server();
    render(<RiskyMonthsPanel />);
    await table();
    await openPicker();
    await tick("POLICY-ALFA");
    await tick("POLICY-DELTA");
    await closePicker();
    expect(screen.getByRole("button", { name: "Policies: 2 policies chosen" })).toBeInTheDocument();
    expect(rowNames()).toEqual(["POLICY-ALFA", "POLICY-DELTA"]);
    expect(total("Risky rules, January 2027 so far")).toBe("3");
    expect(total("Difference")).toBe("↓ −2 fewer");
    expect(comparison()).toContain("Policies in the comparison: 1. Not in the comparison: 1.");
    expect(excel()).toBe(`${BASE}.xlsx?month=2027-01&policyId=p-down&policyId=p-unread`);
    await choose("Change", "Not comparable");
    expect(rowNames()).toEqual(["POLICY-DELTA"]);
    await choose("Change", "All");
    await press(screen.getByRole("button", { name: "Show all policies" }));
    expect(rowNames()).toHaveLength(4);
    expect(address().getAll("policyId")).toEqual([]);
    expect(total("Risky rules, January 2027 so far")).toBe("14");
    expect(excel()).toBe(`${BASE}.xlsx?month=2027-01`);
    // One chosen policy asked for its rules on the way; the month itself was asked once.
    expect(calls.filter(url => !url.startsWith(`${BASE}/rules`))).toEqual([BASE]);
  });

  it("selects all shown and clears; every policy chosen is all", async () => {
    server();
    render(<RiskyMonthsPanel />);
    await table();
    await openPicker();
    fireEvent.change(screen.getByRole("textbox", { name: "Search policies" }), { target: { value: "a" } });
    await press(screen.getByRole("button", { name: "Select all shown" }));
    expect(address().getAll("policyId")).toEqual([]);
    fireEvent.change(screen.getByRole("textbox", { name: "Search policies" }), { target: { value: "lie" } });
    await press(screen.getByRole("button", { name: "Select all shown" }));
    expect(address().getAll("policyId")).toEqual(["p-same"]);
    await press(screen.getByRole("button", { name: "Clear" }));
    expect(address().getAll("policyId")).toEqual([]);
    await tick("POLICY-CHARLIE");
    await press(screen.getByRole("button", { name: "All policies" }));
    expect(address().getAll("policyId")).toEqual([]);
  });

  it("keeps the choice across months, says a missing row is not read, and ignores an unknown id", async () => {
    server(url => url.pathname === BASE && url.searchParams.get("month") === "2026-12"
      ? { body: overview("2026-12", { policies: [policies[0]] }) } : undefined);
    window.history.replaceState(null, "", "/reports?tab=risky-months&policyId=p-down&policyId=p-up&policyId=nobody");
    render(<RiskyMonthsPanel />);
    await table();
    expect(screen.getByText("Policies named in the address that are not known and are ignored: 1.")).toBeInTheDocument();
    expect(rowNames()).toEqual(["POLICY-BRAVO", "POLICY-ALFA"]);
    await choose("Month", "December 2026");
    await waitFor(() => expect(total("Risky rules, December 2026")).toBe("3"));
    expect(address().get("month")).toBe("2026-12");
    expect(rowNames()).toEqual(["POLICY-ALFA", "POLICY-BRAVO"]);
    const missing = screen.getByRole("button", { name: "POLICY-BRAVO" }).closest("tr")!;
    expect(within(missing).getAllByText("Not read this month").length).toBeGreaterThan(1);
    expect(comparison()).toContain("Policies in the comparison: 1. Not in the comparison: 1.");
  });

  it("opens a policy's rules with every reason, the change views, the mark filter and the links", async () => {
    const calls = server();
    render(<RiskyMonthsPanel />);
    await table();
    await press(screen.getByRole("button", { name: "POLICY-BRAVO" }));
    const rules = await screen.findByRole("table", { name: "Rules of the policy" });
    expect(calls).toContain(`${BASE}/rules?month=2027-01&policyId=p-up`);
    expect(address().get("policy_id")).toBe("p-up");
    expect(address().get("month")).toBe("2027-01");
    WHY.forEach(([, , words], index) => {
      expect(document.querySelector(`[data-risky-why="r${index + 1}"]`)?.textContent).toBe(words);
    });
    const order = Array.from(rules.querySelectorAll("[data-risky-month-rule]")).map(node => node.getAttribute("data-risky-month-rule"));
    expect(order).toEqual(["r2", "r3", "r4", "r8", "r10", "r5", "r6", "r7", "r9", "r1"]);
    expect(screen.getAllByRole("tab").map(tab => tab.textContent)).toEqual(["Added (5)", "Removed (4)", "Stayed (1)", "All (10)"]);
    expect(within(rules).getAllByText("NET-TANGO +2 more").length).toBe(10);
    expect(within(rules).getByRole("link", { name: "Open rule 2" }).getAttribute("href")).toBe("/m/policy/rules?policy_id=p-up&rule=r2");
    expect(within(rules).queryByRole("link", { name: "Open rule 5" })).toBeNull();
    expect(screen.getByRole("link", { name: "Download Excel for this policy" }).getAttribute("href")).toBe(`${BASE}.xlsx?month=2027-01&policyId=p-up`);
    await press(screen.getByRole("tab", { name: "Removed (4)" }));
    expect(rules.querySelectorAll("[data-risky-month-rule]")).toHaveLength(4);
    await choose("Mark", "Broad access");
    expect(screen.getAllByRole("tab").map(tab => tab.textContent)).toEqual(["Added (0)", "Removed (4)", "Stayed (0)", "All (4)"]);
    await press(screen.getByRole("button", { name: "Close the rules" }));
    expect(screen.queryByRole("table", { name: "Rules of the policy" })).toBeNull();
    expect(address().get("policy_id")).toBeNull();
  });

  it("drops a late answer of an earlier month", async () => {
    let release: (value: { body: unknown }) => void = () => {};
    const late = new Promise<{ body: unknown }>(resolve => { release = resolve; });
    server(url => url.searchParams.get("month") === "2026-12" ? late : undefined);
    render(<RiskyMonthsPanel />);
    await table();
    await choose("Month", "December 2026");
    expect(screen.getByText("Loading monthly risky rules…")).toBeInTheDocument();
    await choose("Month", "January 2027");
    await table();
    release({ body: overview("2026-12", { totals: { current: 99, previous: 99, added: 9, removed: 9, comparable: 3, notComparable: 1 } }) });
    await new Promise(resolve => setTimeout(resolve, 20));
    expect(total("Risky rules, January 2027 so far")).toBe("14");
    expect(screen.queryByText("99")).toBeNull();
  });

  it("drops a late rule list of an earlier policy", async () => {
    let release: (value: { body: unknown }) => void = () => {};
    const late = new Promise<{ body: unknown }>(resolve => { release = resolve; });
    server(url => url.searchParams.get("policyId") === "p-up" ? late : undefined);
    render(<RiskyMonthsPanel />);
    await table();
    await press(screen.getByRole("button", { name: "POLICY-BRAVO" }));
    await press(screen.getByRole("button", { name: "POLICY-ALFA" }));
    expect(await screen.findByText(/POLICY-ALFA: risky rules/)).toBeInTheDocument();
    release({ body: rulesAnswer("2027-01", "p-up", []) });
    await new Promise(resolve => setTimeout(resolve, 20));
    expect(screen.queryByText(/POLICY-BRAVO: risky rules/)).toBeNull();
  });

  it("says when no month is stored yet", async () => {
    server(() => ({ body: { month: null, previousMonth: null, months: [], open: false, marks: [],
      totals: { current: 0, previous: 0, added: 0, removed: 0, comparable: 0, notComparable: 0 }, policies: [] } }));
    render(<RiskyMonthsPanel />);
    expect(await screen.findByText("The first month is recorded after the next policy read.")).toBeInTheDocument();
  });

  it("shows an error with Retry", async () => {
    let failures = 1;
    server(() => (failures-- > 0 ? { status: 500, body: { reason: "The store did not answer." } } : undefined));
    render(<RiskyMonthsPanel />);
    expect(await screen.findByText(/The store did not answer/)).toBeInTheDocument();
    await press(screen.getByRole("button", { name: "Retry" }));
    expect(await table()).toBeInTheDocument();
  });
});
