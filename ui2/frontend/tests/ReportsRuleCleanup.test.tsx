import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ReportsScreen } from "../src/app-shell/reports/ReportsScreen";
import { RuleCleanupPanel } from "../src/app-shell/reports/cleanup/RuleCleanupPanel";
import { windowOf } from "../src/app-shell/reports/cleanup/cleanupPeriod";
import { resetSharedApiCache } from "../src/auth/apiClient";

// Synthetic data only.
const BASE = "/api/v2/policy/rule-cleanup";
const figures = { disabled: 0, deleted: 0, enabledAgain: 0, rulesAtStart: 100, share: 0, disabledShare: 0, deletedShare: 0 };
const policy = (id: string, name: string, over: Record<string, unknown> = {}) => ({
  policyId: id, name, vendor: "CP", containerName: null, ...figures, lastReadAt: "2027-01-01T06:00:00Z", reason: null, historyFrom: null, ...over,
});
const summary = (over: Record<string, unknown> = {}) => ({
  from: "2026-12-25T09:00:00Z", to: "2027-01-01T09:00:00Z",
  totals: { disabled: 4, deleted: 2, enabledAgain: 1, rulesAtStart: 200, share: 3, disabledShare: 2, deletedShare: 1, differentRules: 6, policies: 4, policiesWithChanges: 2, policiesNotKnown: 1 },
  policies: [
    policy("p-few", "POLICY-ALFA", { disabled: 1, share: 1 }),
    policy("p-many", "POLICY-BRAVO", { disabled: 3, deleted: 2, share: 5 }),
    policy("p-new", "POLICY-CHARLIE", { rulesAtStart: null, share: null, reason: "HISTORY_STARTS_LATER", historyFrom: "2026-12-30T00:00:00Z" }),
    policy("p-quiet", "POLICY-DELTA"),
  ],
  ...over,
});
const cell = (names: string[], more = 0) => ({ names, more, negated: false });
const rule = (id: string, kind: string, over: Record<string, unknown> = {}) => ({
  policyId: "p-many", policyName: "POLICY-BRAVO", ruleId: id, uid: `uid-${id}`, number: 7, name: `RULE-${id}`, section: "", kind,
  at: "2026-12-30T08:00:00Z", atSource: "CHANGE", previousReadAt: null, by: "synthetic-admin", comment: "", source: cell(["NET-TANGO"], 2),
  destination: cell(["FW-TANGO-04"]), service: cell(["https"]), disabledBefore: false, disabledSince: null, createdInPeriod: false, ...over,
});
const rules = (rows: unknown[], over: Record<string, unknown> = {}) => ({
  from: "", to: "", total: rows.length, counts: { DISABLED: 4, DELETED: 2, ENABLED_AGAIN: 1 }, page: 0, pageSize: 100, rows, ...over,
});

type Reply = { status?: number; body: unknown } | Promise<{ status?: number; body: unknown }>;
function server(handler: (url: URL) => Reply | undefined = () => undefined): URL[] {
  const calls: URL[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const url = new URL(String(input), "http://localhost");
    if (url.pathname === "/api/v2/policy/devices") {
      return new Response(JSON.stringify({ policies: summary().policies.map(p => ({ id: p.policyId, name: p.name, containerName: null })), devices: [] }));
    }
    if (!url.pathname.startsWith(BASE)) return new Response("{}", { status: 404 });
    calls.push(url);
    const reply = await (handler(url) ?? (url.pathname.endsWith("/rules")
      ? { body: rules(url.searchParams.get("kind") === "DELETED"
        ? [rule("r2", "DELETED", { atSource: "READ", previousReadAt: "2026-12-29T08:00:00Z", disabledBefore: true, createdInPeriod: true })]
        : [rule("r1", "DISABLED")]) }
      : { body: summary() }));
    return new Response(JSON.stringify(reply.body), { status: reply.status ?? 200 });
  }));
  return calls;
}

const table = () => screen.findByRole("table", { name: "Rule cleanup by policy" });
const rowNames = () => Array.from(document.querySelectorAll("[data-cleanup-policy]")).map(node => node.textContent);
const total = (label: string) => document.querySelector(`[data-cleanup-total="${label}"]`)?.textContent?.replace(label, "");
const address = () => new URLSearchParams(window.location.search);
const summaries = (calls: URL[]) => calls.filter(url => url.pathname === BASE);
const ruleCalls = (calls: URL[]) => calls.filter(url => url.pathname === `${BASE}/rules`);
async function press(control: HTMLElement) {
  await waitFor(() => expect(control).toBeEnabled());
  fireEvent.click(control);
}
async function choose(label: string, option: string) {
  fireEvent.mouseDown(screen.getByRole("combobox", { name: label }));
  await press(screen.getByRole("option", { name: option }));
}
const span = (url: URL) => Date.parse(url.searchParams.get("to")!) - Date.parse(url.searchParams.get("from")!);

beforeEach(() => { window.history.replaceState(null, "", "/reports?tab=rule-cleanup"); });
afterEach(() => { cleanup(); vi.unstubAllGlobals(); resetSharedApiCache(); window.history.replaceState(null, "", "/"); });

describe("Rule cleanup periods", () => {
  const now = Date.parse("2027-03-31T09:00:00Z");
  const choice = { day: "", dateFrom: "", dateTo: "" };
  it("counts rolling periods back from now and a month by the calendar", () => {
    expect(windowOf({ ...choice, period: "1d" }, now)).toEqual({ from: "2027-03-30T09:00:00.000Z", to: "2027-03-31T09:00:00.000Z" });
    expect(windowOf({ ...choice, period: "7d" }, now)).toMatchObject({ from: "2027-03-24T09:00:00.000Z" });
    expect(windowOf({ ...choice, period: "1m" }, now)).toMatchObject({ from: "2027-02-28T09:00:00.000Z" });
    // 22:00 UTC is already the next day in GMT+3.
    expect(windowOf({ ...choice, period: "1m" }, Date.parse("2027-01-31T22:00:00Z"))).toMatchObject({ from: "2026-12-31T22:00:00.000Z" });
  });
  it("cuts calendar days at midnight GMT+3 and refuses what is not a period", () => {
    expect(windowOf({ ...choice, period: "day", day: "2026-12-31" }, now))
      .toEqual({ from: "2026-12-30T21:00:00.000Z", to: "2026-12-31T21:00:00.000Z" });
    expect(windowOf({ ...choice, period: "range", dateFrom: "2026-12-01", dateTo: "2026-12-31" }, now))
      .toEqual({ from: "2026-11-30T21:00:00.000Z", to: "2026-12-31T21:00:00.000Z" });
    expect(windowOf({ ...choice, period: "day", day: "2026-02-30" }, now)).toBe("Choose a day.");
    expect(windowOf({ ...choice, period: "range", dateFrom: "2026-12-02", dateTo: "2026-12-01" }, now)).toBe("The second date is before the first.");
    expect(windowOf({ ...choice, period: "range", dateFrom: "2025-01-01", dateTo: "2026-12-01" }, now)).toBe("Choose at most 366 days.");
  });
});

describe("Rule cleanup", () => {
  it("is the seventh tab of Reports, and leaving it clears its parameters", async () => {
    server();
    window.history.replaceState(null, "", "/reports?tab=rule-cleanup&period=1d&policyId=p-many");
    render(<ReportsScreen />);
    expect(await screen.findByRole("tab", { name: "Rule cleanup" })).toHaveAttribute("aria-selected", "true");
    await table();
    await press(screen.getByRole("tab", { name: "Catalog" }));
    expect(address().get("tab")).toBeNull();
    expect(address().get("period")).toBeNull();
    expect(address().get("policyId")).toBeNull();
  });

  it("shows totals, words for what is not known, and hides only policies with nothing to tell", async () => {
    const calls = server();
    render(<RuleCleanupPanel />);
    const grid = await table();
    expect(span(summaries(calls)[0]!)).toBe(7 * 86_400_000);
    expect([total("Disabled"), total("Deleted"), total("Share of all rules"), total("Enabled again")]).toEqual(["4", "2", "3.0%", "1"]);
    expect(rowNames()).toEqual(["POLICY-BRAVO", "POLICY-ALFA", "POLICY-CHARLIE"]);
    expect(within(grid).getAllByText("Not known").length).toBeGreaterThanOrEqual(2);
    expect(within(grid).getByText(/History starts/)).toBeInTheDocument();
    expect(screen.getByText(/leave out 1 of 4 policies/)).toBeInTheDocument();
    await press(screen.getByRole("button", { name: "Show policies without changes (1)" }));
    expect(rowNames()).toContain("POLICY-DELTA");
  });

  it("lists the rules by kind with links only for rules that still exist, and follows a clicked policy", async () => {
    const calls = server();
    render(<RuleCleanupPanel />);
    expect(await screen.findByRole("link", { name: "Open rule 7" })).toHaveAttribute("href", expect.stringContaining("policy_id=p-many&rule=r1"));
    expect(screen.getByRole("tab", { name: "All (7)" })).toBeInTheDocument();
    expect(screen.getByText("NET-TANGO +2 more")).toBeInTheDocument();
    await press(screen.getByRole("tab", { name: "Deleted (2)" }));
    expect(await screen.findByText("Was already disabled, since an unknown time")).toBeInTheDocument();
    expect(screen.getByText(/found by the read of .*, the read before was/)).toBeInTheDocument();
    expect(screen.getByText("Created and deleted in this period; not in the share")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Open rule 7" })).toBeNull();
    await press(screen.getByRole("button", { name: "POLICY-ALFA" }));
    expect(address().get("policy_id")).toBe("p-few");
    await waitFor(() => expect(ruleCalls(calls).at(-1)!.searchParams.getAll("policyId")).toEqual(["p-few"]));
    expect(await screen.findByText("Rules of POLICY-ALFA")).toBeInTheDocument();
  });

  it("keeps the period and the chosen policies in the address and downloads the same choice", async () => {
    const calls = server();
    window.history.replaceState(null, "", "/reports?tab=rule-cleanup&period=day&day=2026-12-31&policyId=p-many&policyId=p-few");
    render(<RuleCleanupPanel />);
    await table();
    const asked = summaries(calls)[0]!.searchParams;
    expect(asked.get("from")).toBe("2026-12-30T21:00:00.000Z");
    expect(asked.getAll("policyId")).toEqual(["p-many", "p-few"]);
    expect(screen.getByRole("link", { name: "Download Excel" }).getAttribute("href"))
      .toBe(`${BASE}.xlsx?from=2026-12-25T09%3A00%3A00Z&to=2027-01-01T09%3A00%3A00Z&policyId=p-many&policyId=p-few`);
    await choose("Period", "Last 1 month");
    expect(address().get("period")).toBe("1m");
    await waitFor(() => expect(span(summaries(calls).at(-1)!)).toBeGreaterThan(27 * 86_400_000));
  });

  it("asks for a date before it reads", async () => {
    const calls = server();
    window.history.replaceState(null, "", "/reports?tab=rule-cleanup&period=range&dateFrom=2026-12-01");
    render(<RuleCleanupPanel />);
    expect(await screen.findByText("Choose both dates.")).toBeInTheDocument();
    expect(summaries(calls)).toHaveLength(0);
    fireEvent.change(screen.getByLabelText("To"), { target: { value: "2026-12-31" } });
    await table();
    expect(address().get("dateTo")).toBe("2026-12-31");
  });

  it("drops a late answer of an earlier period", async () => {
    let release: (value: { body: unknown }) => void = () => undefined;
    server(url => (url.pathname === BASE && span(url) === 7 * 86_400_000
      ? new Promise<{ body: unknown }>(resolve => { release = resolve; }) : undefined));
    render(<RuleCleanupPanel />);
    await choose("Period", "Last 1 day");
    await table();
    release({ body: summary({ totals: { ...summary().totals, disabled: 999 } }) });
    await new Promise(resolve => setTimeout(resolve, 20));
    expect(total("Disabled")).toBe("4");
  });

  it("offers Retry after a failure and says when nothing is stored", async () => {
    let fail = true;
    server(url => (url.pathname !== BASE ? { body: rules([]) }
      : fail ? { status: 500, body: {} } : { body: summary({ policies: [] }) }));
    render(<RuleCleanupPanel />);
    expect(await screen.findByText(/Rule cleanup could not be read/)).toBeInTheDocument();
    fail = false;
    await press(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("No policy is stored.")).toBeInTheDocument();
    expect(await screen.findByText("No rule of this kind in this period.")).toBeInTheDocument();
  });
});
