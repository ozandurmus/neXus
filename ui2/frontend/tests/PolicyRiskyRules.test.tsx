import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { PolicyRiskyRules } from "../src/product-modules/policy/PolicyRiskyRules";

const lists = [
  { id: "ANY_SOURCE", count: 1, notEvaluable: 2 }, { id: "ANY_DESTINATION", count: 0, notEvaluable: 0 },
  { id: "ANY_SERVICE", count: 0, notEvaluable: 0 }, { id: "ANY_ALL", count: 0, notEvaluable: 0 },
  { id: "BROAD_ACCESS", count: 1, notEvaluable: 0 }, { id: "HIGH_RISK_SERVICE", count: 1, notEvaluable: 0 },
];
const cell = (ref: string, negated = false) => ({ refs: [ref], negated });
const row = (over: Record<string, unknown> = {}) => ({
  ruleId: "r1", number: 4, name: "RULE-TANGO-04", sectionName: "Pre rules",
  source: cell("any"), destination: cell("host"), service: cell("telnet"), application: { refs: [], negated: false },
  "source-user": [], riskMarks: ["ANY_SOURCE", "HIGH_RISK_SERVICE"], riskUnknown: [], riskyPorts: [23], hits: 0, lastHit: null, ...over,
});
const objects = [{ id: "any", name: "ANY", type: "any", status: "RESOLVED" },
  { id: "host", name: "FW-TANGO-04-NET", type: "address", status: "RESOLVED" },
  { id: "telnet", name: "telnet", type: "service", status: "RESOLVED" }];

function stub(vendor = "PAN", rows: Record<string, unknown>[] = [row()]) {
  const urls: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const url = new URL(String(input), "http://localhost");
    urls.push(url.pathname + url.search);
    const params = url.searchParams;
    return new Response(JSON.stringify({
      vendor, supported: true, collectedAt: "2026-12-01T10:00:00Z", complete: true, assessed: 7, notAssessed: 1, lists,
      riskList: params.get("list"), riskState: params.get("state"), page: Number(params.get("page")), pageSize: 100,
      total: rows.length, rows, objects,
    }), { status: 200 });
  }));
  return urls;
}

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

describe("risky rules", () => {
  it("shows the six counts, the rows with their marks and opens a rule", async () => {
    stub();
    const openRule = vi.fn();
    render(<PolicyRiskyRules policy="p1" days={90} openRule={openRule} />);
    const table = await screen.findByRole("table", { name: "Risky rules: Any source" });
    expect(screen.getAllByRole("tab").map(tab => tab.textContent)).toEqual([
      "Any source (1)", "Any destination (0)", "Any service (0)", "Any source, destination and service (0)",
      "Broad access (1)", "High-risk services (1)",
    ]);
    expect(within(table).getByText("FW-TANGO-04-NET")).toBeTruthy();
    expect(within(table).getByText("High-risk service: tcp/23 Telnet")).toBeTruthy();
    expect(within(table).getByText("0 hits reported")).toBeTruthy();
    expect(within(table).getByText("any")).toBeTruthy(); // users column: no user criterion
    expect(screen.getByText(/the counts are not added up/)).toBeTruthy();
    expect(screen.getByText(/1 more rules are not assessed/)).toBeTruthy();
    fireEvent.click(within(table).getByRole("button", { name: "Open rule 4" }));
    expect(openRule).toHaveBeenCalledWith("r1", 90);
  });

  it("opens the not evaluable rows of a list, and returns to the listed ones on another tab", async () => {
    const urls = stub();
    render(<PolicyRiskyRules policy="p1" days={90} openRule={() => {}} />);
    fireEvent.click(await screen.findByRole("button", { name: "+2 not evaluable: show" }));
    await waitFor(() => expect(urls.at(-1)).toContain("list=ANY_SOURCE&state=NOT_EVALUABLE&page=0"));
    expect(screen.getByText(/They are not counted as safe/)).toBeTruthy();
    fireEvent.click(screen.getByRole("tab", { name: "Broad access (1)" }));
    await waitFor(() => expect(urls.at(-1)).toContain("list=BROAD_ACCESS&state=MEMBERS"));
    expect(await screen.findByRole("table", { name: "Risky rules: Broad access" })).toBeTruthy();
    expect(screen.getByText("0 not evaluable")).toBeTruthy();
  });

  it("filters on the server and caps long cells and user lists", async () => {
    const many = ["u-one", "u-two", "u-three", "u-four"];
    const urls = stub("PAN", [row({ "source-user": many, source: { refs: ["host", "x1", "x2", "x3"], negated: true } })]);
    render(<PolicyRiskyRules policy="p1" days={90} openRule={() => {}} />);
    expect(await screen.findByText("limited to users: u-one, u-two, u-three +1 more")).toBeTruthy();
    expect(screen.getByText("not FW-TANGO-04-NET, UNKNOWN, UNKNOWN +1 more")).toBeTruthy();
    fireEvent.change(screen.getByRole("textbox", { name: "Filter risky rules" }), { target: { value: "tango" } });
    await waitFor(() => expect(urls.at(-1)).toContain("q=tango"));
  });

  it("has no users column for Check Point", async () => {
    stub("CP");
    render(<PolicyRiskyRules policy="p1" days={90} openRule={() => {}} />);
    const table = await screen.findByRole("table", { name: "Risky rules: Any source" });
    expect(within(table).queryByRole("columnheader", { name: "Users" })).toBeNull();
  });

  it("says an unreadable answer could not be read and never shows a zero for it", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({}), { status: 200 })));
    render(<PolicyRiskyRules policy="p1" days={90} openRule={() => {}} />);
    expect(await screen.findByText("Risky rules could not be read.")).toBeTruthy();
    expect(screen.queryByRole("tab")).toBeNull();
    expect(screen.queryByRole("table")).toBeNull();
  });
});
