import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyInsightsTab } from "../src/product-modules/policy/PolicyInsightsTab";
import { openSpaceWords, PolicyRuleDecisions } from "../src/product-modules/policy/PolicyRuleDecisions";

const ids = ["DISABLE", "NARROW", "CHANGE_SERVICE", "TURN_ON_LOG", "WAIT", "KEEP_PROTECTED", "KEEP", "CANNOT_TELL"];
const decisions = ids.map((id, index) => ({ id, count: index === 0 ? 304 : index }));
const cell = (ref: string) => ({ refs: [ref], negated: false });
const row = (over: Record<string, unknown> = {}) => ({
  ruleId: "r470", number: 470, name: "RULE-TANGO-470", source: cell("net"), destination: cell("net"), service: cell("svc"), application: cell("svc"),
  "source-user": [], ruleDecision: "DISABLE", decisionReasons: ["NO_HIT_RECORDED"], decisionCautions: ["CONFIRM_IN_LOGS"], relatedRules: [], wideFields: [],
  openSpace: "7375635668271104", openSpaceKnown: true, hits: 0, lastHit: null, logged: true, ...over,
});
const objects = [{ id: "net", name: "FW-TANGO-04-NET", type: "address", status: "RESOLVED" }, { id: "svc", name: "https", type: "service", status: "RESOLVED" }];
const answer = (params: URLSearchParams, over: Record<string, unknown>, rows: unknown[]) => ({
  vendor: "CP", supported: true, complete: true, assessed: 636, notAssessed: 0, unusedDays: 90, recentDays: 60, protectedSites: "SET",
  decisions, decision: params.get("decision"), page: Number(params.get("page")), pageSize: 100, total: rows.length, rows, objects, ...over,
});

function stub(over: Record<string, unknown> = {}, rows: unknown[] = [row()], status: () => number = () => 200) {
  const urls: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const url = new URL(String(input), "http://localhost");
    urls.push(url.pathname + url.search);
    if (url.pathname.endsWith(".csv")) return new Response("csv", { status: 200 });
    const code = status();
    return new Response(JSON.stringify(code === 200 ? answer(url.searchParams, over, rows) : { error: "failed" }), { status: code });
  }));
  return urls;
}
const mount = () => {
  const openRule = vi.fn(), openQueue = vi.fn(), onCounts = vi.fn();
  render(<ThemeProvider theme={m3Theme}><PolicyRuleDecisions policy="p1" days={90} openRule={openRule} openQueue={openQueue} onCounts={onCounts} /></ThemeProvider>);
  return { openRule, openQueue, onCounts };
};
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

describe("open space words", () => {
  it("says large numbers in short words and keeps the full number above 2^53", () => {
    expect(openSpaceWords("7375635668271104").short).toBe("7.4 quadrillion");
    expect(openSpaceWords("3900000").short).toBe("3.9 million");
    expect(openSpaceWords("999999").short).toBe("1 million");
    expect(openSpaceWords("256").short).toBe("256");
    expect(openSpaceWords("18446744073709551617")).toEqual({ short: "18.4 quintillion", full: "18,446,744,073,709,551,617" });
    expect(openSpaceWords("x").short).toBe("UNKNOWN");
  });
});

describe("rule decisions", () => {
  it("shows every tab with its count and sentence, and asks for the chosen list", async () => {
    const urls = stub();
    const { onCounts } = mount();
    await screen.findByRole("tab", { name: "Disable (304)" });
    expect(screen.getAllByRole("tab").map(tab => tab.textContent)).toEqual([
      "Disable (304)", "Narrow (1)", "Change the service (2)", "Turn on logging (3)", "Wait (4)", "Protected site (5)", "Keep (6)", "Cannot tell (7)"]);
    expect(document.querySelector("[data-decision-words]")).toHaveTextContent("No hit in the counter for 90 days");
    expect(onCounts).toHaveBeenLastCalledWith({ state: "KNOWN", disable: 304, narrow: 1, wait: 4 });
    for (const [index, name] of ["Narrow (1)", "Change the service (2)", "Turn on logging (3)", "Wait (4)", "Protected site (5)", "Keep (6)", "Cannot tell (7)"].entries()) {
      fireEvent.click(screen.getByRole("tab", { name }));
      await waitFor(() => expect(urls.some(url => url.includes(`decision=${ids[index + 1]}&page=0`))).toBe(true));
      expect(document.querySelector("[data-decision-words]")!.textContent).not.toBe("UNKNOWN");
    }
    expect(document.querySelector("[data-decisions-protected]")).toBeNull();
  });

  it("writes reasons and cautions as sentences, opens related rules and leads to the next step", async () => {
    stub({}, [
      row(),
      row({ ruleId: "r480", number: 480, decisionReasons: ["COVERED_BY_EARLIER_RULE"], decisionCautions: [], relatedRules: [{ ruleId: "r470", number: 470 }], openSpace: null, openSpaceKnown: false }),
      row({ ruleId: "r490", number: 490, ruleDecision: "NARROW", decisionReasons: ["WIDE_SOURCE", "SOMETHING_NEW"], decisionCautions: ["HIDES_LOWER_RULES", "NEWER"], relatedRules: [{ ruleId: "r495", number: 495 }] }),
      row({ ruleId: "r500", number: 500, ruleDecision: "KEEP", decisionReasons: ["NOTHING_TO_DO"], decisionCautions: [] }),
    ]);
    const { openRule, openQueue } = mount();
    const table = await screen.findByRole("table", { name: "Rule decisions: Disable" });
    const [, first, covered, narrow] = within(table).getAllByRole("row");
    expect(first).toHaveTextContent("No hit is recorded in the counter.");
    expect(first).toHaveTextContent("Confirm in the traffic log");
    expect(first).toHaveTextContent("7.4 quadrillion");
    expect(first).toHaveTextContent("FW-TANGO-04-NET");
    expect(covered).toHaveTextContent("not known");
    expect(narrow).toHaveTextContent("The source is wide.");
    expect(narrow).toHaveTextContent("UNKNOWN");
    fireEvent.click(within(covered).getByRole("button", { name: "Rule 470 takes this traffic first" }));
    expect(openRule).toHaveBeenLastCalledWith("r470", 90);
    fireEvent.click(within(narrow).getByRole("button", { name: "This rule hides rule 495" }));
    expect(openRule).toHaveBeenLastCalledWith("r495", 90);
    fireEvent.click(within(first).getByRole("button", { name: "Open rule 470 in the unused queue" }));
    expect(openQueue).toHaveBeenLastCalledWith("unused", "r470");
    fireEvent.click(within(covered).getByRole("button", { name: "Open rule 480 in the shadowed queue" }));
    expect(openQueue).toHaveBeenLastCalledWith("shadowed", "r480");
    fireEvent.click(screen.getByRole("button", { name: "Narrow rule 490 from a log" }));
    expect(openRule).toHaveBeenLastCalledWith("r490", 90);
    fireEvent.click(screen.getByRole("button", { name: "Next step: open rule 500" }));
    expect(openRule).toHaveBeenLastCalledWith("r500", 90);
  });

  it.each([["NOT_SET", "No protected site is set"], ["UNREADABLE", "The network list could not be read"]])("says protected sites %s above the table", async (state, words) => {
    stub({ protectedSites: state, complete: false });
    mount();
    await screen.findByRole("table");
    expect(document.querySelector("[data-decisions-protected]")).toHaveTextContent(words);
    expect(document.querySelector("[data-decisions-incomplete]")).not.toBeNull();
  });

  it("says not available yet on 404", async () => {
    stub({}, [], () => 404);
    const { onCounts } = mount();
    expect(await screen.findByText(/Not available yet/)).toBeInTheDocument();
    expect(onCounts).toHaveBeenLastCalledWith({ state: "UNAVAILABLE", disable: null, narrow: null, wait: null });
  });

  it("shows an error and reads again on retry", async () => {
    let code = 500;
    stub({}, [row()], () => code);
    mount();
    expect(await screen.findByText("Rule decisions could not be read.")).toBeInTheDocument();
    code = 200;
    fireEvent.click(screen.getByRole("button", { name: "Retry rule decisions" }));
    expect(await screen.findByRole("table")).toBeInTheDocument();
  });

  it("filters, pages and exports one list or all", async () => {
    const urls = stub({ total: 250 });
    URL.createObjectURL = vi.fn(() => "blob:x"); URL.revokeObjectURL = vi.fn();
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    mount();
    await waitFor(() => expect(screen.getByRole("button", { name: "Next rule decisions" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Next rule decisions" }));
    await waitFor(() => expect(urls.some(url => url.includes("page=1"))).toBe(true));
    fireEvent.change(screen.getByLabelText("Filter rule decisions"), { target: { value: "TANGO" } });
    await waitFor(() => expect(urls.some(url => url.includes("page=0&q=TANGO"))).toBe(true));
    await waitFor(() => expect(screen.getByRole("button", { name: "Export this list CSV" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Export this list CSV" }));
    await waitFor(() => expect(urls.some(url => url.includes("rule-decisions.csv?decision=DISABLE&q=TANGO&days=90"))).toBe(true));
    await waitFor(() => expect(screen.getByRole("button", { name: "Export all decisions CSV" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Export all decisions CSV" }));
    await waitFor(() => expect(urls.some(url => url.includes("rule-decisions.csv?decision=&q=&days=90"))).toBe(true));
  });

  it("says an unsupported vendor is not evaluated", async () => {
    stub({ supported: false, decisions: undefined });
    mount();
    expect(await screen.findByText(/not evaluated for this policy's vendor/)).toBeInTheDocument();
    expect(screen.queryByRole("tab")).toBeNull();
  });
});

describe("rule decisions card", () => {
  const page = { vendor: "CP", supported: true, insights: [], total: 0, page: 0, pageSize: 200, days: 90, complete: true, byType: {}, byGrade: {},
    counts: { rules: 1, decided: 1, upToWithLogs: 0, logResolvable: 0, collectionResolvable: 0, notResolvable: 0, notReadable: 0, waiting: 0, notDecidable: [], waitingRules: [],
      hitsCollected: 1, hitsMissing: 0, disabledRules: 0, outsideSecurityRules: 0 } };
  const tab = (status: number) => {
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
      const url = new URL(String(input), "http://localhost");
      if (url.pathname.endsWith("/rule-decisions")) return new Response(JSON.stringify(status === 200 ? answer(url.searchParams, {}, [row()]) : { error: "failed" }), { status });
      if (url.pathname.endsWith("/proposals")) return new Response(JSON.stringify({ proposals: [] }), { status: 200 });
      return new Response(JSON.stringify(url.pathname.endsWith("/insights") ? page : {}), { status: 200 });
    }));
    render(<ThemeProvider theme={m3Theme}><PolicyInsightsTab policy="p1" openRule={vi.fn()} /></ThemeProvider>);
  };
  const card = () => document.querySelector<HTMLElement>('[data-queue-card="decisions"]')!;

  it("is first, carries the three counts and opens the unused queue from a row", async () => {
    tab(200);
    await screen.findByRole("region", { name: "Action queues" });
    await waitFor(() => expect(card()).toHaveTextContent("304 disable"));
    expect(card()).toHaveTextContent("1 narrow · 4 wait");
    expect(document.querySelector("[data-queue-card]")).toBe(card());
    fireEvent.click(card());
    fireEvent.click(await screen.findByRole("button", { name: "Open rule 470 in the unused queue" }));
    expect(document.querySelector('[data-queue-card="unused"]')).toHaveAttribute("aria-pressed", "true");
    expect(document.querySelector("[data-rule-filter]")).not.toBeNull();
  });

  it("says not available yet when the route is missing, and the other views work", async () => {
    tab(404);
    await screen.findByRole("region", { name: "Action queues" });
    await waitFor(() => expect(card()).toHaveTextContent("Not available yet"));
    fireEvent.click(document.querySelector('[data-queue-card="unused"]')!);
    expect(document.querySelector('[data-queue-card="unused"]')).toHaveAttribute("aria-pressed", "true");
  });
});
