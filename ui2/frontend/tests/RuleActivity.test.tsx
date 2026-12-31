import { StrictMode } from "react";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { RuleActivityScreen } from "../src/product-modules/policy/RuleActivityScreen";
import type { RuleActivityList, RuleActivityRun, RuleActivityState } from "../src/auth/ruleActivityApi";

const WARNING = "1 of 2 firewalls does not confirm the time.";
const LIST: RuleActivityList = {
  text: "ticket", excluded: 2, capped: false, total: 3,
  policies: [
    { policyId: "p1", name: "Policy-A", vendor: "CP", containerName: "Container-A", collectedAt: "2026-12-20T10:00:00Z",
      install: { lastInstall: "2026-12-01T08:00:00Z", basis: "POLICY_INSTALL", crossChecked: false, warning: WARNING, typed: false, readInstall: "2026-12-01T08:00:00Z", gateways: [] } },
    { policyId: "p2", name: "Policy-B", vendor: "PAN", containerName: "Container-B", collectedAt: "2026-12-20T10:00:00Z",
      install: { lastInstall: null, basis: null, crossChecked: false, warning: "No install time is known.", typed: false, readInstall: null, gateways: [] } },
  ],
  rules: [
    rule("p1", "r1", "First rule", true, "USED"),
    rule("p1", "r2", "Second rule", false, "NO_HIT_SEEN"),
    rule("p2", "r3", "Third rule", null, "UNKNOWN"),
  ],
};

function rule(policyId: string, ruleId: string, name: string, enabled: boolean | null, usage: "USED" | "NO_HIT_SEEN" | "UNKNOWN") {
  return { policyId, ruleId, uid: null, number: Number(ruleId.slice(1)), name, section: null, action: "accept", enabled,
    comment: `TICKET for FW-TANGO-04 ${ruleId}`, hits: null, lastHit: null, usage, usageReason: usage === "UNKNOWN" ? "The install time is unknown." : null };
}

const run = (state: RuleActivityRun["state"], over: Partial<RuleActivityRun> = {}): RuleActivityRun => ({
  runId: "run-1", state, elapsedSeconds: 3, part: 1, parts: 2, message: null, from: "2026-12-01T08:00:00Z", to: "2026-12-30T08:00:00Z",
  fromSource: "LAST_INSTALL", shortened: false, total: 0, rows: [], ...over,
});
const done = (dest: string) => run("DONE", { total: 1, logRows: 1,
  rows: [{ src: "192.0.2.1", dest, port: "443", proto: "tcp", count: 7, first: "2026-12-02T08:00:00Z", last: "2026-12-03T08:00:00Z" }] });
const ready = (current: RuleActivityRun | null = null): RuleActivityState => ({ availability: "READY", ruleKey: "UID", run: current });

type Reply = { readonly status?: number; readonly body: unknown } | Promise<{ readonly status?: number; readonly body: unknown }>;

const LOG = "time,src,dest,dest_port,proto,rule_uid,action,count\r\n1764662400,192.0.2.1,192.0.2.20,443,6,11111111-2222-4333-8444-555555555555,allowed,7\r\n";
const rules = (port: number) => [{ position: 1, source: ["192.0.2.1"], destination: ["192.0.2.20"], service: [`tcp/${port}`], distinctFlows: 1,
  flowCount: 7, daysSeen: 1, firstSeen: "", lastSeen: "", unobservedCombinations: "0" }];
const level = (id: string) => ({ id, rules: rules(443), ruleCount: 1, unobservedCombinations: "0", coveredFlows: 1, coveredCount: 7,
  leftOutFlows: 0, leftOutCount: 0, replay: null, reasons: [] });
const answer = (over: Record<string, unknown> = {}) => ({ status: "PROVISIONAL_RECOMMENDATION", reasons: [], ruleId: "r1", limitations: [],
  distinctFlows: 1, proposedRules: rules(443), collectedAt: "2026-12-20T10:00:00Z",
  practical: { findings: [], rules: rules(443), rulesExact: 1, rulesPractical: 1, coveredFlows: 1, coveredCount: 7, leftOutFlows: 0,
    leftOutCount: 0, unobservedCombinations: "0", replay: null, reasons: [], levels: [level("EXACT_CLEAN"), level("FEWEST")] }, ...over });

/** The analysis of a log: what was sent to it, and what it answers. */
const analysis: { sent: { mapping: Record<string, string>; file: File }[]; reply: () => Reply } = { sent: [], reply: () => ({ body: answer() }) };

function stub(handle: (method: string, url: string, body: Record<string, unknown> | undefined) => Reply | undefined = () => undefined) {
  const calls: { method: string; url: string; body?: Record<string, unknown> }[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input), method = init?.method ?? "GET";
    if (url === "/session/status") return new Response(JSON.stringify({ csrf_token: "t" }), { status: 200 });
    if (init?.body instanceof FormData) {
      analysis.sent.push({ mapping: JSON.parse(String(init.body.get("mapping"))), file: init.body.get("file") as File });
      const next = await analysis.reply();
      return new Response(JSON.stringify(next.body), { status: next.status ?? 200 });
    }
    const body = init?.body ? JSON.parse(String(init.body)) as Record<string, unknown> : undefined;
    calls.push({ method, url, body });
    // Whether the person may upload a log, the day rows of a question, and the upload panel's own Splunk state.
    if (url.includes("/offline-analyses?")) return new Response(JSON.stringify({ analyses: [], canManage: true }), { status: 200 });
    if (url.includes("/splunk-log")) return new Response(JSON.stringify({ availability: "NOT_SET_UP", ruleKey: "UID", run: null }), { status: 200 });
    if (url.includes("kind=log")) return new Response(LOG, { status: 200 });
    const reply = await (handle(method, url, body)
      ?? { body: url.startsWith("/api/v2/policy/rule-activity?") ? LIST : method === "GET" ? ready() : done("192.0.2.20") });
    return new Response(JSON.stringify(reply.body), { status: reply.status ?? 200 });
  }));
  return { calls, posts: () => calls.filter(call => call.method === "POST" && !call.url.endsWith("/cancel")),
    logs: () => calls.filter(call => call.url.includes("kind=log")),
    cancels: () => calls.filter(call => call.url.endsWith("/cancel")) };
}

const mount = (address = "/m/policy/rule-activity?text=ticket") => {
  window.history.replaceState(null, "", address);
  return render(<StrictMode><ThemeProvider theme={m3Theme}><RuleActivityScreen /></ThemeProvider></StrictMode>);
};
const group = (name: "Rules shown" | "Use since the install") => within(screen.getByRole("group", { name }));
const pick = (name: "Rules shown" | "Use since the install", button: string) => fireEvent.click(group(name).getByRole("button", { name: button }));
const listed = () => within(screen.getByRole("table", { name: "Rules" })).queryAllByRole("button", { name: /Show accesses of rule/ })
  .map(button => button.textContent);
const openRule = async (name: string) => fireEvent.click(await screen.findByRole("button", { name: new RegExp(`Show accesses of rule .*${name}`) }));
const NARROW = { name: "Narrow this rule from a log" };
const ASK_ANYWAY = { name: "Ask Splunk anyway" };
const PROPOSALS = { name: "Narrower rules" };
const closeDrawer = async () => {
  fireEvent.click(screen.getByRole("button", { name: "Close" }));
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
};

afterEach(() => {
  vi.useRealTimers(); vi.unstubAllGlobals(); window.history.replaceState(null, "", "/");
  analysis.sent = []; analysis.reply = () => ({ body: answer() });
  window.localStorage.clear();
});

describe("Rule activity: the list", () => {
  it("searches the typed text, keeps it in the address, and asks nothing under 2 characters", async () => {
    const api = stub();
    mount("/m/policy/rule-activity");
    const button = screen.getByRole("button", { name: "Search" });
    const field = screen.getByLabelText("Comment text or rule UID");
    fireEvent.change(field, { target: { value: " t " } });
    expect(button).toBeDisabled();
    fireEvent.submit(screen.getByRole("search"));
    expect(api.calls).toHaveLength(0);
    fireEvent.change(field, { target: { value: "ticket" } });
    fireEvent.submit(screen.getByRole("search"));
    await screen.findByRole("table", { name: "Rules" });
    expect(new URLSearchParams(window.location.search).get("text")).toBe("ticket");
    expect(api.calls[0].url).toBe("/api/v2/policy/rule-activity?text=ticket");
  });

  it("shows the UID of a rule found by it, marked, and a dash for a missing comment", async () => {
    const uid = "11111111-2222-4333-8444-555555555555";
    const list = { ...LIST, text: "11111111-2222", rules: [{ ...LIST.rules[0], uid, comment: null },
      { ...LIST.rules[1], uid: "99999999-2222-4333-8444-555555555555", comment: "replaces 11111111-2222" }] };
    stub((_method, url) => url.startsWith("/api/v2/policy/rule-activity?") ? { body: list } : undefined);
    mount("/m/policy/rule-activity?text=11111111-2222");
    const table = await screen.findByRole("table", { name: "Rules" });
    const shown = table.querySelectorAll("[data-rule-uid]");
    expect([...shown].map(line => line.textContent)).toEqual([uid]);
    expect(within(shown[0] as HTMLElement).getByText("11111111-2222", { selector: "mark" })).toBeInTheDocument();
    expect(within(table).getByRole("button", { name: "Show accesses of rule 1 · First rule" })).toBeInTheDocument();
    expect(within(table).getByTitle("The rule carries no comment")).toHaveTextContent("—");
  });

  it("counts and filters enabled and disabled rules, and says how many were left out", async () => {
    stub();
    mount();
    const table = await screen.findByRole("table", { name: "Rules" });
    expect(screen.getByText(/2 rules left out because the comment contains "daraltilmis"/)).toBeInTheDocument();
    expect(within(table).getByText("UNKNOWN", { selector: "td" })).toBeInTheDocument();
    expect(within(table).getAllByText("TICKET", { selector: "mark" })).toHaveLength(3);
    pick("Rules shown", "Enabled (1)");
    expect(within(table).getByText(/First rule/)).toBeInTheDocument();
    expect(within(table).queryByText(/Third rule/)).toBeNull();
    pick("Rules shown", "Disabled (1)");
    expect(within(table).getByText(/Second rule/)).toBeInTheDocument();
    pick("Rules shown", "All (3)");
    expect(within(table).getByText(/Third rule/)).toBeInTheDocument();
  });

  it("filters by use since the install, together with the state, each group counting what the other lets through", async () => {
    const list = { ...LIST, rules: [...LIST.rules, rule("p1", "r4", "Fourth rule", true, "NO_HIT_SEEN")] };
    stub((_method, url) => url.startsWith("/api/v2/policy/rule-activity?") ? { body: list } : undefined);
    mount();
    await screen.findByRole("table", { name: "Rules" });
    const words = (name: "Rules shown" | "Use since the install") => group(name).getAllByRole("button").map(button => button.textContent);
    expect(words("Use since the install")).toEqual(["All (4)", "No hit seen (2)", "Used (1)", "Unknown (1)"]);
    pick("Use since the install", "No hit seen (2)");
    expect(listed()).toEqual(["2 · Second rule", "4 · Fourth rule"]);
    expect(words("Rules shown")).toEqual(["All (2)", "Enabled (1)", "Disabled (1)"]);
    pick("Use since the install", "Used (1)");
    expect(listed()).toEqual(["1 · First rule"]);
    pick("Use since the install", "Unknown (1)");
    expect(listed()).toEqual(["3 · Third rule"]);
    expect(words("Rules shown")).toEqual(["All (1)", "Enabled (0)", "Disabled (0)"]);
    pick("Use since the install", "All (4)");
    pick("Rules shown", "Enabled (2)");
    expect(words("Use since the install")).toEqual(["All (2)", "No hit seen (1)", "Used (1)", "Unknown (0)"]);
    pick("Use since the install", "No hit seen (1)");
    expect(listed()).toEqual(["4 · Fourth rule"]);
    pick("Use since the install", "Used (1)");
    pick("Rules shown", "Disabled (0)");
    expect(screen.getByText("No rule in this group.")).toBeInTheDocument();
  });

  it("resets both filters on a new search", async () => {
    const api = stub();
    mount();
    await screen.findByRole("table", { name: "Rules" });
    pick("Rules shown", "Disabled (1)");
    pick("Use since the install", "No hit seen (1)");
    const before = api.calls.length;
    fireEvent.submit(screen.getByRole("search"));
    await waitFor(() => expect(api.calls.length).toBeGreaterThan(before));
    await screen.findByRole("table", { name: "Rules" });
    expect(listed()).toHaveLength(3);
    for (const name of ["Rules shown", "Use since the install"] as const) {
      expect(group(name).getByRole("button", { name: "All (3)" })).toHaveAttribute("aria-pressed", "true");
    }
  });

  it("shows the warning of an unchecked install time as a named, focusable control and as a line above the table", async () => {
    stub();
    mount();
    const signs = await screen.findAllByRole("button", { name: WARNING });
    signs[0].focus();
    expect(signs[0]).toHaveFocus();
    expect(screen.getByText(/not cross-checked for 2 of 2 policies/)).toBeInTheDocument();
  });
});

describe("Rule activity: the accesses of one rule", () => {
  it("asks exactly once per click, also in strict mode, and shows a finished run again without asking", async () => {
    let held: RuleActivityRun | null = null;
    const api = stub((method, url) => {
      if (!url.includes("/policies/")) return undefined;
      if (method === "POST") { held = done("192.0.2.20"); return { body: held }; }
      return { body: ready(held) };
    });
    mount();
    await openRule("First rule");
    expect(await screen.findByText("192.0.2.20")).toBeInTheDocument();
    expect(api.posts()).toHaveLength(1);
    expect(api.posts()[0].body).toEqual({ ruleId: "r1" });
    await closeDrawer();
    await openRule("First rule");
    expect(await screen.findByRole("button", { name: "Ask again" })).toBeInTheDocument();
    expect(api.posts()).toHaveLength(1);
    fireEvent.click(screen.getByRole("button", { name: "Ask again" }));
    await waitFor(() => expect(api.posts()).toHaveLength(2));
  });

  it("polls a running question every 2 seconds until it is done", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    let asked = false;
    stub((method, url) => {
      if (!url.includes("/policies/")) return undefined;
      if (method === "POST") { asked = true; return { body: run("RUNNING") }; }
      return { body: ready(asked ? done("192.0.2.30") : null) };
    });
    mount();
    await openRule("First rule");
    expect(await screen.findByText(/part 1 of 2/)).toBeInTheDocument();
    await act(async () => { await vi.advanceTimersByTimeAsync(2_000); });
    expect(await screen.findByText("192.0.2.30")).toBeInTheDocument();
    expect(screen.queryByText(/part 1 of 2/)).toBeNull();
  });

  it("cancels a running question when the detail is closed", async () => {
    const api = stub((method, url) => url.endsWith("/cancel") ? { body: run("CANCELLED") }
      : method === "POST" ? { body: run("RUNNING") } : undefined);
    mount();
    await openRule("First rule");
    await screen.findByText(/part 1 of 2/);
    await closeDrawer();
    await waitFor(() => expect(api.cancels()).toHaveLength(1));
    expect(api.cancels()[0].body).toEqual({ runId: "run-1" });
  });

  it("asks nothing while the install time is unknown and sends the typed start", async () => {
    const api = stub();
    mount();
    await openRule("Third rule");
    const button = await screen.findByRole("button", { name: "Show accesses from this time" });
    expect(screen.getByText(/No install time is known/)).toBeInTheDocument();
    expect(button).toBeDisabled();
    expect(api.posts()).toHaveLength(0);
    fireEvent.change(screen.getByLabelText("Start of the period"), { target: { value: "2026-12-01T12:00" } });
    fireEvent.click(button);
    await screen.findByText("192.0.2.20");
    expect(api.posts().map(call => call.body)).toEqual([{ ruleId: "r3", from: "2026-12-01T09:00:00.000Z" }]);
  });

  it("shows the server's words when asking is refused, and the list stays", async () => {
    stub(method => method === "POST" ? { status: 403, body: { error: "ACTION_REFUSED", message: "You may not ask Splunk." } } : undefined);
    mount();
    await openRule("First rule");
    expect(await screen.findByText("You may not ask Splunk.")).toBeInTheDocument();
    await closeDrawer();
    expect(screen.getByRole("table", { name: "Rules" })).toBeInTheDocument();
  });

  it("never shows the late answer of an earlier rule under another one", async () => {
    let answer: (reply: { body: unknown }) => void = () => {};
    const api = stub((method, url, body) => {
      if (url.endsWith("/cancel")) return { body: run("CANCELLED") };
      if (method !== "POST") return undefined;
      return body?.ruleId === "r1" ? new Promise(resolve => { answer = resolve; }) : { body: done("192.0.2.40") };
    });
    mount();
    await openRule("First rule");
    await waitFor(() => expect(api.posts()).toHaveLength(1));
    await closeDrawer();
    await openRule("Second rule");
    fireEvent.click(await screen.findByRole("button", ASK_ANYWAY));
    expect(await screen.findByText("192.0.2.40")).toBeInTheDocument();
    await act(async () => { answer({ body: run("RUNNING", { runId: "run-late" }) }); });
    await waitFor(() => expect(api.cancels().map(call => call.body)).toEqual([{ runId: "run-late" }]));
    expect(screen.getByText("192.0.2.40")).toBeInTheDocument();
    expect(screen.queryByText(/part 1 of 2/)).toBeNull();
  });
});

describe("Rule activity: narrowing the opened rule", () => {
  const listWith = (over: Partial<RuleActivityList["rules"][number]>) => ({ ...LIST, rules: [{ ...LIST.rules[0], ...over }] });
  const server = (list: RuleActivityList = LIST, found: RuleActivityRun = done("192.0.2.20")) => {
    let held: RuleActivityRun | null = null;
    return stub((method, url) => {
      if (url.startsWith("/api/v2/policy/rule-activity?")) return { body: list };
      if (method === "POST") { held = found; return { body: found }; }
      return { body: ready(held) };
    });
  };
  const open = async (name = "First rule") => {
    mount();
    await openRule(name);
  };
  const levels = async () => within(await screen.findByRole("group", { name: "Which proposal" })).getAllByRole("button").map(b => b.textContent);

  it("turns one click into one question and one analysis with the four levels, with nothing to confirm", async () => {
    const api = server();
    await open();
    expect(await levels()).toEqual(["Exact (1 rule)", "Exact without noise (1 rule)", "Practical (1 rule)", "Fewest rules (1 rule)"]);
    expect(api.posts()).toHaveLength(1);
    expect(api.logs().map(call => call.url)).toEqual(["/api/v2/policy/policies/p1/rule-activity.csv?runId=run-1&kind=log"]);
    expect(analysis.sent).toHaveLength(1);
    expect(analysis.sent[0].mapping).toEqual({ source: "src", destination: "dest", port: "dest_port", protocol: "proto",
      rule: "rule_uid", time: "time", action: "action", count: "count", practical: "true", ruleId: "r1" });
    expect(analysis.sent[0].file.name).toBe("splunk-rule-log.csv");
    expect(screen.queryByRole("button", NARROW)).toBeNull();
    expect(screen.queryByRole("checkbox", { name: "I confirm the columns" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Find narrower rules" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Ask Splunk for this rule" })).toBeNull();
    expect(screen.queryByLabelText("Traffic log CSV file")).toBeNull();
    expect(screen.queryByText(/reply packets/)).toBeNull();
    const proposals = screen.getByRole("region", PROPOSALS);
    const table = screen.getByRole("table", { name: "Accesses that passed" });
    expect(proposals.compareDocumentPosition(table) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Accesses that passed" })).toBeInTheDocument();
  });

  it("shows the accesses before the analysis has answered", async () => {
    analysis.reply = () => new Promise(() => {});
    server();
    await open();
    expect(await screen.findByRole("table", { name: "Accesses that passed" })).toBeInTheDocument();
    expect(await screen.findByText("Working out narrower rules…")).toBeInTheDocument();
    expect(screen.queryByRole("region", PROPOSALS)).toBeNull();
  });

  it("asks nothing for a rule with no hit seen until the person says so", async () => {
    const api = server(listWith({ usage: "NO_HIT_SEEN" }));
    await open();
    expect(await screen.findByText(/counted no hit on this rule since the last install/)).toBeInTheDocument();
    expect(api.posts()).toHaveLength(0);
    expect(analysis.sent).toHaveLength(0);
    fireEvent.click(screen.getByRole("button", ASK_ANYWAY));
    expect(await screen.findByRole("region", PROPOSALS)).toBeInTheDocument();
    expect(api.posts()).toHaveLength(1);
    await closeDrawer();
    await openRule("First rule");
    expect(await screen.findByRole("region", PROPOSALS)).toBeInTheDocument();
    expect(api.posts()).toHaveLength(1);
  });

  it("asks and narrows a rule whose use is unknown", async () => {
    server(listWith({ usage: "UNKNOWN" }));
    await open();
    expect(await screen.findByRole("region", PROPOSALS)).toBeInTheDocument();
  });

  it("keeps the accesses when the analysis fails, and Try again does not ask Splunk", async () => {
    let failed = false;
    analysis.reply = () => { if (failed) return { body: answer() }; failed = true; return { status: 500, body: {} }; };
    const api = server();
    await open();
    expect(await screen.findByText("The analysis failed. Try again.")).toBeInTheDocument();
    expect(screen.getByRole("table", { name: "Accesses that passed" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("region", PROPOSALS)).toBeInTheDocument();
    expect(analysis.sent).toHaveLength(2);
    expect(api.posts()).toHaveLength(1);
  });

  it("asks Splunk again and works the rules out again on Ask again", async () => {
    const api = server();
    await open();
    await screen.findByRole("region", PROPOSALS);
    fireEvent.click(screen.getByRole("button", { name: "Ask again" }));
    await waitFor(() => expect(analysis.sent).toHaveLength(2));
    expect(api.posts()).toHaveLength(2);
  });

  it("says that the stored policy was read again, and analyses the same log again without asking Splunk", async () => {
    let collectedAt = "2026-12-20T10:00:00Z";
    const api = stub((method, url) => url.startsWith("/api/v2/policy/rule-activity?")
      ? { body: { ...LIST, policies: LIST.policies.map(policy => ({ ...policy, collectedAt })) } }
      : method === "POST" ? { body: done("192.0.2.20") } : undefined);
    await open();
    await screen.findByRole("region", PROPOSALS);
    collectedAt = "2026-12-20T11:00:00Z";
    fireEvent.submit(screen.getByRole("search", { hidden: true }));
    expect(await screen.findByText("The stored policy was read again after this result.")).toBeInTheDocument();
    const again = await screen.findByRole("button", { name: "Analyse again" });
    await waitFor(() => expect(again).toBeEnabled());
    fireEvent.click(again);
    await waitFor(() => expect(analysis.sent).toHaveLength(2));
    expect(analysis.sent[1].file).toBe(analysis.sent[0].file);
    expect(api.posts()).toHaveLength(1);
  });

  it("offers longer lists only where the result says they can be raised", async () => {
    analysis.reply = () => ({ body: answer(analysis.sent.length > 1 ? {} : { status: "MANUAL_REVIEW_REQUIRED",
      reasons: ["RULE_EXPANSION_LIMIT_EXCEEDED"], proposedRules: [], practical: undefined }) });
    server();
    await open();
    const longer = await screen.findByRole("button", { name: "Analyse again with this limit" });
    await waitFor(() => expect(longer).toBeEnabled());
    fireEvent.click(longer);
    await waitFor(() => expect(analysis.sent).toHaveLength(2));
    expect(analysis.sent[1].mapping.maxEntries).toBe("1000");
    await waitFor(() => expect(screen.queryByLabelText("Most entries in one list")).toBeNull());
  });

  it("never shows the proposals of an earlier rule under another one", async () => {
    let late: (reply: { body: unknown }) => void = () => {};
    analysis.reply = () => analysis.sent.length === 1 ? new Promise(resolve => { late = resolve; })
      : { body: answer({ status: "NO_TRAFFIC_OBSERVED", proposedRules: [], practical: undefined }) };
    server({ ...LIST, rules: [LIST.rules[0], { ...LIST.rules[0], ruleId: "r4", number: 4, name: "Fourth rule" }] });
    await open();
    await waitFor(() => expect(analysis.sent).toHaveLength(1));
    await closeDrawer();
    await openRule("Fourth rule");
    expect(await screen.findByText(/no usable traffic of this rule/)).toBeInTheDocument();
    await act(async () => { late({ body: answer() }); });
    expect(screen.queryByRole("group", { name: "Which proposal" })).toBeNull();
  });

  it.each<[string, Partial<RuleActivityList["rules"][number]>, RuleActivityRun, RegExp]>([
    ["a disabled rule", { enabled: false }, done("192.0.2.20"), /only an enabled rule that allows traffic/],
    ["a dropping rule", { action: "drop" }, done("192.0.2.20"), /only an enabled rule that allows traffic/],
    ["no traffic", {}, run("DONE", { logRows: 0 }), /no traffic was found/],
    ["day rows that are not there", {}, { ...done("192.0.2.20"), logRows: null, logNote: "The traffic per day is too large." }, /per day is too large/],
    ["no tcp or udp traffic", {}, { ...done("192.0.2.20"), logRows: 0 }, /no tcp or udp traffic/],
  ])("shows only the table and one reason for %s", async (_name, over, found, reason) => {
    const api = server(listWith(over), found);
    await open();
    expect(await screen.findByText(reason)).toBeInTheDocument();
    expect(screen.getByRole("table", { name: "Accesses that passed" })).toBeInTheDocument();
    expect(analysis.sent).toHaveLength(0);
    expect(api.logs()).toHaveLength(0);
    expect(screen.queryByRole("button", NARROW)).toBeNull();
  });

  it("keeps the upload of a log when Splunk is not set up", async () => {
    const api = stub((_method, url) => url.includes("/policies/") ? { body: { ...ready(), availability: "NOT_SET_UP" } } : undefined);
    await open();
    expect(await screen.findByRole("button", NARROW)).toBeInTheDocument();
    expect(screen.getByText(/Splunk is not set up/)).toBeInTheDocument();
    expect(api.posts()).toHaveLength(0);
  });
});

describe("Rule activity: a typed install time", () => {
  const KEY = "nx.ruleActivity.typedInstalls";
  // 12:30:15 in the display time, GMT+3.
  // 11:00:00 in the display time.
  const READ = "2025-03-01T08:00:00Z";
  const TYPED = "2025-03-10T09:30:15.000Z";
  const install = (over: Partial<RuleActivityList["policies"][number]["install"]>) => ({ ...LIST.policies[0].install, lastInstall: READ, readInstall: READ, ...over });
  const listOf = (over: Partial<RuleActivityList["policies"][number]["install"]> = {}): RuleActivityList =>
    ({ ...LIST, policies: [{ ...LIST.policies[0], install: install(over) }], rules: [LIST.rules[0]] });
  const typedList = listOf({ lastInstall: TYPED, basis: null, typed: true, warning: "Typed in by hand; not read from a firewall." });
  const lists = (api: ReturnType<typeof stub>) => api.calls.filter(call => call.url.startsWith("/api/v2/policy/rule-activity?")).map(call => call.url);
  const sent = (url: string) => new URL(url, "http://localhost").searchParams.getAll("installed");
  const stored = () => JSON.parse(window.localStorage.getItem(KEY) ?? "{}") as unknown;
  const serve = (list: RuleActivityList) => stub((method, url) => url.startsWith("/api/v2/policy/rule-activity?") ? { body: list }
    : method === "POST" ? { body: run("DONE", { from: TYPED, fromSource: "ENTERED" }) } : undefined);
  const enter = (value: string) => fireEvent.change(screen.getByLabelText("Last install"), { target: { value } });
  const gone = () => waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

  it("sets, changes and removes it, keeps it in the browser, sends it, and keeps the chosen groups", async () => {
    const api = stub((_method, url) => url.startsWith("/api/v2/policy/rule-activity?")
      ? { body: sent(url).length ? typedList : listOf() } : undefined);
    mount();
    await screen.findByRole("table", { name: "Rules" });
    expect(sent(lists(api)[0])).toEqual([]);
    pick("Rules shown", "Enabled (1)");
    fireEvent.click(screen.getByRole("button", { name: "Set install time" }));
    expect(screen.getByText("Kept in this browser only. Other people do not see it.")).toBeInTheDocument();
    const save = screen.getByRole("button", { name: "Save" });
    expect(save).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Remove" })).toBeNull();
    enter("2999-01-01T00:00:00");
    expect(screen.getByRole("alert")).toHaveTextContent("in the future");
    expect(save).toBeDisabled();
    enter("2025-03-01T11:00:00");
    expect(screen.getByRole("alert")).toHaveTextContent("not later than the time read from the firewall");
    expect(save).toBeDisabled();
    enter("2025-03-10T12:30:15");
    await waitFor(() => expect(save).toBeEnabled());
    fireEvent.click(save);
    expect(await screen.findByText("Typed in by hand")).toBeInTheDocument();
    expect(stored()).toEqual({ p1: TYPED });
    expect(sent(lists(api).at(-1)!)).toEqual([`p1|${TYPED}`]);
    expect(group("Rules shown").getByRole("button", { name: "Enabled (1)" })).toHaveAttribute("aria-pressed", "true");
    await gone();

    fireEvent.click(screen.getByRole("button", { name: "Change install time" }));
    expect((screen.getByLabelText("Last install") as HTMLInputElement).value).toMatch(/^2025-03-10T12:30:15/);
    enter("2025-03-11T12:30:15");
    await waitFor(() => expect(screen.getByRole("button", { name: "Save" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(stored()).toEqual({ p1: "2025-03-11T09:30:15.000Z" }));
    await gone();

    fireEvent.click(await screen.findByRole("button", { name: "Change install time" }));
    fireEvent.click(screen.getByRole("button", { name: "Remove" }));
    expect(await screen.findByRole("button", { name: "Set install time" })).toBeInTheDocument();
    expect(screen.queryByText("Typed in by hand")).toBeNull();
    expect(stored()).toEqual({});
    expect(sent(lists(api).at(-1)!)).toEqual([]);
  });

  it("sends the newest 50 of the stored times and leaves out what is not a past time", async () => {
    const times = Object.fromEntries(Array.from({ length: 51 }, (_, index) =>
      [`q${index}`, new Date(Date.UTC(2025, 0, 1, 0, index)).toISOString()]));
    window.localStorage.setItem(KEY, JSON.stringify({ ...times, bad: "yesterday", late: "2999-01-01T00:00:00Z", odd: 7 }));
    const api = stub();
    mount();
    await screen.findByRole("table", { name: "Rules" });
    const values = sent(lists(api)[0]);
    expect(values).toHaveLength(50);
    expect(values[0]).toBe(`q50|${times.q50}`);
    expect(values.some(value => value.startsWith("q0|"))).toBe(false);
  });

  it("searches without them when the stored value is not readable", async () => {
    window.localStorage.setItem(KEY, "not json");
    const api = stub();
    mount();
    await screen.findByRole("table", { name: "Rules" });
    expect(sent(lists(api)[0])).toEqual([]);
  });

  it("offers to remove the held times when the server refuses one", async () => {
    window.localStorage.setItem(KEY, JSON.stringify({ p1: TYPED }));
    stub((_method, url) => url.startsWith("/api/v2/policy/rule-activity?") && sent(url).length
      ? { status: 400, body: { error: "INSTALLED_IN_FUTURE", message: "A typed install time is in the future." } } : undefined);
    mount();
    fireEvent.click(await screen.findByRole("button", { name: "Remove all typed install times" }));
    expect(await screen.findByRole("table", { name: "Rules" })).toBeInTheDocument();
    expect(stored()).toEqual({});
  });

  it("starts the question of an opened rule at it, without asking for it", async () => {
    const api = serve(typedList);
    mount();
    await openRule("First rule");
    expect(await screen.findByText("The start of the period was typed in.")).toBeInTheDocument();
    expect(screen.queryByLabelText("Start of the period")).toBeNull();
    expect(api.posts().map(call => call.body)).toEqual([{ ruleId: "r1", from: TYPED }]);
    fireEvent.click(screen.getByRole("button", { name: "Ask again" }));
    await waitFor(() => expect(api.posts()).toHaveLength(2));
    expect(api.posts()[1].body).toEqual({ ruleId: "r1", from: TYPED });
  });
});
