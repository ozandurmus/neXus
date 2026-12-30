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
const done = (dest: string) => run("DONE", { total: 1,
  rows: [{ src: "192.0.2.1", dest, port: "443", proto: "tcp", count: 7, first: "2026-12-02T08:00:00Z", last: "2026-12-03T08:00:00Z" }] });
const ready = (current: RuleActivityRun | null = null): RuleActivityState => ({ availability: "READY", ruleKey: "UID", run: current });

type Reply = { readonly status?: number; readonly body: unknown } | Promise<{ readonly status?: number; readonly body: unknown }>;

/** What the narrowing panel reads: the held Splunk question of the rule, and the answer to a new one. */
const splunk: { held: Record<string, unknown> | null; asked: () => Reply } = { held: null, asked: () => ({ body: null }) };
const logRun = (over: Record<string, unknown> = {}) => ({ runId: "log-1", state: "RUNNING", elapsedSeconds: 1, part: 1, parts: 1,
  message: null, rows: 0, fileName: null, from: "2026-12-01T08:00:00Z", to: "2026-12-30T08:00:00Z", fromSource: "LAST_INSTALL",
  shortened: false, ...over });

function stub(handle: (method: string, url: string, body: Record<string, unknown> | undefined) => Reply | undefined = () => undefined) {
  const calls: { method: string; url: string; body?: Record<string, unknown> }[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input), method = init?.method ?? "GET";
    if (url === "/session/status") return new Response(JSON.stringify({ csrf_token: "t" }), { status: 200 });
    const body = init?.body ? JSON.parse(String(init.body)) as Record<string, unknown> : undefined;
    calls.push({ method, url, body });
    // The narrowing panel's own reads: whether the person may upload a log, and the state of its Splunk question.
    if (url.includes("/offline-analyses?")) return new Response(JSON.stringify({ analyses: [], canManage: true }), { status: 200 });
    if (url.includes("/splunk-log")) {
      if (method === "GET") return new Response(JSON.stringify({ availability: "READY", ruleKey: "UID", run: splunk.held }), { status: 200 });
      const answer = await (url.endsWith("/cancel") ? { body: logRun({ state: "CANCELLED" }) } : splunk.asked());
      return new Response(JSON.stringify(answer.body), { status: answer.status ?? 200 });
    }
    const reply = await (handle(method, url, body)
      ?? { body: url.startsWith("/api/v2/policy/rule-activity?") ? LIST : method === "GET" ? ready() : done("192.0.2.20") });
    return new Response(JSON.stringify(reply.body), { status: reply.status ?? 200 });
  }));
  return { calls, posts: () => calls.filter(call => call.method === "POST" && !call.url.endsWith("/cancel") && !call.url.includes("/splunk-log")),
    logPosts: () => calls.filter(call => call.method === "POST" && call.url.includes("/splunk-log")),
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
const ASK_LOG = { name: "Ask Splunk for this rule" };
const closeDrawer = async () => {
  fireEvent.click(screen.getByRole("button", { name: "Close" }));
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
};

afterEach(() => {
  vi.useRealTimers(); vi.unstubAllGlobals(); window.history.replaceState(null, "", "/");
  splunk.held = null; splunk.asked = () => ({ body: null });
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
    expect(await screen.findByText("192.0.2.40")).toBeInTheDocument();
    await act(async () => { answer({ body: run("RUNNING", { runId: "run-late" }) }); });
    await waitFor(() => expect(api.cancels().map(call => call.body)).toEqual([{ runId: "run-late" }]));
    expect(screen.getByText("192.0.2.40")).toBeInTheDocument();
    expect(screen.queryByText(/part 1 of 2/)).toBeNull();
  });
});

describe("Rule activity: narrowing the opened rule", () => {
  const listWith = (over: Partial<RuleActivityList["rules"][number]>) => ({ ...LIST, rules: [{ ...LIST.rules[0], ...over }] });
  const server = (list: RuleActivityList, found: number, state: "READY" | "NOT_SET_UP" = "READY") => stub((method, url) => {
    if (url.startsWith("/api/v2/policy/rule-activity?")) return { body: list };
    if (method === "POST") return { body: found ? done("192.0.2.20") : run("DONE") };
    return { body: { ...ready(), availability: state } };
  });
  const open = async () => {
    mount();
    await openRule("First rule");
  };

  it("offers it for a used, enabled, allowing rule, also when Splunk is not set up", async () => {
    const api = server(LIST, 0, "NOT_SET_UP");
    await open();
    expect(await screen.findByRole("button", NARROW)).toBeInTheDocument();
    expect(screen.getByText(/Splunk is not set up/)).toBeInTheDocument();
    expect(api.posts()).toHaveLength(0);
  });

  it("offers it when the use is unknown but accesses were found", async () => {
    server(listWith({ usage: "UNKNOWN" }), 1);
    await open();
    expect(await screen.findByRole("button", NARROW)).toBeInTheDocument();
  });

  it.each<[string, Partial<RuleActivityList["rules"][number]>, number]>([
    ["a rule with no hit seen and no access", { usage: "NO_HIT_SEEN" }, 0],
    ["a disabled rule", { enabled: false }, 1],
    ["a dropping rule", { action: "drop" }, 1],
  ])("does not offer it for %s", async (_name, over, found) => {
    const api = server(listWith(over), found);
    await open();
    await screen.findByRole("table", { name: "Accesses that passed" });
    expect(screen.queryByRole("button", NARROW)).toBeNull();
    expect(api.calls.filter(call => call.url.includes("/offline-analyses?"))).toHaveLength(0);
  });

  it("keeps the opened panel through Ask again, also when only the accesses made it appear", async () => {
    const api = server(listWith({ usage: "UNKNOWN" }), 1);
    await open();
    fireEvent.click(await screen.findByRole("button", NARROW));
    const panel = screen.getByRole("group", NARROW);
    fireEvent.click(screen.getByRole("button", { name: "Ask again" }));
    expect(screen.getByRole("group", NARROW)).toBe(panel);
    await waitFor(() => expect(api.posts()).toHaveLength(2));
    await screen.findByText("192.0.2.20");
    expect(screen.getByRole("group", NARROW)).toBe(panel);
  });

  const openPanel = async (name = "First rule") => {
    mount();
    await openRule(name);
    fireEvent.click(await screen.findByRole("button", NARROW));
  };
  const askLog = async () => {
    await waitFor(() => expect(screen.getByRole("button", ASK_LOG)).toBeEnabled());
    fireEvent.click(screen.getByRole("button", ASK_LOG));
  };
  const logCancels = (api: ReturnType<typeof stub>) => api.cancels().filter(call => call.url.includes("/splunk-log")).map(call => call.body);

  it("asks from the last install until now, with no period to choose", async () => {
    splunk.asked = () => ({ body: logRun({ state: "FAILED", message: "No answer.", shortened: true }) });
    const api = server(LIST, 1);
    await openPanel();
    expect(await screen.findByText("Period: last install until now")).toBeInTheDocument();
    expect(screen.queryByLabelText("Period")).toBeNull();
    await askLog();
    expect(await screen.findByText(/^This question: .+ to .+\.$/)).toBeInTheDocument();
    expect(screen.getByText(/Only the last 93 days are asked/)).toBeInTheDocument();
    expect(api.logPosts().map(call => call.body)).toEqual([{ ruleId: "r1", sinceInstall: true }]);
  });

  it("needs the start typed for the accesses when the install is unknown, and sends it", async () => {
    const list = { ...LIST, rules: [{ ...LIST.rules[2], enabled: true, usage: "USED" as const }] };
    splunk.asked = () => ({ body: logRun({ state: "FAILED", message: "No answer." }) });
    const api = stub((method, url) => url.startsWith("/api/v2/policy/rule-activity?") ? { body: list }
      : method === "POST" ? { body: run("DONE", { from: "2026-12-01T09:00:00Z", fromSource: "ENTERED" }) } : undefined);
    await openPanel("Third rule");
    expect(await screen.findByText("Enter the start of the period above first.")).toBeInTheDocument();
    expect(screen.getByRole("button", ASK_LOG)).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Start of the period"), { target: { value: "2026-12-01T12:00" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Show accesses from this time" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Show accesses from this time" }));
    await askLog();
    await waitFor(() => expect(api.logPosts().map(call => call.body))
      .toEqual([{ ruleId: "r3", sinceInstall: true, from: "2026-12-01T09:00:00Z" }]));
  });

  it("cannot ask while the accesses question runs", async () => {
    stub((method, url) => url.endsWith("/cancel") ? { body: run("CANCELLED") } : method === "POST" ? { body: run("RUNNING") } : undefined);
    await openPanel();
    await screen.findByText(/part 1 of 2/);
    expect(await screen.findByRole("button", ASK_LOG)).toBeDisabled();
  });

  it("cancels its running question when the drawer is closed", async () => {
    splunk.asked = () => ({ body: logRun() });
    const api = server(LIST, 1);
    await openPanel();
    await askLog();
    await screen.findByText(/^This question:/);
    expect(logCancels(api)).toEqual([]);
    await closeDrawer();
    await waitFor(() => expect(logCancels(api)).toEqual([{ runId: "log-1" }]));
  });

  it("cancels a question whose answer arrives after the drawer was closed", async () => {
    let answer: (reply: { body: unknown }) => void = () => {};
    splunk.asked = () => new Promise(resolve => { answer = resolve; });
    const api = server(LIST, 1);
    await openPanel();
    await askLog();
    await waitFor(() => expect(api.logPosts()).toHaveLength(1));
    await closeDrawer();
    await act(async () => { answer({ body: logRun({ runId: "log-late" }) }); });
    await waitFor(() => expect(logCancels(api)).toEqual([{ runId: "log-late" }]));
  });

  it("does not take a held answer of a number of days for the answer since the install", async () => {
    splunk.held = logRun({ runId: "log-days", from: null, to: null, fromSource: null, shortened: null });
    const api = server(LIST, 1);
    await openPanel();
    await waitFor(() => expect(screen.getByRole("button", ASK_LOG)).toBeEnabled());
    expect(screen.queryByText(/Asking Splunk: part 1 of 1/)).toBeNull();
    await closeDrawer();
    expect(logCancels(api)).toEqual([]);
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

  it("starts both questions of an opened rule at it, without asking for it", async () => {
    // Held answers since another start are not taken.
    splunk.held = logRun({ state: "FAILED", message: "An older answer." });
    splunk.asked = () => ({ body: logRun({ state: "FAILED", message: "No answer.", from: TYPED, fromSource: "ENTERED" }) });
    const api = serve(typedList);
    mount();
    await openRule("First rule");
    expect(await screen.findByText("The start of the period was typed in.")).toBeInTheDocument();
    expect(screen.queryByLabelText("Start of the period")).toBeNull();
    expect(api.posts().map(call => call.body)).toEqual([{ ruleId: "r1", from: TYPED }]);
    fireEvent.click(screen.getByRole("button", { name: "Ask again" }));
    await waitFor(() => expect(api.posts()).toHaveLength(2));
    expect(api.posts()[1].body).toEqual({ ruleId: "r1", from: TYPED });
    fireEvent.click(await screen.findByRole("button", NARROW));
    await waitFor(() => expect(screen.getByRole("button", ASK_LOG)).toBeEnabled());
    expect(screen.queryByText("An older answer.")).toBeNull();
    fireEvent.click(screen.getByRole("button", ASK_LOG));
    await waitFor(() => expect(api.logPosts().map(call => call.body))
      .toEqual([{ ruleId: "r1", sinceInstall: true, from: TYPED }]));
  });
});
