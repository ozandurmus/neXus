import { useState } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyRulePlan, PROTECTED_SITES_HREF } from "../src/product-modules/policy/PolicyRulePlan";
import { PolicyScreen } from "../src/product-modules/policy/PolicyScreen";
import { NO_PICKS, type PlanPicks } from "../src/product-modules/policy/policyRulePlanModel";
import { downloadText } from "../src/ui-kit/csv";

vi.mock("../src/ui-kit/csv", async original => ({ ...await original<typeof import("../src/ui-kit/csv")>(), downloadText: vi.fn() }));

const cell = (...refs: string[]) => ({ refs, negated: false });
const UID = "e32a0000-0000-4000-8000-000000000041";
const row = (number: number, ruleDecision: string, over: Record<string, unknown> = {}) => ({
  ruleId: `r${number}`, ruleUid: UID, number, name: `RULE-TANGO-${number}`, sectionName: "SECTION-ALPHA",
  source: cell("net", "net2"), destination: cell("net"), service: cell("svc"), application: cell(), "source-user": [],
  ruleDecision, decisionReasons: ["NO_HIT_RECORDED"], decisionCautions: [], relatedRules: [], wideFields: [],
  openSpace: "7375635668271104000", openSpaceKnown: true, hits: 0, lastHit: null, logged: true, ...over,
});
const objects = [
  { id: "net", name: "ADDR-TANGO-01", type: "address", status: "RESOLVED" }, { id: "net2", name: "ADDR-TANGO-02", type: "address", status: "RESOLVED" },
  { id: "svc", name: "SVC-ALPHA-443", type: "service", status: "RESOLVED" }, { id: "any", name: "Any", type: "any", status: "RESOLVED" },
];
const ROWS: Record<string, ReturnType<typeof row>[]> = {
  TURN_ON_LOG: [row(3, "TURN_ON_LOG", { decisionReasons: ["NOT_LOGGED"], logged: false })],
  DISABLE: [
    row(12, "DISABLE", { decisionCautions: ["CONFIRM_IN_LOGS", "SOURCE_IS_USER_GROUP", "NEWER"] }),
    row(39, "DISABLE", { ruleUid: "uid-39", source: cell("any"), decisionReasons: ["COVERED_BY_EARLIER_RULE"], relatedRules: [{ ruleId: "r12", number: 12 }] }),
  ],
  NARROW: [row(35, "NARROW", { decisionReasons: ["WIDE_SOURCE", "SOMETHING_NEW"], decisionCautions: ["HIDES_LOWER_RULES"], relatedRules: [{ ruleId: "r40", number: 40 }],
    wideFields: ["source"], hits: 9, lastHit: "2026-12-26T09:23:00Z" })],
  CHANGE_SERVICE: [row(50, "CHANGE_SERVICE", { decisionReasons: ["DYNAMIC_PORT_RANGE"], wideFields: ["service"] })],
  WAIT: [row(60, "WAIT", { decisionReasons: ["CHANGED_RECENTLY"] })],
  KEEP: [row(70, "KEEP", { decisionReasons: ["NOTHING_TO_DO"] })],
  CANNOT_TELL: [row(80, "CANNOT_TELL", { decisionReasons: ["CELL_UNREADABLE"], openSpace: null, openSpaceKnown: false, hits: null, logged: null })],
  KEEP_PROTECTED: [],
};
const COUNTS: [string, number, [string, number][]][] = [
  ["DISABLE", 146, [["NO_HIT_RECORDED", 100], ["LAST_HIT_OLD", 45], ["COVERED_BY_EARLIER_RULE", 1]]], ["NARROW", 107, []], ["CHANGE_SERVICE", 27, []],
  ["TURN_ON_LOG", 1, []], ["WAIT", 150, [["CHANGED_RECENTLY", 142], ["COVERING_RULE_WILL_CHANGE", 8]]], ["KEEP_PROTECTED", 0, []], ["KEEP", 458, []], ["CANNOT_TELL", 119, []],
];
const decisions = (over: Record<string, number | null> = {}, split = true) => COUNTS.filter(([id]) => over[id] !== null)
  .map(([id, count, reasons]) => ({ id, count: over[id] ?? count, ...(split ? { reasons: reasons.map(([reason, n]) => ({ id: reason, count: n })) } : {}) }));

type Over = Record<string, unknown>;
function stub({ over = {} as Over, rows = ROWS, status = (): number => 200, settings = {} as Over } = {}) {
  const urls: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const url = new URL(String(input), "http://localhost");
    urls.push(url.pathname + url.search);
    if (url.pathname.endsWith(".csv")) return new Response("csv", { status: 200 });
    if (url.pathname.endsWith("/schedule-settings")) return new Response(JSON.stringify(settings), { status: 200 });
    const code = status();
    const decision = url.searchParams.get("decision") ?? "", list = rows[decision] ?? [];
    return new Response(JSON.stringify(code !== 200 ? { error: "failed" } : {
      vendor: "CP", supported: true, complete: true, assessed: 1008, notAssessed: 0, unusedDays: 180, recentDays: 60, protectedSites: "SET",
      collectedAt: "2026-12-26T09:38:00Z", decisions: decisions(), decision, page: Number(url.searchParams.get("page")), pageSize: 100,
      total: list.length, rows: list, objects, ...over,
    }), { status: code });
  }));
  return urls;
}

const openRule = vi.fn(), openQueue = vi.fn();
function Held({ policy }: { policy: string }) {
  const [picks, setPicks] = useState<PlanPicks>(NO_PICKS);
  return <PolicyRulePlan key={policy} policy={policy} days={180} picks={picks} onPicks={setPicks} openRule={openRule} openQueue={openQueue} />;
}
const themed = (policy: string) => <ThemeProvider theme={m3Theme}><Held policy={policy} /></ThemeProvider>;
const mount = (policy = "p1") => render(themed(policy));
const step = (id: string) => document.querySelector<HTMLElement>(`[data-plan-step="${id}"]`)!;
const part = (key: string) => document.querySelector<HTMLElement>(`[data-plan-part="${key}"]`)!;
const table = (title: string) => screen.findByRole("table", { name: `Plan: ${title}` });
const detail = (ruleId: string) => document.querySelector<HTMLElement>(`[data-plan-detail="${ruleId}"]`)!;
const openLine = (number: number) => fireEvent.click(screen.getByRole("button", { name: `Details of rule ${number}` }));
const pick = (number: number) => fireEvent.click(screen.getByRole("checkbox", { name: `Pick rule ${number}` }));

afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.restoreAllMocks(); vi.clearAllMocks(); window.history.replaceState(null, "", "/"); });

describe("the plan's result and steps", () => {
  it("says one result whose parts add up, and lists the steps in the order of work", async () => {
    const urls = stub();
    mount();
    await table("Turn on logging");
    expect(document.querySelector("[data-plan-result]")).toHaveTextContent("280 of 1,008 rules can be disabled or made smaller");
    expect(document.querySelector("[data-plan-summary]")).toHaveTextContent("146 to disable, 134 to make smaller. 1 more needs logging first.");
    expect(document.querySelector("[data-plan-summary]")).toHaveTextContent("confirm in the traffic log. Nothing is changed here.");
    const parts = [...document.querySelectorAll("[data-plan-part]")].map(element => element.textContent);
    expect(parts).toEqual(["Disable 146", "Make smaller 134", "Turn on logging 1", "Not yet 150", "Needs a person 119", "Keep 458"]);
    expect(146 + 134 + 1 + 150 + 119 + 458).toBe(1008);
    expect([...document.querySelectorAll("[data-plan-step]")].map(element => element.getAttribute("data-plan-step")))
      .toEqual(["TURN_ON_LOG", "DISABLE", "NARROW", "CHANGE_SERVICE", "INSTALL", "WAIT"]);
    expect(step("TURN_ON_LOG")).toHaveAttribute("aria-current", "step");
    expect(step("DISABLE")).toHaveTextContent("145 without a hit in 180 days, 1 covered");
    expect(step("WAIT")).toHaveTextContent("142 changed recently, 8 wait for an earlier step");
    expect(step("INSTALL")).toHaveTextContent("Done on the manager");
    expect(document.querySelector("[data-plan-behind]")).toHaveTextContent("8 rules wait behind a rule of this plan");
    expect(document.querySelector("[data-decisions-protected]")).toBeNull();
    expect(urls[0]).toContain("decision=TURN_ON_LOG&page=0&q=&days=180&order=rule");
  });

  it("says in words that a rule without a hit is not old enough yet", async () => {
    const waiting = decisions().map(item => item.id === "WAIT"
      ? { ...item, reasons: [{ id: "CHANGED_RECENTLY", count: 64 }, { id: "UNUSED_NOT_PROVEN_YET", count: 86 }] } : item);
    stub({ over: { decisions: waiting }, rows: { ...ROWS, WAIT: [row(60, "WAIT", { decisionReasons: ["UNUSED_NOT_PROVEN_YET"] })] } });
    mount();
    await table("Turn on logging");
    expect(step("WAIT")).toHaveTextContent("64 changed recently, 86 without a hit, not old enough");
    fireEvent.click(step("WAIT"));
    await table("Come back later");
    openLine(60);
    expect(detail("r60")).toHaveTextContent("No hit, but the rule changed inside the unused window: look again when it is older.");
  });

  it("opens the first step with rules, keeps an empty step visible, and unfolds the lists outside the plan", async () => {
    stub({ over: { decisions: decisions({ TURN_ON_LOG: 0 }) } });
    mount();
    await table("Disable");
    expect(step("TURN_ON_LOG")).toHaveTextContent("0");
    expect(step("DISABLE")).toHaveAttribute("aria-current", "step");
    fireEvent.click(step("TURN_ON_LOG"));
    await waitFor(() => expect(step("TURN_ON_LOG")).toHaveAttribute("aria-current", "step"));
    expect(step("CANNOT_TELL")).toBeNull();
    fireEvent.click(document.querySelector("[data-plan-rest]")!);
    expect(step("KEEP_PROTECTED")).toHaveTextContent("Protected site");
    fireEvent.click(step("CANNOT_TELL"));
    await table("Needs a person");
    expect(document.querySelector("[data-plan-heading]")).toHaveTextContent("Needs a person, 119 rules");
    fireEvent.click(part("keep"));
    await table("Keep");
    fireEvent.click(part("smaller"));
    await table("Narrow");
    expect(document.querySelector("[data-plan-heading]")).toHaveTextContent("Step 3: Narrow, 107 rules");
  });

  it("says UNKNOWN for a count the server did not give, never zero", async () => {
    stub({ over: { decisions: decisions({ NARROW: null }), complete: false, notAssessed: 4 } });
    mount();
    await table("Turn on logging");
    expect(document.querySelector("[data-plan-result]")).toHaveTextContent("UNKNOWN of 1,008 rules");
    expect(part("smaller")).toHaveTextContent("Make smaller UNKNOWN");
    expect(step("NARROW")).toHaveTextContent("UNKNOWN");
    expect(document.querySelector("[data-plan-summary]")).toHaveTextContent("4 more rules are not assessed.");
    expect(document.querySelector("[data-decisions-incomplete]")).not.toBeNull();
  });

  it("works without the fields an older server does not send", async () => {
    stub({ over: { decisions: decisions({ TURN_ON_LOG: 0 }, false) }, rows: { DISABLE: [row(12, "DISABLE", { ruleUid: undefined })] } });
    mount();
    const list = await table("Disable");
    expect(list).toHaveTextContent("not given");
    expect(step("DISABLE").textContent).toBe("2Disable146");
    expect(document.querySelector("[data-plan-behind]")).toBeNull();
    expect(screen.queryByRole("alert")).toBeNull();
    openLine(12);
    expect(detail("r12")).toHaveTextContent("not given");
  });

  it.each([["NOT_SET", "No protected site is set"], ["UNREADABLE", "The network list could not be read"]])("says protected sites %s first and links to the setting when the server has it", async (state, words) => {
    stub({ over: { protectedSites: state }, settings: { protected_sites: [] } });
    mount();
    await table("Turn on logging");
    expect(document.querySelector("[data-decisions-protected]")).toHaveTextContent(words);
    expect(await screen.findByRole("link", { name: "Choose the site" })).toHaveAttribute("href", PROTECTED_SITES_HREF);
  });

  it("offers no link to a setting an older server does not have", async () => {
    const urls = stub({ over: { protectedSites: "NOT_SET" } });
    mount();
    await table("Turn on logging");
    await waitFor(() => expect(urls.some(url => url.includes("/schedule-settings"))).toBe(true));
    expect(screen.queryByRole("link", { name: "Choose the site" })).toBeNull();
  });
});

describe("a line opens in place", () => {
  it("shows a rule to disable with why, what is not proven and the next step", async () => {
    stub({ over: { decisions: decisions({ TURN_ON_LOG: 0 }) } });
    mount();
    const list = await table("Disable");
    expect(within(list).getByRole("columnheader", { name: "Evidence" })).toBeInTheDocument();
    expect(list).toHaveTextContent("e32a…41");
    expect(list).toHaveTextContent("ADDR-TANGO-01 +1");
    expect(list).toHaveTextContent("ANY");
    expect(list).toHaveTextContent("Covered by rule 12");
    openLine(12);
    const unused = detail("r12");
    expect(screen.getByRole("button", { name: "Details of rule 12" })).toHaveAttribute("aria-expanded", "true");
    expect(unused).toHaveTextContent("ADDR-TANGO-01, ADDR-TANGO-02");
    expect(unused).toHaveTextContent("No hit is recorded in the counter.");
    expect(unused).toHaveTextContent("Confirm in the traffic log");
    expect(unused).toHaveTextContent("Source is a user group: its addresses are not known here, so the decision rests on use, destination and service.");
    expect(unused).toHaveTextContent("UNKNOWN");
    expect(unused).toHaveTextContent("That no traffic uses it: no log has been read");
    expect(unused).toHaveTextContent("2 source entries × 1 destination entry × 1 service entry");
    expect(unused.textContent).not.toMatch(/quintillion|quadrillion/);
    fireEvent.click(within(unused).getByRole("button", { name: "Open rule 12 in the unused queue" }));
    expect(openQueue).toHaveBeenLastCalledWith("unused", "r12");
    fireEvent.click(within(unused).getByRole("button", { name: "Open rule 12" }));
    expect(openRule).toHaveBeenLastCalledWith("r12", 180);
    openLine(39);
    expect(detail("r12")).toBeNull();
    expect(detail("r39")).toHaveTextContent("any source × 1 destination entry");
    fireEvent.click(within(detail("r39")).getByRole("button", { name: "Open rule 39 in the shadowed queue" }));
    expect(openQueue).toHaveBeenLastCalledWith("shadowed", "r39");
    fireEvent.click(within(detail("r39")).getByRole("button", { name: "Rule 12 takes this traffic first" }));
    expect(openRule).toHaveBeenLastCalledWith("r12", 180);
  });

  it.each([["NARROW", "Narrow", 35, "The source is wide."], ["CHANGE_SERVICE", "Change the service", 50, "The service includes a dynamic port range."]])(
    "puts Now beside Proposed for %s, with no log read yet", async (id, title, number, why) => {
      stub();
      mount();
      await table("Turn on logging");
      fireEvent.click(step(id));
      const list = await table(title);
      expect(within(list).getByRole("columnheader", { name: "Last hit" })).toBeInTheDocument();
      openLine(number);
      const opened = detail(`r${number}`);
      const compare = within(opened).getByRole("table", { name: `Rule ${number}: now and proposed` });
      expect(compare).toHaveTextContent("NowProposed");
      expect(compare).toHaveTextContent("No traffic log read yet");
      expect(compare).toHaveTextContent("(wide)");
      expect(opened).toHaveTextContent(why);
      fireEvent.click(within(opened).getByRole("button", { name: `Narrow rule ${number} from a log` }));
      expect(openRule).toHaveBeenLastCalledWith(`r${number}`, 180);
      if (number === 35) {
        expect(opened).toHaveTextContent("Hides lower rules");
        fireEvent.click(within(opened).getByRole("button", { name: "This rule hides rule 40" }));
        expect(openRule).toHaveBeenLastCalledWith("r40", 180);
      }
    });

  it.each([
    ["TURN_ON_LOG", "Turn on logging", 3, "The rule does not log.", "logging says nothing about the past"],
    ["WAIT", "Come back later", 60, "The rule changed in the last 60 days.", "That the rule is fine"],
    ["KEEP", "Keep", 70, "Nothing to change was found.", "That the rule is safe"],
    ["CANNOT_TELL", "Needs a person", 80, "A cell of the rule could not be read.", "how much that opens is not known"],
  ])("opens a rule of %s by a click on its line", async (id, title, number, why, notProven) => {
    stub();
    mount();
    await table("Turn on logging");
    if (id === "KEEP" || id === "CANNOT_TELL") fireEvent.click(document.querySelector("[data-plan-rest]")!);
    fireEvent.click(step(id));
    const list = await table(title);
    const evidence: string = title === "Needs a person" ? "not reported" : "0 hits reported";
    fireEvent.click(within(list).getByText(evidence));
    expect(detail(`r${number}`)).toHaveTextContent(why);
    expect(detail(`r${number}`)).toHaveTextContent(notProven);
    expect(within(detail(`r${number}`)).queryByRole("button", { name: /queue|from a log/ })).toBeNull();
  });
});

describe("the ticked rules", () => {
  const groups = `Disable (2)\n12\t${UID}\n39\tuid-39\n\nNarrow (1)\n35\t${UID}`;

  it("stay across steps, filter and page, are copied by step and saved as csv, and can be cleared", async () => {
    const urls = stub({ over: { total: 250, decisions: decisions({ TURN_ON_LOG: 0 }) } });
    const writeText = vi.fn(async (_text: string) => {});
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    mount();
    await table("Disable");
    expect(document.querySelector("[data-plan-picks]")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Select the 2 rules of this page" }));
    fireEvent.click(step("NARROW"));
    await table("Narrow");
    pick(35);
    expect(document.querySelector("[data-plan-picks]")).toHaveTextContent("3 rules picked: 2 Disable, 1 Narrow");
    await waitFor(() => expect(screen.getByRole("button", { name: "Next rule decisions" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Next rule decisions" }));
    fireEvent.change(screen.getByLabelText("Filter rule decisions"), { target: { value: "TANGO" } });
    await waitFor(() => expect(urls.some(url => url.includes("page=0&q=TANGO"))).toBe(true));
    fireEvent.click(step("DISABLE"));
    await table("Disable");
    expect(screen.getByRole("checkbox", { name: "Pick rule 12" })).toBeChecked();

    fireEvent.click(screen.getByRole("button", { name: "Copy numbers and UIDs" }));
    expect(await screen.findByText("Copied 3 rules.")).toBeInTheDocument();
    expect(writeText).toHaveBeenLastCalledWith(groups);

    fireEvent.click(screen.getByRole("button", { name: "CSV" }));
    const [name, csv] = vi.mocked(downloadText).mock.calls[0];
    expect(name).toBe("policy-plan-picked-rules.csv");
    const lines = csv.trim().split("\r\n");
    expect(lines).toHaveLength(4);
    expect(lines[0]).toContain("\"Step\",\"Rule number\",\"UID\"");
    expect(lines[1]).toContain(`"Disable","12","${UID}","SECTION-ALPHA","RULE-TANGO-12","ADDR-TANGO-01, ADDR-TANGO-02","ADDR-TANGO-01","SVC-ALPHA-443"`);
    expect(lines[3]).toContain("\"Narrow\",\"35\"");

    pick(12);
    expect(document.querySelector("[data-plan-picks]")).toHaveTextContent("2 rules picked: 1 Disable, 1 Narrow");
    fireEvent.click(screen.getByRole("button", { name: "Clear" }));
    expect(document.querySelector("[data-plan-picks]")).toBeNull();
  });

  it("keeps a name a spreadsheet would read as a formula as text, and says when copying fails", async () => {
    stub({ over: { decisions: decisions({ TURN_ON_LOG: 0 }) }, rows: { DISABLE: [row(12, "DISABLE", { name: "=1+1" })] } });
    Object.defineProperty(navigator, "clipboard", { value: undefined, configurable: true });
    mount();
    await table("Disable");
    pick(12);
    fireEvent.click(screen.getByRole("button", { name: "CSV" }));
    expect(vi.mocked(downloadText).mock.calls[0][1]).toContain("\"'=1+1\"");
    fireEvent.click(screen.getByRole("button", { name: "Copy numbers and UIDs" }));
    expect(await screen.findByText("Copying failed in this browser. Use CSV.")).toBeInTheDocument();
  });

  it("are dropped when the policy changes, also on the way back", async () => {
    stub({ over: { decisions: decisions({ TURN_ON_LOG: 0 }) } });
    const view = mount("p1");
    await table("Disable");
    pick(12);
    for (const policy of ["p2", "p1"]) {
      view.rerender(themed(policy));
      await table("Disable");
      expect(document.querySelector("[data-plan-picks]")).toBeNull();
      expect(screen.getByRole("checkbox", { name: "Pick rule 12" })).not.toBeChecked();
    }
  });
});

describe("states and exports", () => {
  it("says not available yet on 404", async () => {
    stub({ status: () => 404 });
    mount();
    expect(await screen.findByText(/Not available yet/)).toBeInTheDocument();
    expect(document.querySelector("[data-plan-result]")).toBeNull();
  });

  it("says it is loading, then an error, and reads again on retry", async () => {
    let code = 500;
    stub({ status: () => code });
    mount();
    expect(screen.getByRole("status")).toHaveTextContent("Loading the plan…");
    expect(await screen.findByText("Rule decisions could not be read.")).toBeInTheDocument();
    code = 200;
    fireEvent.click(screen.getByRole("button", { name: "Retry rule decisions" }));
    expect(await table("Turn on logging")).toBeInTheDocument();
  });

  it("says an unsupported vendor is not evaluated", async () => {
    stub({ over: { supported: false, decisions: undefined } });
    mount();
    expect(await screen.findByText(/not evaluated for this policy's vendor/)).toBeInTheDocument();
    expect(document.querySelector("[data-plan-step]")).toBeNull();
  });

  it("exports one list or all, in the policy's order", async () => {
    const urls = stub();
    URL.createObjectURL = vi.fn(() => "blob:x"); URL.revokeObjectURL = vi.fn();
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    mount();
    await table("Turn on logging");
    await waitFor(() => expect(screen.getByRole("button", { name: "Export this list CSV" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Export this list CSV" }));
    await waitFor(() => expect(urls.some(url => url.includes("rule-decisions.csv?decision=TURN_ON_LOG&q=&days=180&order=rule"))).toBe(true));
    await waitFor(() => expect(screen.getByRole("button", { name: "Export all decisions CSV" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Export all decisions CSV" }));
    await waitFor(() => expect(urls.some(url => url.includes("rule-decisions.csv?decision=&q=&days=180&order=rule"))).toBe(true));
  });
});

describe("the Policy Insights and Rule improvements tabs of the Policy screen", () => {
  const policy = { id: "p1", sourceId: "s1", sourceName: "MGR-BRAVO-01", vendor: "CP", containerId: "c1", containerName: "DOM-TANGO-01", name: "POL-TANGO-01",
    collectedAt: "2026-12-26T09:38:00Z", artefactRef: "artifact-1", targets: [] };
  const serve = () => {
    const urls: string[] = [];
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
      const url = new URL(String(input), "http://localhost");
      urls.push(url.pathname + url.search);
      const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200 });
      if (url.pathname.endsWith("/sources")) return json({ sources: [{ sourceId: "s1", sourceName: "MGR-BRAVO-01", vendor: "CP" }], canCollect: false });
      if (url.pathname.endsWith("/devices")) return json({ policies: [policy], devices: [] });
      if (url.pathname.endsWith("/rule-decisions")) return json({ vendor: "CP", supported: true, complete: true, assessed: 1008, unusedDays: 180, recentDays: 60,
        protectedSites: "SET", collectedAt: policy.collectedAt, decisions: decisions({ TURN_ON_LOG: 0 }), decision: url.searchParams.get("decision"), page: 0, pageSize: 100,
        total: 2, rows: ROWS[url.searchParams.get("decision") ?? ""] ?? [], objects });
      if (url.pathname.endsWith("/insights")) return json({ vendor: "CP", supported: true, insights: [], total: 0, page: 0, pageSize: 200, days: 180, complete: true, byType: {}, byGrade: {},
        counts: { rules: 1, decided: 1, upToWithLogs: 0, logResolvable: 0, collectionResolvable: 0, notResolvable: 0, notReadable: 0, waiting: 0, notDecidable: [], waitingRules: [],
          hitsCollected: 1, hitsMissing: 0, disabledRules: 0, outsideSecurityRules: 0 } });
      if (url.pathname.endsWith("/proposals")) return json({ proposals: [] });
      if (url.pathname.endsWith("/policies/p1")) return json({ metadata: policy, sections: [], objects: [], page: 0, pageSize: 200, total: 0 });
      return json({});
    }));
    return urls;
  };
  const open = (address: string) => {
    window.history.replaceState(null, "", address);
    render(<ThemeProvider theme={m3Theme}><PolicyScreen /></ThemeProvider>);
  };
  const tab = (name: string) => screen.getByRole("tab", { name });
  const address = () => new URLSearchParams(window.location.search);

  it.each(["improvements", "plan"])("opens Rule improvements, with its one line, for tab=%s", async slug => {
    serve();
    open(`/?screen=policy&tab=${slug}&policy_id=p1`);
    await table("Disable");
    expect(tab("Rule improvements")).toHaveAttribute("aria-selected", "true");
    expect(screen.getByText("Extra: what could be made better, one proposal per rule. The findings are in Policy Insights.")).toBeInTheDocument();
  });

  it.each(["insights", "findings", "hygiene"])("opens Policy Insights for tab=%s", async slug => {
    serve();
    open(`/?screen=policy&tab=${slug}&policy_id=p1`);
    await screen.findByRole("region", { name: "Action queues" });
    expect(tab("Policy Insights")).toHaveAttribute("aria-selected", "true");
    fireEvent.click(tab("Rule improvements"));
    expect(address().get("tab")).toBe("improvements");
    fireEvent.click(tab("Policy Insights"));
    expect(address().get("tab")).toBe("insights");
  });

  it("opens Rule improvements for the old Rule decisions address", async () => {
    serve();
    open("/?screen=policy&tab=insights&policy_id=p1&queue=decisions");
    await table("Disable");
    expect(tab("Rule improvements")).toHaveAttribute("aria-selected", "true");
    fireEvent.click(tab("Policy Insights"));
    expect(tab("Policy Insights")).toHaveAttribute("aria-selected", "true");
    expect(address().get("tab")).toBe("insights");
    expect(address().get("queue")).toBeNull();
    await screen.findByRole("region", { name: "Action queues" });
    expect(document.querySelector('[data-queue-card="decisions"]')).toBeNull();
  });

  it("opens Policy Insights for any other Insights address, on the same queue", async () => {
    serve();
    open("/?screen=policy&tab=insights&policy_id=p1&queue=unused");
    await screen.findByRole("region", { name: "Action queues" });
    expect(tab("Policy Insights")).toHaveAttribute("aria-selected", "true");
    expect(document.querySelector('[data-queue-card="unused"]')).toHaveAttribute("aria-pressed", "true");
  });

  it("leads from a rule of Rule improvements to its queue and keeps the ticked rules on the way back", async () => {
    serve();
    open("/?screen=policy&tab=improvements&policy_id=p1");
    await table("Disable");
    pick(12);
    openLine(12);
    fireEvent.click(screen.getByRole("button", { name: "Open rule 12 in the unused queue" }));
    await screen.findByRole("region", { name: "Action queues" });
    expect(tab("Policy Insights")).toHaveAttribute("aria-selected", "true");
    expect(address().get("queue")).toBe("unused");
    expect(address().get("insightRule")).toBe("r12");
    expect(document.querySelector('[data-queue-card="unused"]')).toHaveAttribute("aria-pressed", "true");
    fireEvent.click(tab("Rule improvements"));
    await table("Disable");
    expect(address().get("queue")).toBeNull();
    expect(screen.getByRole("checkbox", { name: "Pick rule 12" })).toBeChecked();
  });
});
