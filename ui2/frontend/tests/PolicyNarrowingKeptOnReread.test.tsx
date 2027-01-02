import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyScreen } from "../src/product-modules/policy/PolicyScreen";
import { RuleActivityScreen } from "../src/product-modules/policy/RuleActivityScreen";
import type { PolicyInsight, PolicyMetadata, PolicyRule } from "../src/auth/adminApi";
import { expandByText, openPicker, findButtonByText, findByAria, getByAria, getFieldByLabel } from "./fastQueries";

/**
 * The stored policy is read again while a rule is being narrowed from a log: the panel of the rule stays as it was, says that
 * its result is older, and a recomputation keeps a tick only on a proposed rule that is still the same.
 */
const FIRST = "2026-12-01T10:00:00Z", SECOND = "2026-12-01T11:00:00Z";
const NARROW = { name: "Narrow this rule from a log" };
const OLDER = "The stored policy was read again after this result.";

const empty = { refs: [], negated: false };
const rule = (id: string, number: number, name: string): PolicyRule => ({ id, uuid: id, number, name, enabled: true, source: empty, destination: empty,
  service: empty, application: empty, action: "Accept", log: "Log", comment: "", extras: {}, permissiveness: { level: "High", reasons: ["Any source"] } });
const metadata: PolicyMetadata = { id: "policy-1", sourceId: "source-1", sourceName: "MGR-BRAVO-01", vendor: "CP", containerId: "container-1",
  containerName: "DOM-TANGO-01", name: "OBJ-POLICY-01", collectedAt: FIRST, artefactRef: "artifact-1", ruleCount: 1, accessRuleCount: 1, natRuleCount: 0, targets: [] };

const line = (position: number, destination: string) => ({ position, source: ["192.0.2.10"], destination: [destination], service: ["tcp/443"],
  distinctFlows: 1, flowCount: 1, firstSeen: "", lastSeen: "" });
const OLD_RULES = [line(1, "198.51.100.1"), line(2, "198.51.100.2"), line(3, "198.51.100.3")];
// Rule 1 and rule 2 are the same, rule 3 changed.
const NEW_RULES = [line(1, "198.51.100.1"), line(2, "198.51.100.2"), line(3, "198.51.100.9")];

/** What the server holds; a test changes it and then has the screen read again. */
interface Stored { collectedAt: string; rules: PolicyRule[]; gate: Promise<void>; analyses: number; narrowed: (typeof OLD_RULES)[] }
const stored = (): Stored => ({ collectedAt: FIRST, rules: [rule("rule-1", 1, "RULE-TANGO-1")], gate: Promise.resolve(), analyses: 0, narrowed: [OLD_RULES, NEW_RULES] });

const reply = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
/** The narrowing panel's own requests, the same on every screen. */
function narrowing(state: Stored, url: string, init?: RequestInit): Response | undefined {
  if (url.includes("/offline-analyses?")) return reply({ analyses: [], canManage: true });
  if (!(init?.body instanceof FormData)) return undefined;
  if (url.endsWith("/cleanup-run")) return reply({ cleanupRun: { runId: "run-1" } }, 201);
  const rules = state.narrowed[Math.min(state.analyses++, state.narrowed.length - 1)];
  return reply({ status: "PROVISIONAL_RECOMMENDATION", reasons: [], ruleId: "rule-1", limitations: [], collectedAt: state.collectedAt,
    distinctFlows: rules.length, canSendToCleanup: true, resultSha256: "a".repeat(64), proposedRules: rules });
}

// Text, aria-label and <label> lookups: role-with-name queries over the whole page are too slow on a busy test host (fastQueries).
async function analyse(entries = "900") {
  fireEvent.click(await findButtonByText("Narrow this rule from a log"));
  const text = "src,dst,dport,proto,rule,time\n192.0.2.10,198.51.100.1,443,tcp,rule-1,2026-10-01T10:00:00Z\n";
  const file = new File([text], "log.csv", { type: "text/csv" });
  // jsdom has no Blob.text(); the preview reads the slice it takes of the picked file.
  vi.spyOn(file, "slice").mockReturnValue({ size: file.size, text: async () => text } as Blob);
  fireEvent.change(getByAria(document.body, "Traffic log CSV file"), { target: { files: [file] } });
  const confirm = (await screen.findByText("I confirm the columns")).closest("label")!.querySelector<HTMLInputElement>('input[type="checkbox"]')!;
  await waitFor(() => expect(confirm).toBeEnabled());
  fireEvent.click(confirm);
  fireEvent.change(getFieldByLabel("Most entries in one list"), { target: { value: entries } });
  const find = await findButtonByText("Find narrower rules");
  await waitFor(() => expect(find).toBeEnabled());
  fireEvent.click(find);
  await findByAria("Narrower rules");
}
const tickOf = (position: number) => getByAria(document.body, `Send rule ${position}`) as HTMLInputElement;
async function untick(position: number) {
  await waitFor(() => expect(tickOf(position)).toBeEnabled());
  fireEvent.click(tickOf(position));
  expect(tickOf(position).checked).toBe(false);
}
/** The older-result warning goes away as soon as the computation starts; the new result is there only when it is shown again. */
async function resultIsCurrent() {
  await waitFor(() => {
    expect(screen.queryByText(OLDER)).toBeNull();
    expect(getByAria(document.body, "Narrower rules").closest("[hidden]")).toBeNull();
  });
}
async function analyseAgain() {
  const again = await findButtonByText("Analyse again");
  await waitFor(() => expect(again).toBeEnabled());
  fireEvent.click(again);
  await resultIsCurrent();
}
/** File, columns, confirmation, entry limit, result and ticks are all as they were. */
function asItWas(panel: HTMLElement) {
  expect(screen.getByRole("group", { ...NARROW, hidden: true })).toBe(panel);
  expect(within(panel).getByText("log.csv")).toBeInTheDocument();
  expect((within(panel).getByRole("checkbox", { name: "I confirm the columns", hidden: true }) as HTMLInputElement).checked).toBe(true);
  expect((within(panel).getByRole("spinbutton", { name: "Most entries in one list", hidden: true }) as HTMLInputElement).value).toBe("900");
  expect([1, 2, 3].map(n => (within(panel).getByRole("checkbox", { name: `Send rule ${n}`, hidden: true }) as HTMLInputElement).checked))
    .toEqual([true, false, true]);
}
afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.unstubAllGlobals(); window.history.replaceState(null, "", "/"); window.localStorage.clear(); });

// ---- The rules table of the Policy screen ----

function policyServer(state: Stored) {
  const current = () => ({ ...metadata, collectedAt: state.collectedAt });
  vi.stubGlobal("fetch", vi.fn(async (input: string, init?: RequestInit) => {
    const url = String(input), params = new URL(url, "https://example.invalid").searchParams;
    const panel = narrowing(state, url, init);
    if (panel) return panel;
    if (url === "/api/v2/policy/sources") return reply({ canCollect: false, sources: [{ sourceId: "source-1", sourceName: "MGR-BRAVO-01", vendor: "CP" }] });
    if (url === "/api/v2/policy/devices") return reply({ policies: [current()], devices: [] });
    if (url.startsWith("/api/v2/policy/tree")) return reply(params.get("container") ? { policies: [current()] }
      : params.get("source") ? { containers: [{ containerId: metadata.containerId, containerName: metadata.containerName }] }
        : { sources: [{ sourceId: "source-1", sourceName: "MGR-BRAVO-01", vendor: "CP" }] });
    if (url.startsWith("/api/v2/policy/policies/policy-1/rules?")) {
      const found = state.rules.find(r => r.id === "rule-1");
      return found ? reply({ metadata: current(), rule: found, section: { id: "section-1", name: "OBJ-SECTION-01", source: "CP access layer", parentRuleId: null, rules: [], total: 1 },
        objects: [] }) : reply({ error: "NOT_FOUND" }, 404);
    }
    if (url.startsWith("/api/v2/policy/policies/policy-1/insights?")) return reply(insightsPage(state));
    if (url.startsWith("/api/v2/policy/policies/policy-1/insight?")) {
      return state.rules.some(r => r.id === "rule-1") ? reply(insightDetail(state)) : reply({ error: "NOT_FOUND" }, 404);
    }
    if (url.startsWith("/api/v2/policy/policies/policy-1?")) {
      await state.gate;
      return reply({ metadata: current(), objects: [], page: 0, pageSize: 200, total: state.rules.length,
        sections: [{ id: "section-1", name: "OBJ-SECTION-01", source: "CP access layer", parentRuleId: null, rules: state.rules, total: state.rules.length }] });
    }
    return reply({ error: "NOT_FOUND" }, 404);
  }));
}
const mountPolicy = () => render(<ThemeProvider theme={m3Theme}><PolicyScreen /></ThemeProvider>);
async function openRuleRow() {
  await openPicker();
  await expandByText(metadata.sourceName);
  fireEvent.click(await findButtonByText(metadata.containerName));
  fireEvent.click(await findByAria(`Policy ${metadata.name}`));
  fireEvent.click(await screen.findByText("RULE-TANGO-1"));
}
const refresh = () => fireEvent.click(screen.getByRole("button", { name: "Refresh snapshots", hidden: true }));
const settle = () => act(() => new Promise<void>(done => setTimeout(done, 50)));

describe("The rules table reads the policy again", () => {
  async function ready(state = stored()) {
    policyServer(state);
    mountPolicy();
    await openRuleRow();
    await analyse();
    await untick(2);
    return { state, panel: screen.getByRole("group", NARROW) };
  }

  it("keeps the panel while the policy is read and after it, and says that the result is older", async () => {
    const { state, panel } = await ready();
    expect(screen.queryByText(OLDER)).toBeNull();
    let release = () => {};
    state.gate = new Promise<void>(done => { release = done; });
    state.collectedAt = SECOND;
    refresh();
    await settle();
    asItWas(panel);
    release();
    expect(await screen.findByText(OLDER)).toBeInTheDocument();
    asItWas(panel);
  });

  it("says nothing when the stored policy is the same one", async () => {
    const { panel } = await ready();
    refresh();
    await settle();
    asItWas(panel);
    expect(screen.queryByText(OLDER)).toBeNull();
  });

  it("keeps a tick after the recomputation only on a proposed rule that is still the same", async () => {
    const { state } = await ready();
    state.collectedAt = SECOND;
    refresh();
    await analyseAgain();
    expect([1, 2, 3].map(n => tickOf(n).checked)).toEqual([true, false, false]);
    expect(screen.getByText("1 tick was dropped: that proposed rule is not in the new result as before.")).toBeInTheDocument();
  });

  it("keeps the ticks too when the same file is analysed again with the usual button", async () => {
    const { state } = await ready();
    state.collectedAt = SECOND;
    state.narrowed = [OLD_RULES, OLD_RULES];
    refresh();
    await screen.findByText(OLDER);
    const find = await findButtonByText("Find narrower rules");
    await waitFor(() => expect(find).toBeEnabled());
    fireEvent.click(find);
    await resultIsCurrent();
    expect([1, 2, 3].map(n => tickOf(n).checked)).toEqual([true, false, true]);
    expect(screen.queryByText(/dropped/)).toBeNull();
  });

  it("takes the panel away when the rule is not in the new policy", async () => {
    const { state } = await ready();
    state.collectedAt = SECOND;
    state.rules = [rule("rule-7", 1, "RULE-TANGO-7")];
    refresh();
    expect(await screen.findByText("RULE-TANGO-7")).toBeInTheDocument();
    expect(screen.queryByRole("group", NARROW)).toBeNull();
    expect(screen.queryByText("log.csv")).toBeNull();
  });
});

describe("The rule drawer reads the policy again", () => {
  async function ready(state = stored()) {
    window.history.replaceState(null, "", "/?screen=policy&policy_id=policy-1&rule=rule-1");
    policyServer(state);
    mountPolicy();
    await screen.findByRole("dialog", { name: "Rule details" });
    await analyse();
    await untick(2);
    return { state, panel: screen.getByRole("group", NARROW) };
  }

  it("keeps the drawer and its panel, and says that the result is older", async () => {
    const { state, panel } = await ready();
    state.collectedAt = SECOND;
    refresh();
    expect(await screen.findByText(OLDER)).toBeInTheDocument();
    asItWas(panel);
  });

  it("closes when the rule is not in the new policy", async () => {
    const { state } = await ready();
    state.collectedAt = SECOND;
    state.rules = [];
    refresh();
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Rule details" })).toBeNull());
    expect(screen.queryByText("log.csv")).toBeNull();
  });
});

// ---- The insight detail of Policy Insights ----

const insight: PolicyInsight = { insightId: "66666666-6666-6666-6666-666666666666", insightType: "I6", evidenceGrade: "PROVEN", insightScope: "package",
  rules: [{ ruleId: "rule-1", number: 1, name: "RULE-TANGO-1", insightRole: "subject" }], objectIds: [],
  raiseTo: { evidenceGrade: "SUPPORTED", insightNeeds: "TRAFFIC_LOGS" }, insightCaveats: [], evidence: ["Any source"],
  counter: { permissivenessLevel: "High", permissivenessScore: 9 } };
const insightsPage = (state: Stored) => ({ vendor: "CP", supported: true, insights: [insight], total: 1, page: 0, pageSize: 200, days: 90, complete: true,
  collectedAt: state.collectedAt, byType: { I6: 1 }, byGrade: { PROVEN: 1 },
  counts: { rules: 1, decided: 1, upToWithLogs: 1, logResolvable: 0, collectionResolvable: 0, notResolvable: 0, notReadable: 0, waiting: 0,
    notDecidable: [], waitingRules: [], hitsCollected: 1, hitsMissing: 0, disabledRules: 0, outsideSecurityRules: 0 } });
const insightDetail = (state: Stored) => ({ vendor: "CP", supported: true, days: 90, collectedAt: state.collectedAt, complete: true, insight,
  rules: state.rules, objects: [] });

describe("Policy Insights reads the policy again", () => {
  async function ready(state = stored()) {
    window.history.replaceState(null, "", "/?screen=policy&tab=insights&policy_id=policy-1");
    policyServer(state);
    mountPolicy();
    await screen.findByRole("table", { name: "Policy insights" });
    fireEvent.click(document.querySelector<HTMLElement>(`tr[data-insight-id="${insight.insightId}"]`)!);
    await analyse();
    await untick(2);
    return { state, panel: screen.getByRole("group", NARROW) };
  }

  it("keeps the open detail and its panel, and says that the result is older", async () => {
    const { state, panel } = await ready();
    state.collectedAt = SECOND;
    refresh();
    expect(await screen.findByText(OLDER)).toBeInTheDocument();
    await settle();
    asItWas(panel);
    await analyseAgain();
    expect([1, 2, 3].map(n => tickOf(n).checked)).toEqual([true, false, false]);
  });

  it("takes the panel away when the rule is not in the new policy", async () => {
    const { state } = await ready();
    state.collectedAt = SECOND;
    state.rules = [];
    refresh();
    await waitFor(() => expect(screen.queryByRole("group", { ...NARROW, hidden: true })).toBeNull());
  });

  it("opens the cleanup run sent after the policy was read again", async () => {
    const { state } = await ready();
    state.collectedAt = SECOND;
    refresh();
    await analyseAgain();
    const send = await findButtonByText("Send to approval");
    await waitFor(() => expect(send).toBeEnabled());
    fireEvent.click(send);
    const dialog = (await screen.findByText("Send to approval", { selector: "h2" })).closest<HTMLElement>('[role="dialog"]')!;
    // The first textarea of a multiline field is the one typed in; the second only measures its height.
    fireEvent.change(dialog.querySelector("textarea")!, { target: { value: "Synthetic reason for the test" } });
    const confirm = within(dialog).getByText("Send", { selector: "button" });
    await waitFor(() => expect(confirm).toBeEnabled());
    fireEvent.click(confirm);
    const openRun = await findButtonByText("Open cleanup run");
    await waitFor(() => expect(openRun).toBeEnabled());
    fireEvent.click(openRun);
    // Waited for, not looked at after a fixed pause: on a busy test host the view can take longer than any pause.
    await waitFor(() => expect(document.querySelector("[data-cleanup-runs]")).not.toBeNull());
  });

  it("starts empty after the detail was closed", async () => {
    await ready();
    fireEvent.click(screen.getByRole("button", { name: "Close detail" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    fireEvent.click(document.querySelector<HTMLElement>(`tr[data-insight-id="${insight.insightId}"]`)!);
    expect(await screen.findByRole("button", NARROW)).toBeInTheDocument();
    expect(screen.queryByText("log.csv")).toBeNull();
  });
});

// ---- Rule activity ----

function activityServer(state: Stored) {
  const listed = (ruleId: string, number: number) => ({ policyId: "policy-1", ruleId, uid: null, number, name: `RULE-TANGO-${number}`, section: null,
    action: "accept", enabled: true, comment: "ticket", hits: null, lastHit: null, usage: "USED", usageReason: null });
  vi.stubGlobal("fetch", vi.fn(async (input: string, init?: RequestInit) => {
    const url = String(input);
    const panel = narrowing(state, url, init);
    if (panel) return panel;
    if (url.startsWith("/api/v2/policy/rule-activity?")) return reply({ text: "ticket", excluded: 0, capped: false, total: 2,
      policies: [{ policyId: "policy-1", name: "OBJ-POLICY-01", vendor: "CP", containerName: "DOM-TANGO-01", collectedAt: state.collectedAt,
        install: { lastInstall: FIRST, basis: "POLICY_INSTALL", crossChecked: true, warning: null, gateways: [] } }],
      rules: [listed("rule-1", 1), listed("rule-2", 2)] });
    if (url.includes("/splunk-log")) return reply({ availability: "NOT_SET_UP", ruleKey: "UID", run: null });
    return reply({ availability: "NOT_SET_UP", ruleKey: "UID", run: null });
  }));
}

describe("Rule activity lists the policy again", () => {
  const openRule = async (number: number) => fireEvent.click(await screen.findByRole("button",
    { name: new RegExp(`Show accesses of rule .*RULE-TANGO-${number}`), hidden: true }));
  async function ready(state = stored()) {
    window.history.replaceState(null, "", "/m/policy/rule-activity?text=ticket");
    activityServer(state);
    render(<ThemeProvider theme={m3Theme}><RuleActivityScreen /></ThemeProvider>);
    await openRule(1);
    await analyse();
    await untick(2);
    return { state, panel: screen.getByRole("group", NARROW) };
  }

  it("keeps the panel and says that the result is older", async () => {
    const { state, panel } = await ready();
    state.collectedAt = SECOND;
    fireEvent.submit(screen.getByRole("search", { hidden: true }));
    expect(await screen.findByText(OLDER)).toBeInTheDocument();
    asItWas(panel);
    await analyseAgain();
    expect([1, 2, 3].map(n => tickOf(n).checked)).toEqual([true, false, false]);
  });

  it("clears it when another rule is chosen", async () => {
    await ready();
    await openRule(2);
    expect(await screen.findByRole("button", NARROW)).toBeInTheDocument();
    expect(screen.queryByText("log.csv")).toBeNull();
  });
});
