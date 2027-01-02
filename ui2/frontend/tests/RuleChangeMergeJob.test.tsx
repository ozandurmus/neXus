import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { RuleChangeScreen } from "../src/product-modules/change/manifest";
import { counted, handled, rowName } from "../src/product-modules/change/runWords";
import type { RuleJobMerge, RuleJobView, RuleJobWrite, RuleRunRule, RuleRunView } from "../src/modules/change/api";
import { SessionContext, type SessionInfo } from "../src/auth/SessionContext";

/** The job page and the run counters of a job that merges rules, and of its take back. Synthetic names only. */

const SESSION: SessionInfo = {
  displayName: "Synthetic operator", onSignOut: () => {}, entitledModules: ["operations"],
  roleTokens: ["role:security_admin"], permissions: ["Admin", "Operations"],
};

type Call = { method: string; path: string; body: any };
type Route = () => { status?: number; body: unknown };
function api(routes: Record<string, Route>): Call[] {
  const calls: Call[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const [path] = String(input).replace(/^https?:\/\/[^/]+/, "").split("?");
    const method = init?.method ?? "GET";
    calls.push({ method, path, body: init?.body ? JSON.parse(String(init.body)) : undefined });
    const route = routes[`${method} ${path}`];
    const answer = route ? route() : { status: 404, body: {} };
    return new Response(JSON.stringify(answer.body), { status: answer.status ?? 200, headers: { "Content-Type": "application/json" } });
  }));
  return calls;
}
function at(path: string) {
  window.history.replaceState(null, "", path);
  return render(<SessionContext.Provider value={SESSION}><RuleChangeScreen /></SessionContext.Provider>);
}
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  window.history.replaceState(null, "", "/");
});

const cell = (...names: string[]) => ({ count: names.length, entries: names.map((name) => ({ name, exists: true })) });
const hidden = (count: number) => ({ count, entries: null });
const old = (n: number, state = "PLANNED", over: object = {}) => ({
  uid: `uid-r${n}`, number: n, name: `RULE-TANGO-0${n}`, comment: `Disabled by Overwatch job Merge rules OCO123456 (${n})`,
  source: cell(`OBJ-CLIENT-${n}`), destination: cell("OBJ-SERVER-01"), service: cell("TCP443"), state, note: null, ...over,
});
const merge = (over: Partial<RuleJobMerge> = {}): RuleJobMerge => ({ unionCell: "source", rulesBetween: 0, oldRules: [old(1), old(2)], ...over });
function order(over: Partial<RuleJobWrite> = {}, rule: object = {}): RuleJobWrite {
  return {
    rehearsal: true, realRunAllowed: false, requestNumber: "OCO123456", layer: "Network", anchorNumber: 1,
    anchorName: "RULE-TANGO-01", changes: 3,
    rules: [{ name: "OCO-RULE-1", comment: "OCO123456", action: "Accept", source: cell("OBJ-CLIENT-1", "OBJ-CLIENT-2"),
      destination: cell("OBJ-SERVER-01"), service: cell("TCP443"), state: "PLANNED", note: null, ...rule }],
    objects: [], label: null, warnings: [{ code: "HISTORY_STAYS_WITH_OLD_RULES", text: "Logs stay with the old rules." }],
    merge: merge(), ...over,
  };
}
function view(over: Partial<RuleJobView> = {}): RuleJobView {
  return {
    jobId: "job-1", name: "Merge rules OCO123456", action: "WRITE", state: "CHECKED", digest: "d1", createdAt: "2026-12-30T10:00:00Z",
    updatedAt: "2026-12-30T10:00:00Z", checkedAt: "2026-12-30T10:00:00Z", cancelledAt: null, listMadeAt: null, chosenCandidateId: null,
    settings: { firstBatch: 0, rulesPerCommit: 100, description: "", afterBatch: "GO_ON", commitWaitMinutes: 30, stopAfterFailures: 1, startAt: null },
    tickedClasses: [], lineCount: 0, selectedRules: 3, results: {}, warnings: {}, trafficSinceListEvaluated: false, trafficNotKnown: 0,
    parts: [{ partNo: 1, policyId: "p1", vendor: "CP", managerId: "m1", manager: "MGR-TANGO-01", target: "DOM-TANGO-01", policy: "Policy TANGO", collectedAt: null, complete: true, delivery: "DELIVERED", rules: 3, selectedRules: 3 }],
    items: [], candidates: [],
    estimate: { paloAltoRules: 0, paloAltoCommits: 0, paloAltoMinSeconds: 0, paloAltoMaxSeconds: 0, checkPointRules: 0, checkPoint: null },
    write: order(), ...over,
  };
}
const row = (line: number, kind: "RULE" | "OLD_RULE", state: string, note: string | null = null, over: object = {}): RuleRunRule =>
  ({ batch: 1, line, uid: `uid-${line}`, name: kind === "RULE" ? "OCO-RULE-1" : `RULE-TANGO-0${line - 1}`, kind, state, note, ...over });
const approval = { approvedAt: "2026-12-30T10:00:00Z", expiresAt: "2026-12-31T10:00:00Z", used: true, revoked: false };
function run(state: string, rules: RuleRunRule[], reason: string | null = null): RuleRunView {
  return { jobId: "job-1", state, reason, engineJobId: null, approval: state === "CHECKED" ? null : approval, batches: [], rules,
    ruleStates: {}, unansweredRequests: 0, decisions: [], runs: [], deleteDay: null };
}
const three = (state: string, note: string | null = null) =>
  [row(1, "RULE", state, note), row(2, "OLD_RULE", state, note), row(3, "OLD_RULE", state, note)];
const JOB = "GET /api/v2/change/rule-jobs/job-1";
const routes = (job: RuleJobView, answer: RuleRunView = run(job.state, []), over: Record<string, Route> = {}): Record<string, Route> => ({
  [JOB]: () => ({ body: job }),
  [`${JOB}/run`]: () => ({ body: answer }),
  [`${JOB}/approval`]: () => ({ body: {
    jobId: "job-1", state: "CHECKED", digest: "d1", ruleCount: 3, managerId: "m1", businessHoursConfirmRequired: false,
    reasonRequired: false, reasonCode: null, installState: null, freeFrom: null, rulesWithoutDigest: 0, blockers: [], requestLines: [],
  } }),
  "GET /api/v2/rule-change-settings": () => ({ body: { lock_enabled: true, vendors: [], managers: [] } }),
  "GET /api/v2/rule-change-settings/managers/m1/accounts": () => ({ body: { accounts: [{ credential_reference_id: "c1", name: "change account", kind: "password", allowed: true }] } }),
  ...over,
});
const rowsOf = (card: HTMLElement) => within(card).getAllByRole("row").slice(1);

describe("a job that merges rules", { timeout: 20_000 }, () => {
  it("shows the merged rule, the union cell, the old rules and, before the approval, what a rehearsal does", async () => {
    api(routes(view()));
    at("/m/change/rule-jobs/job-1");
    const card = await screen.findByTestId("merge-order");
    expect(screen.getByText("Merge rules · Checked · Rehearsal")).toBeInTheDocument();
    expect(screen.queryByTestId("write-order")).toBeNull();
    expect(card).toHaveTextContent("Rehearsal. The job checks every step on the manager and discards before the publish. Nothing is published.");
    expect(card).toHaveTextContent("Request OCO123456: one merged rule directly above rule 1 in layer Network, in place of 2 old rules. 3 changes in one publish.");
    expect(card).toHaveTextContent("Old rules are disabled, not deleted. The hit count of the merged rule starts at zero");
    expect(card).toHaveTextContent("The source cell of the merged rule holds the union of the old rules. Enabled rules between the old rules: 0.");
    expect(card).toHaveTextContent("Logs stay with the old rules.");
    expect(within(card).getByRole("columnheader", { name: "Source (union)" })).toBeInTheDocument();
    const [merged, first, second] = rowsOf(card);
    for (const text of ["Merged rule, above rule 1", "OCO-RULE-1", "OBJ-CLIENT-1", "OBJ-CLIENT-2", "OCO123456", "Not sent"]) {
      expect(merged).toHaveTextContent(text);
    }
    expect(merged).not.toHaveTextContent("(exists)");
    expect(first).toHaveTextContent("Rule 1RULE-TANGO-01");
    expect(first).toHaveTextContent("Disabled by Overwatch job Merge rules OCO123456 (1)");
    expect(second).toHaveTextContent("Rule 2RULE-TANGO-02");

    const panel = await screen.findByTestId("approve-panel");
    await waitFor(() => expect(panel).toHaveTextContent("It creates the merged rule above rule 1, reads it back and then disables 2 old rules: 3 changes. The old rules are disabled, not deleted."));
    expect(panel).toHaveTextContent("This is a rehearsal: it then discards everything. Nothing is published.");
    expect(panel).toHaveTextContent("The hit count of the merged rule starts at zero");
    expect(within(panel).getByRole("radio", { name: "Rehearsal (nothing is published)" })).toBeChecked();
    expect(within(panel).getByLabelText(/Type the number of rules \(3\)/)).toBeInTheDocument();
  });

  it("says before a real run that it publishes and does not install", async () => {
    api(routes(view({ write: order({ rehearsal: false, realRunAllowed: true }) })));
    at("/m/change/rule-jobs/job-1");
    expect(await screen.findByTestId("merge-order")).toHaveTextContent("Real run. The change is published, not installed.");
    const panel = await screen.findByTestId("approve-panel");
    await waitFor(() => expect(panel).toHaveTextContent("It publishes once and reads the rules back to prove them. Nothing is installed on a firewall."));
  });

  it("says after a rehearsal that nothing was published and how to make the real run, with no take back", async () => {
    api(routes(view({ state: "DONE", write: order({ realRunAllowed: true }) }), run("DONE", three("TAKEN_BACK", "DISCARDED"))));
    at("/m/change/rule-jobs/job-1");
    const result = await screen.findByTestId("write-result");
    expect(result).toHaveTextContent("Rehearsal done: nothing was published.");
    expect(result).toHaveTextContent("For the real run, show the same merge again in Policy Insights with the same OCO number");
    expect(within(result).queryByRole("button", { name: /Take back/ })).toBeNull();
  });

  it("counts the merged and the old rules after a real run and takes the merge back", async () => {
    const calls = api(routes(view({ state: "DONE", write: order({ rehearsal: false, realRunAllowed: true }) }), run("DONE", three("PROVEN")), {
      "POST /api/v2/change/rule-jobs/job-1/follow-ups": () => ({ body: view({ jobId: "job-2" }) }),
    }));
    at("/m/change/rule-jobs/job-1");
    const result = await screen.findByTestId("write-result");
    expect(result).toHaveTextContent("Published, not installed.");
    expect(result).toHaveTextContent("3 rules proven: the merged rule and the old rules, which are disabled, not deleted.");
    expect(screen.getByTestId("run-watch")).toHaveTextContent("Rule 3 of 3 handled · 3 proven");
    fireEvent.click(within(result).getByRole("button", { name: "Take back this merge" }));
    await waitFor(() => expect(calls.some((c) => c.method === "POST" && c.path.endsWith("/follow-ups") && c.body.action === "TAKE_BACK")).toBe(true));
  });

  it("shows the manager's words on the refused old rule of a stopped job and never says published", async () => {
    const refused = { state: "REFUSED", note: "REFUSED_err_validation_failed", managerWords: "The rule is locked" };
    api(routes(view({ state: "STOPPED", write: order({ rehearsal: false, merge: merge({ oldRules: [old(1, "TAKEN_BACK"), old(2, "REFUSED", refused)] }) },
      { state: "TAKEN_BACK" }) }), run("STOPPED", [row(1, "RULE", "TAKEN_BACK"), row(2, "OLD_RULE", "TAKEN_BACK"),
      row(3, "OLD_RULE", "REFUSED", refused.note, { managerWords: refused.managerWords })], "REFUSED_err_validation_failed")));
    at("/m/change/rule-jobs/job-1");
    const [, first, second] = rowsOf(await screen.findByTestId("merge-order"));
    expect(second).toHaveTextContent("The manager's words: The rule is locked");
    expect(first).not.toHaveTextContent("The manager's words");
    const result = screen.getByTestId("write-result");
    expect(result).toHaveTextContent("Stopped.");
    expect(result).not.toHaveTextContent("Published");
    expect(screen.getByTestId("run-watch")).toHaveTextContent("Rule 3 of 3 handled · 0 proven");
  });

  it("says on the merge job that a later job took it back", async () => {
    api(routes(view({ state: "DONE", write: order({ rehearsal: false }) }), run("DONE",
      [row(1, "RULE", "TAKEN_BACK", "REMOVED_BY_TAKE_BACK"), row(2, "OLD_RULE", "TAKEN_BACK", "ENABLED_BY_TAKE_BACK"),
        row(3, "OLD_RULE", "TAKEN_BACK", "ENABLED_BY_TAKE_BACK")])));
    at("/m/change/rule-jobs/job-1");
    const result = await screen.findByTestId("write-result");
    expect(result).toHaveTextContent("The merge was taken back: the old rules are enabled again and the merged rule is removed.");
    expect(within(result).queryByRole("button", { name: /Take back/ })).toBeNull();
  });

  it("shows cells and comments of the masked view as they come, with counts only", async () => {
    const withheld = "Withheld in AIView";
    const masked = [1, 2].map((n) => ({ ...old(n), comment: withheld, source: hidden(1), destination: hidden(1), service: hidden(2) }));
    api(routes(view({ write: order({ merge: merge({ oldRules: masked }) }, { source: hidden(2), comment: withheld }) })));
    at("/m/change/rule-jobs/job-1");
    const [merged, first] = rowsOf(await screen.findByTestId("merge-order"));
    expect(merged).toHaveTextContent("2 entries");
    expect(first).toHaveTextContent("1 entry1 entry2 entriesWithheld in AIView");
  });
});

const takeBack = (state: string, over: object = {}): Partial<RuleJobView> => ({
  name: "Take back: Merge rules OCO123456", action: "TAKE_BACK", write: null,
  takeBack: {
    sourceJobId: "job-0", requestNumber: "OCO123456", layer: "Network", anchorNumber: 1, anchorName: "RULE-TANGO-01",
    rules: [{ name: "OCO-RULE-1", state, note: null }], comment: null, objects: [],
    merge: merge({ oldRules: [old(1, state, { comment: "kept text" }), old(2, state, { comment: "", ...over })] }),
  },
});

describe("the take back of a merge", { timeout: 20_000 }, () => {
  it("says what it does before the approval", async () => {
    api(routes(view(takeBack("PLANNED"))));
    at("/m/change/rule-jobs/job-1");
    const card = await screen.findByTestId("merge-take-back-order");
    expect(screen.queryByTestId("take-back-order")).toBeNull();
    expect(card).toHaveTextContent("enables 2 old rules again with their old comments, then deletes the merged rule in layer Network, and publishes once.");
    expect(card).toHaveTextContent("All or nothing");
    const [merged, first, second] = rowsOf(card);
    expect(merged).toHaveTextContent("Merged rule, deletedOCO-RULE-1");
    expect(merged).toHaveTextContent("Not removed yet");
    expect(first).toHaveTextContent("Rule 1RULE-TANGO-01OBJ-CLIENT-1kept textNot enabled yet");
    expect(second).toHaveTextContent("Emptied again: it had none");
    const panel = await screen.findByTestId("approve-panel");
    await waitFor(() => expect(panel).toHaveTextContent("It enables the old rules with their old comments, reads them, and only then deletes the merged rule."));
    expect(panel).toHaveTextContent("If one of them changed since the merge, nothing is changed.");
  });

  it("ends with the old rules enabled and the merged rule removed", async () => {
    api(routes(view({ ...takeBack("PROVEN"), state: "DONE" }), run("DONE", three("PROVEN"))));
    at("/m/change/rule-jobs/job-1");
    const result = await screen.findByTestId("take-back-result");
    expect(result).toHaveTextContent("The old rules are enabled again and the merged rule is removed. Published, not installed.");
    expect(result).toHaveTextContent("3 of 3 rules proven");
  });
});

describe("the counters of a run", () => {
  const rows = (kinds: ("RULE" | "OLD_RULE" | "OBJECT" | "LABEL")[]): RuleRunRule[] =>
    kinds.map((kind, i) => ({ batch: 1, line: i + 1, uid: null, name: `NAME-${i + 1}`, kind, state: "PROVEN", note: null }));

  it("count the old rules of a merge and name them as old rules", () => {
    const merged = rows(["RULE", "OLD_RULE", "OLD_RULE"]);
    expect(counted(run("DONE", merged), "PROVEN")).toBe(3);
    expect(handled(merged)).toBe(3);
    expect(merged.map(rowName)).toEqual(["NAME-1", "old rule NAME-2", "old rule NAME-3"]);
  });

  it("leave the label and objects of a narrowing and the rules of a disable as they were", () => {
    const narrowing = rows(["LABEL", "OBJECT", "RULE"]);
    expect(counted(run("DONE", narrowing), "PROVEN")).toBe(1);
    expect(handled(narrowing)).toBe(1);
    const disable = rows(["RULE", "RULE"]).map(({ kind: _kind, ...rest }) => rest);
    expect(counted(run("DONE", disable), "PROVEN")).toBe(2);
    expect(handled(disable)).toBe(2);
  });
});
