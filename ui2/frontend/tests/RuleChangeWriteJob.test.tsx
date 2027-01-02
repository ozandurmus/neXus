import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { RuleChangeScreen } from "../src/product-modules/change/manifest";
import { ManagerWords } from "../src/product-modules/change/RunDone";
import type { RuleJobView, RuleJobWrite, RuleRunView } from "../src/modules/change/api";
import { SessionContext, type SessionInfo } from "../src/auth/SessionContext";

/** The job page and the job list for a job that writes new rules. Synthetic names only. */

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
  vi.unstubAllGlobals();
  window.history.replaceState(null, "", "/");
});

const entry = (name: string, exists: boolean) => ({ name, exists });
function order(over: Partial<RuleJobWrite> = {}): RuleJobWrite {
  const sources = Array.from({ length: 7 }, (_v, i) => entry(`H_192.0.2.${i + 1}`, false));
  return {
    rehearsal: true, realRunAllowed: false, requestNumber: "OCO123456", layer: "Network", anchorNumber: 470,
    anchorName: "wide-rule", changes: 4,
    rules: [{ name: "OCO-RULE-1", comment: "OCO123456", action: "Accept", source: { count: 7, entries: sources },
      destination: { count: 1, entries: [entry("OBJ-SERVER-01", true)] }, service: { count: 1, entries: [entry("TCP443", false)] },
      state: "PLANNED", note: null }],
    objects: [{ name: "TCP443", type: "service-tcp", value: "443", state: "PLANNED", note: null }],
    label: { comment: "old text TO-NARROW", changed: true, state: "PLANNED", note: null },
    warnings: [{ code: "X", text: "A part could not be collected." }], ...over,
  };
}
function view(over: Partial<RuleJobView> = {}, write: Partial<RuleJobWrite> = {}): RuleJobView {
  return {
    jobId: "job-1", name: "Write rules OCO123456", action: "WRITE", state: "CHECKED", digest: "d1", createdAt: "2026-12-27T10:00:00Z",
    updatedAt: "2026-12-27T10:00:00Z", checkedAt: "2026-12-27T10:00:00Z", cancelledAt: null, listMadeAt: null, chosenCandidateId: null,
    settings: { firstBatch: 0, rulesPerCommit: 100, description: "", afterBatch: "GO_ON", commitWaitMinutes: 30, stopAfterFailures: 1, startAt: null },
    tickedClasses: [], lineCount: 0, selectedRules: 1, results: {}, warnings: {}, trafficSinceListEvaluated: false, trafficNotKnown: 0,
    parts: [{ partNo: 1, policyId: "p1", vendor: "CP", managerId: "m1", manager: "MGR-TANGO-01", target: "DOM-TANGO-01", policy: "Policy TANGO", collectedAt: null, complete: true, delivery: "DELIVERED", rules: 1, selectedRules: 1 }],
    items: [], candidates: [],
    estimate: { paloAltoRules: 0, paloAltoCommits: 0, paloAltoMinSeconds: 0, paloAltoMaxSeconds: 0, checkPointRules: 0, checkPoint: null },
    write: order(write), ...over,
  };
}
function run(over: Partial<RuleRunView> = {}): RuleRunView {
  return {
    jobId: "job-1", state: "CHECKED", reason: null, engineJobId: null, approval: null, batches: [], rules: [], ruleStates: {},
    unansweredRequests: 0, decisions: [], runs: [], deleteDay: null, ...over,
  };
}
const JOB = "GET /api/v2/change/rule-jobs/job-1";
const routes = (job: RuleJobView, over: Record<string, Route> = {}): Record<string, Route> => ({
  [JOB]: () => ({ body: job }),
  [`${JOB}/run`]: () => ({ body: run({ state: job.state }) }),
  [`${JOB}/approval`]: () => ({ body: {
    jobId: "job-1", state: "CHECKED", digest: "d1", ruleCount: 1, managerId: "m1", businessHoursConfirmRequired: true,
    reasonRequired: false, reasonCode: null, installState: null, freeFrom: null, rulesWithoutDigest: 0, blockers: [], requestLines: [],
  } }),
  "GET /api/v2/rule-change-settings": () => ({ body: { lock_enabled: true, vendors: [], managers: [] } }),
  "GET /api/v2/rule-change-settings/managers/m1/accounts": () => ({ body: { accounts: [{ credential_reference_id: "c1", name: "change account", kind: "password", allowed: true }] } }),
  ...over,
});

describe("a job that writes new rules", { timeout: 20_000 }, () => {
  it("shows the rules with their place and cells, the new objects, the label and that it is a rehearsal", async () => {
    api(routes(view()));
    at("/m/change/rule-jobs/job-1");
    const card = await screen.findByTestId("write-order");
    expect(screen.getByText("Write new rules · Checked · Rehearsal")).toBeInTheDocument();
    expect(card).toHaveTextContent("Request OCO123456: 1 new rule above rule 470 in layer Network, 1 new object. 4 changes in one publish.");
    expect(card).toHaveTextContent("Nothing is published.");
    const row = within(within(card).getByRole("table", { name: "New rules" })).getAllByRole("row")[1];
    expect(row).toHaveTextContent("Above rule 470");
    expect(row).toHaveTextContent("H_192.0.2.1 (new)");
    expect(row).toHaveTextContent("OBJ-SERVER-01 (exists)");
    expect(row).not.toHaveTextContent("H_192.0.2.7");
    fireEvent.click(within(row).getByRole("button", { name: "+2 more sources of OCO-RULE-1" }));
    expect(row).toHaveTextContent("H_192.0.2.7");
    expect(within(card).getByRole("table", { name: "New objects" })).toHaveTextContent("service-tcp443Not sent");
    expect(card).toHaveTextContent("The comment of rule 470 becomes: old text TO-NARROW");
    expect(card).toHaveTextContent("A part could not be collected.");
    // None of the parts of a rule list.
    expect(screen.queryByText("The list")).toBeNull();
    expect(screen.queryByText(/per commit or publish/)).toBeNull();
  });

  it("shows what the manager said beside the refused object and nowhere else", async () => {
    const refused = { state: "REFUSED", note: "REFUSED_err_validation_failed", managerWords: "Validation failed; warnings: the port is in use" };
    api(routes(view({ state: "STOPPED" }, { objects: [
      { name: "UDP514", type: "service-udp", value: "514", ...refused },
      { name: "TCP443", type: "service-tcp", value: "443", state: "TAKEN_BACK", note: null },
    ] })));
    at("/m/change/rule-jobs/job-1");
    const rows = within(await screen.findByRole("table", { name: "New objects" })).getAllByRole("row");
    expect(rows[1]).toHaveTextContent("The manager's words: Validation failed; warnings: the port is in use");
    expect(rows[2]).not.toHaveTextContent("The manager's words");
  });

  it("lists what the manager said to the refused rules of any other job", () => {
    const rule = (line: number, over: object) => ({ batch: 1, line, uid: `uid-${line}`, name: `RULE-${line}`, state: "PROVEN", note: null, ...over });
    render(<ManagerWords run={run({ rules: [rule(1, {}), rule(2, { state: "REFUSED", managerWords: "The object is locked" })] })} />);
    expect(screen.getAllByRole("listitem").map((item) => item.textContent)).toEqual(["RULE-2. The manager's words: The object is locked"]);
  });

  it("offers only the rehearsal until one has ended done, and approves as the other jobs do", async () => {
    const approval = { approvedAt: "2026-12-27T10:00:00Z", expiresAt: "2026-12-28T10:00:00Z", used: false, revoked: false };
    const calls = api(routes(view(), {
      [`POST /api/v2/change/rule-jobs/job-1/approve`]: () => ({ body: run({ state: "APPROVED", approval }) }),
    }));
    at("/m/change/rule-jobs/job-1");
    const panel = await screen.findByTestId("approve-panel");
    expect(await within(panel).findByRole("radio", { name: "Rehearsal (nothing is published)" })).toBeChecked();
    expect(within(panel).getByRole("radio", { name: "Real run (published, not installed)" })).toBeDisabled();
    expect(panel).toHaveTextContent("A rehearsal of this same order that ended Done in the last 7 days is needed before a real run.");
    expect(panel).toHaveTextContent("This is a rehearsal: it then discards everything.");
    expect(within(panel).getByLabelText(/Type the number of rules \(1\)/)).toBeInTheDocument();
    expect(within(panel).getByRole("checkbox", { name: /business hours/ })).toBeInTheDocument();
    const button = within(panel).getByRole("button", { name: "Approve and start" });
    expect(within(panel).getByTestId("why-off")).toHaveTextContent("Type 1, the number of rules.");
    expect(button).toBeDisabled();
    fireEvent.change(within(panel).getByLabelText(/Type the number of rules \(1\)/), { target: { value: "1" } });
    fireEvent.click(within(panel).getByRole("checkbox", { name: /business hours/ }));
    await waitFor(() => expect(button).toBeEnabled());
    fireEvent.click(button);
    await waitFor(() => expect(calls.some((c) => c.path.endsWith("/approve"))).toBe(true));
    expect(calls.find((c) => c.path.endsWith("/approve"))!.body).toEqual(
      { digest: "d1", ruleCount: 1, credentialReferenceId: "c1", businessHoursConfirmed: true });
  });

  it("says why a real run is refused in the words of the server", async () => {
    api(routes(view({}, { rehearsal: false }), { [`${JOB}/approval`]: () => ({ body: {
      jobId: "job-1", state: "CHECKED", digest: "d1", ruleCount: 1, managerId: "m1", businessHoursConfirmRequired: false,
      reasonRequired: false, reasonCode: null, installState: null, freeFrom: null, rulesWithoutDigest: 0,
      blockers: ["REHEARSAL_REQUIRED", "DAY_LIMIT"], requestLines: [],
    } }) }));
    at("/m/change/rule-jobs/job-1");
    const why = await screen.findByTestId("why-off");
    expect(why).toHaveTextContent("A rehearsal of this same order that ended Done in the last 7 days is needed before a real run.");
    expect(why).toHaveTextContent("The day limit of new rules for this manager would be passed.");
  });

  it("warns of the day number before approval and leaves the button usable", async () => {
    api(routes(view(), { [`${JOB}/approval`]: () => ({ body: {
      jobId: "job-1", state: "CHECKED", digest: "d1", ruleCount: 1, managerId: "m1", businessHoursConfirmRequired: false,
      reasonRequired: false, reasonCode: null, installState: null, freeFrom: null, rulesWithoutDigest: 0,
      blockers: [], requestLines: [],
      warnings: [{ code: "DAY_LIMIT", text: "This order passes the day number of 200 new rules." }],
    } }) }));
    at("/m/change/rule-jobs/job-1");
    const panel = await screen.findByTestId("approve-panel");
    expect(await within(panel).findByRole("list", { name: "Warnings" }))
      .toHaveTextContent("This order passes the day number of 200 new rules.");
    fireEvent.change(within(panel).getByLabelText(/Type the number of rules \(1\)/), { target: { value: "1" } });
    await waitFor(() => expect(within(panel).getByRole("button", { name: "Approve and start" })).toBeEnabled());
  });

  it("reads the states of the objects again while the job runs, and names the existing object used", async () => {
    const approval = { approvedAt: "2026-12-27T10:00:00Z", expiresAt: "2026-12-28T10:00:00Z", used: true, revoked: false };
    let reads = 0;
    api(routes(view(), {
      [JOB]: () => ({ body: view({ state: "RUNNING" }, ++reads < 2 ? {} : {
        objects: [{ name: "TCP443", type: "service-tcp", value: "443", state: "SKIPPED", note: "REUSED_BY_ADDRESS", usedName: "https" }],
      }) }),
      [`${JOB}/run`]: () => ({ body: run({ state: "RUNNING", approval, rules: [
        { batch: 1, line: 1, uid: null, name: "TCP443", state: "SKIPPED", note: "REUSED_BY_ADDRESS", kind: "OBJECT", usedName: "https" },
        { batch: 1, line: 2, uid: null, name: "OCO-RULE-1", state: "PLANNED", note: null, kind: "RULE" },
      ] }) }),
    }));
    at("/m/change/rule-jobs/job-1");
    const card = await screen.findByTestId("write-order");
    await waitFor(() => expect(card).toHaveTextContent("Existing object used: https"));
    expect(await screen.findByTestId("run-watch")).toHaveTextContent("Rule 0 of 1 handled");
  });

  it("makes the job of the chosen kind and opens it", async () => {
    const calls = api(routes(view({}, { realRunAllowed: true }), {
      "POST /api/v2/change/rule-jobs/job-1/follow-ups": () => ({ status: 201, body: view({ jobId: "job-2" }, { rehearsal: false, realRunAllowed: true }) }),
    }));
    at("/m/change/rule-jobs/job-1");
    const real = await screen.findByRole("radio", { name: "Real run (published, not installed)" });
    await waitFor(() => expect(real).toBeEnabled());
    fireEvent.click(real);
    await waitFor(() => expect(window.location.pathname).toBe("/m/change/rule-jobs/job-2"));
    expect(calls.find((c) => c.method === "POST")!.body).toEqual({ action: "REAL_RUN", name: "Write rules OCO123456" });
  });

  const done = (rehearsal: boolean, state: string, note: string | null = null) => api(routes(view({ state: "DONE" }, { rehearsal }), {
    [`${JOB}/run`]: () => ({ body: run({ state: "DONE", approval: { approvedAt: "2026-12-27T10:00:00Z", expiresAt: "2026-12-28T10:00:00Z", used: true, revoked: false },
      rules: [{ batch: 1, line: 3, uid: null, name: "OCO-RULE-1", state, note }] }) }),
  }));

  it("ends with published, not installed", async () => {
    done(false, "PROVEN");
    at("/m/change/rule-jobs/job-1");
    const result = await screen.findByTestId("write-result");
    expect(result).toHaveTextContent("Published, not installed.");
    expect(result).toHaveTextContent("1 new rule proven. A person installs the policy.");
    expect(screen.queryByRole("button", { name: /Delete these rules|Enable again/ })).toBeNull();
  });

  it("says after a rehearsal that nothing was published", async () => {
    done(true, "TAKEN_BACK");
    at("/m/change/rule-jobs/job-1");
    expect(await screen.findByTestId("write-result")).toHaveTextContent("Rehearsal done: nothing was published.");
    expect(screen.queryByText("Published, not installed.")).toBeNull();
  });

  it("never says published when the rules were found standing", async () => {
    api(routes(view({ state: "DONE" }, { rehearsal: false }), {
      [`${JOB}/run`]: () => ({ body: run({ state: "DONE", reason: "ALREADY_THERE",
        approval: { approvedAt: "2026-12-27T10:00:00Z", expiresAt: "2026-12-28T10:00:00Z", used: true, revoked: false },
        rules: [{ batch: 1, line: 3, uid: "u1", name: "OCO-RULE-1", state: "PROVEN", note: "ALREADY_THERE", kind: "RULE" }] }) }),
    }));
    at("/m/change/rule-jobs/job-1");
    const result = await screen.findByTestId("write-result");
    expect(result).toHaveTextContent("Nothing was written: the new rules were already there.");
    expect(result).not.toHaveTextContent("A person installs");
  });

  it("never says published without a proven rule", async () => {
    done(false, "SKIPPED", "ALREADY_THERE");
    at("/m/change/rule-jobs/job-1");
    expect(await screen.findByTestId("write-result")).toHaveTextContent("Nothing was written: the new rules were already there.");
  });

  const openFact = "Open fact T7: does another session see the lock? (the rehearsal did not observe it).";

  it("names the open fact where the real run is chosen and where it is approved", async () => {
    api(routes(view({}, { realRunBlockedBy: [openFact] })));
    at("/m/change/rule-jobs/job-1");
    const panel = await screen.findByTestId("approve-panel");
    expect(await within(panel).findByRole("list", { name: "Open before a real run" })).toHaveTextContent(openFact);
    expect(within(panel).getByRole("radio", { name: "Real run (published, not installed)" })).toBeDisabled();
  });

  it("gives the open fact as the reason an approval is off, and names the step limit", async () => {
    api(routes(view({}, { rehearsal: false, realRunBlockedBy: [openFact] }), { [`${JOB}/approval`]: () => ({ body: {
      jobId: "job-1", state: "CHECKED", digest: "d1", ruleCount: 1, managerId: "m1", businessHoursConfirmRequired: false,
      reasonRequired: false, reasonCode: null, installState: null, freeFrom: null, rulesWithoutDigest: 0,
      blockers: ["REHEARSAL_FACT_OPEN", "STEP_LIMIT"], requestLines: [],
    } }) }));
    at("/m/change/rule-jobs/job-1");
    const why = await screen.findByTestId("why-off");
    expect(why).toHaveTextContent(openFact);
    expect(why).toHaveTextContent("more new rules than one job may write");
  });

  it("says on the page of an ended rehearsal which fact still keeps the real run shut", async () => {
    api(routes(view({ state: "DONE" }, { realRunBlockedBy: [openFact] }), {
      [`${JOB}/run`]: () => ({ body: run({ state: "DONE",
        approval: { approvedAt: "2026-12-27T10:00:00Z", expiresAt: "2026-12-28T10:00:00Z", used: true, revoked: false } }) }),
    }));
    at("/m/change/rule-jobs/job-1");
    const result = await screen.findByTestId("write-result");
    expect(result).toHaveTextContent("A real run of this order is not open:");
    expect(result).toHaveTextContent(openFact);
  });

  it("lists on a Panorama job what the rehearsal has to show, proven and open", async () => {
    const job = view({}, { rehearsalFacts: [
      { lines: "P1", words: "The change account can sign in to Panorama", proven: true },
      { lines: "A4", words: "A new rule reads back as sent", proven: false },
    ] });
    api(routes({ ...job, parts: [{ ...job.parts[0], vendor: "PAN" }] }));
    at("/m/change/rule-jobs/job-1");
    const card = await screen.findByTestId("write-order");
    expect(card).toHaveTextContent("Rehearsal facts (1 of 2 proven)");
    const rows = within(within(card).getByRole("table", { name: "Rehearsal facts" })).getAllByRole("row");
    expect(rows[1]).toHaveTextContent("P1The change account can sign in to PanoramaProven");
    expect(rows[2]).toHaveTextContent("A4A new rule reads back as sentOpen");
  });

  it("shows what the manager's validation job said", async () => {
    const job = view({}, { validationAnswer: { goOn: false, by: "admin-one", reason: "not wanted", at: "2026-12-27T10:00:00Z" }, validationLines: [
      { kind: "DETAIL", about: null, text: "checked the rulebase" },
      { kind: "WARNING", about: "it names the device group", text: "look at this" },
    ] });
    api(routes({ ...job, state: "STOPPED", parts: [{ ...job.parts[0], vendor: "PAN" }] }, {
      [`${JOB}/run`]: () => ({ body: run({ state: "STOPPED", reason: "VALIDATE_WARNED",
        approval: { approvedAt: "2026-12-27T10:00:00Z", expiresAt: "2026-12-28T10:00:00Z", used: true, revoked: false } }) }),
    }));
    at("/m/change/rule-jobs/job-1");
    const card = await screen.findByTestId("validation-lines");
    expect(card).toHaveTextContent("Validation job lines (1 warning line, 1 detail line)");
    expect(card).toHaveTextContent("look at this");
    expect(card).toHaveTextContent("it names the device group");
    expect(within(card).getByTestId("validation-answer")).toHaveTextContent("Stop and take my changes back");
    expect(card).toHaveTextContent("by admin-one. Reason: not wanted");
  });

  it("shows who accepted a validation warning, why, and V2 as warned", async () => {
    const job = view({}, {
      validationLines: [{ kind: "WARNING", about: null, text: "look at this" }],
      validationAnswer: { goOn: true, by: "admin-one", reason: "the warning is known", at: "2026-12-27T10:00:00Z" },
      rehearsalFacts: [{ lines: "V2", words: "The validation ends clean", proven: false, acceptedBy: "admin-one" }],
    });
    api(routes({ ...job, parts: [{ ...job.parts[0], vendor: "PAN" }] }));
    at("/m/change/rule-jobs/job-1");
    const card = await screen.findByTestId("write-order");
    expect(card).toHaveTextContent("Rehearsal facts (0 of 1 proven)");
    expect(card).toHaveTextContent("Warned, accepted by admin-one");
  });

  it("makes the real run from a finished Panorama rehearsal, also when its validation warning was accepted", async () => {
    const job = view({ state: "DONE" }, { realRunAllowed: true,
      rehearsalFacts: [{ lines: "V2", words: "The validation ends clean", proven: false, acceptedBy: "admin-one" }] });
    const calls = api(routes({ ...job, parts: [{ ...job.parts[0], vendor: "PAN" }] }, {
      [`${JOB}/run`]: () => ({ body: run({ state: "DONE", reason: "REHEARSAL_NOT_PUBLISHED", approval: used }) }),
      "POST /api/v2/change/rule-jobs/job-1/follow-ups": () => ({ status: 201, body: { ...job, jobId: "job-2" } }),
    }));
    at("/m/change/rule-jobs/job-1");
    const result = await screen.findByTestId("write-result");
    expect(result).toHaveTextContent("Rehearsal done: nothing was committed.");
    expect(result).toHaveTextContent("commits it on Panorama, not pushed");
    expect(result).toHaveTextContent("the real run validates again and asks again on a warning");
    expect(result).not.toHaveTextContent("is not open");
    await waitFor(() => expect(screen.getByRole("button", { name: "Make the real run" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Make the real run" }));
    await waitFor(() => expect(window.location.pathname).toBe("/m/change/rule-jobs/job-2"));
    expect(calls.find((c) => c.method === "POST")!.body).toEqual({ action: "REAL_RUN", name: "Write rules OCO123456" });
  });

  it("offers no real run on a Panorama rehearsal with an open fact, nor on a Check Point one", async () => {
    const job = view({ state: "DONE" }, { realRunBlockedBy: [openFact] });
    const ended = { [`${JOB}/run`]: () => ({ body: run({ state: "DONE", reason: "REHEARSAL_NOT_PUBLISHED", approval: used }) }) };
    api(routes({ ...job, parts: [{ ...job.parts[0], vendor: "PAN" }] }, ended));
    const shown = at("/m/change/rule-jobs/job-1");
    expect(await screen.findByTestId("write-result")).toHaveTextContent(openFact);
    expect(screen.queryByRole("button", { name: "Make the real run" })).toBeNull();
    shown.unmount();
    api(routes(view({ state: "DONE" }, { realRunAllowed: true }), ended));
    at("/m/change/rule-jobs/job-1");
    await screen.findByTestId("write-result");
    expect(screen.queryByRole("button", { name: "Make the real run" })).toBeNull();
  });

  it("shows no rehearsal fact list on a Check Point job", async () => {
    api(routes(view({}, { rehearsalFacts: [] })));
    at("/m/change/rule-jobs/job-1");
    const card = await screen.findByTestId("write-order");
    expect(within(card).queryByRole("table", { name: "Rehearsal facts" })).toBeNull();
  });

  it("shows counts only when the cells are withheld", async () => {
    api(routes(view({}, { rules: [{ ...order().rules[0], source: { count: 7, entries: null } }] })));
    at("/m/change/rule-jobs/job-1");
    expect(within(await screen.findByTestId("write-order")).getByRole("table", { name: "New rules" })).toHaveTextContent("7 entries");
  });

  const used = { approvedAt: "2026-12-27T10:00:00Z", expiresAt: "2026-12-28T10:00:00Z", used: true, revoked: false };

  it("offers the take back on a finished write job that wrote a rule, and opens the job it makes", async () => {
    const calls = api(routes(view({ state: "DONE" }, { rehearsal: false }), {
      [`${JOB}/run`]: () => ({ body: run({ state: "DONE", approval: used,
        rules: [{ batch: 1, line: 3, uid: null, name: "OCO-RULE-1", state: "PROVEN", note: null, kind: "RULE" }] }) }),
      "POST /api/v2/change/rule-jobs/job-1/follow-ups": () => ({ status: 201, body: takeBackView() }),
    }));
    at("/m/change/rule-jobs/job-1");
    await waitFor(() => expect(screen.getByRole("button", { name: "Take back these rules" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Take back these rules" }));
    await waitFor(() => expect(window.location.pathname).toBe("/m/change/rule-jobs/job-2"));
    expect(calls.find((c) => c.method === "POST")!.body).toEqual({ action: "TAKE_BACK", name: "Take back: Write rules OCO123456" });
  });

  it("offers no take back after a rehearsal or when the rules were only found standing", async () => {
    done(false, "PROVEN", "ALREADY_THERE");
    at("/m/change/rule-jobs/job-1");
    await screen.findByTestId("write-result");
    expect(screen.queryByRole("button", { name: "Take back these rules" })).toBeNull();
  });

  function takeBackView(over: Partial<RuleJobView> = {}): RuleJobView {
    return view({
      jobId: "job-2", name: "Take back: Write rules OCO123456", action: "TAKE_BACK", write: null, ...over,
      takeBack: {
        sourceJobId: "job-1", requestNumber: "OCO123456", layer: "Network", anchorNumber: 470, anchorName: "wide-rule",
        rules: [{ name: "OCO-RULE-1", state: "PLANNED", note: "" }],
        comment: { restored: "old text", state: "PLANNED", note: "" },
        objects: [{ name: "TCP443", type: "service-tcp", value: "443", state: "SKIPPED", note: "STAYS" }],
      },
    });
  }
  const BACK = "GET /api/v2/change/rule-jobs/job-2";
  const takeBackRoutes = (job: RuleJobView, running: RuleRunView): Record<string, Route> => ({
    [BACK]: () => ({ body: job }),
    [`${BACK}/run`]: () => ({ body: running }),
    [`${BACK}/approval`]: () => ({ body: {
      jobId: "job-2", state: "CHECKED", digest: "d1", ruleCount: 1, managerId: "m1", businessHoursConfirmRequired: false,
      reasonRequired: true, reasonCode: "NO_DISABLE_JOB", installState: null, freeFrom: null, rulesWithoutDigest: 0,
      blockers: [], requestLines: [], warnings: [{ code: "OLD_RULE_DISABLED", text: "The old rule is disabled." }],
    } }),
    "GET /api/v2/rule-change-settings": () => ({ body: { lock_enabled: true, vendors: [], managers: [] } }),
    "GET /api/v2/rule-change-settings/managers/m1/accounts": () => ({ body: { accounts: [{ credential_reference_id: "c1", name: "change account", kind: "password", allowed: true }] } }),
  });

  it("shows a take back as a take back, with what it removes, puts back, leaves and warns of", async () => {
    api(takeBackRoutes(takeBackView(), run({ jobId: "job-2" })));
    at("/m/change/rule-jobs/job-2");
    const card = await screen.findByTestId("take-back-order");
    expect(screen.getByText("Take back · Checked · Publishes once")).toBeInTheDocument();
    expect(card).toHaveTextContent("Request OCO123456: removes 1 new rule written above rule 470 in layer Network");
    expect(within(card).getByRole("table", { name: "Rules to remove" })).toHaveTextContent("OCO-RULE-1Not removed yet");
    expect(card).toHaveTextContent("The comment goes back to: old text (not put back yet).");
    expect(within(card).getByRole("table", { name: "Objects left" })).toHaveTextContent("TCP443service-tcp443");
    const panel = await screen.findByTestId("approve-panel");
    expect(await within(panel).findByRole("list", { name: "Warnings" })).toHaveTextContent("The old rule is disabled.");
    expect(within(panel).getByLabelText(/Reason for taking back/)).toBeInTheDocument();
    expect(within(panel).getByLabelText(/Type the number of rules \(1\)/)).toBeInTheDocument();
    // No word of the delete page: its early-delete text, its reason label and its commit wait.
    expect(panel).not.toHaveTextContent(/delete|Commit wait|not disabled/i);
    expect(screen.queryByText("The list")).toBeNull();
    expect(screen.queryByText(/per commit or publish/)).toBeNull();
  });

  it("ends a take back with what was removed and offers nothing to create again", async () => {
    api(takeBackRoutes(takeBackView({ state: "DONE" }), run({ jobId: "job-2", state: "DONE", approval: used,
      rules: [{ batch: 1, line: 2, uid: null, name: "OCO-RULE-1", state: "PROVEN", note: "REMOVED", kind: "RULE" }] })));
    at("/m/change/rule-jobs/job-2");
    const result = await screen.findByTestId("take-back-result");
    expect(result).toHaveTextContent("The new rules were removed. Published, not installed.");
    expect(result).toHaveTextContent("1 of 1 new rule removed and proven.");
    expect(screen.queryByRole("button", { name: /again|Delete|Take back these rules/ })).toBeNull();
    expect(screen.queryByRole("button", { name: /checked list/ })).toBeNull();
  });

  it("says committed and pushed, not published and installed, on the take back of a Panorama job", async () => {
    const pan = (over: Partial<RuleJobView> = {}) => { const job = takeBackView(over); return { ...job, parts: [{ ...job.parts[0], vendor: "PAN" as const }] }; };
    api(takeBackRoutes(pan(), run({ jobId: "job-2" })));
    const shown = at("/m/change/rule-jobs/job-2");
    expect(await screen.findByTestId("take-back-order")).toHaveTextContent("and commits once. Nothing is pushed to a firewall.");
    expect(screen.getByText("Take back · Checked · Commits once")).toBeInTheDocument();
    expect(await screen.findByTestId("approve-panel")).toHaveTextContent("It commits once and reads the result back to prove it.");
    expect(document.body).not.toHaveTextContent(/publishe|installed/i);
    shown.unmount();
    api(takeBackRoutes(pan({ state: "DONE" }), run({ jobId: "job-2", state: "DONE", approval: used,
      rules: [{ batch: 1, line: 2, uid: null, name: "OCO-RULE-1", state: "PROVEN", note: "REMOVED", kind: "RULE" }] })));
    at("/m/change/rule-jobs/job-2");
    expect(await screen.findByTestId("take-back-result")).toHaveTextContent("The new rules were removed. Committed, not pushed.");
  });

  it("is listed with the other jobs", async () => {
    api({ "GET /api/v2/change/rule-jobs": () => ({ body: { more: 0, jobs: [{
      jobId: "job-1", name: "Write rules OCO123456", action: "WRITE", state: "CHECKED", lineCount: 0, selectedRules: 2, partCount: 1,
      digest: "d1", createdAt: "2026-12-27T10:00:00Z", updatedAt: "2026-12-27T10:00:00Z", checkedAt: null,
    }] } }) });
    at("/m/change/rule-jobs");
    const table = await screen.findByRole("table", { name: "Rule change jobs" });
    expect(table).toHaveTextContent("Write new rules");
    expect(table).toHaveTextContent("2 rules");
    expect(table).not.toHaveTextContent("of 0 lines");
  });
});
