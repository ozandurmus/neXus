import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { MERGE_JOB_WORDS } from "../src/product-modules/policy/PolicyMergePreview";
import { InsightDetail } from "../src/product-modules/policy/PolicyInsightDetail";
import type { MergeEntry, MergePreview, PolicyInsight, PolicyInsightDetail } from "../src/auth/adminApi";

/** The merged rule of one I5 insight as it would be written, and the button that makes its rehearsal job. Synthetic data only. */
const AT = "2026-11-26T08:00:00Z", LISTED = "2026-11-25T08:00:00Z";
const insight: PolicyInsight = {
  insightId: "55555555-5555-5555-5555-555555555555", insightType: "I5", evidenceGrade: "PROVEN", insightScope: "package",
  rules: [{ ruleId: "r1", number: 1, name: "RULE-ALPHA-01", insightRole: "subject" }, { ruleId: "r2", number: 2, name: "RULE-ALPHA-02", insightRole: "merged" }],
  objectIds: [], raiseTo: { evidenceGrade: "PROVEN", insightNeeds: "NONE" }, insightCaveats: [], evidence: ["Merge evidence sentence."],
  counter: { mergeResult: "MERGE_CANDIDATE", differingCell: "source" },
};
const cell = (...refs: string[]) => ({ refs, negated: false });
const stored = (id: string, number: number, name: string, source: string) => ({ id, uuid: id, number, name, enabled: true, action: "Accept", log: "Log",
  comment: "", extras: {}, source: cell(source), destination: cell("srv"), service: cell("https"), application: cell() });
const detail = (of: PolicyInsight = insight): PolicyInsightDetail => ({ insight: of,
  rules: [stored("r1", 1, "RULE-ALPHA-01", "c1"), stored("r2", 2, "RULE-ALPHA-02", "c2")] as never, objects: [], ruleObjects: [], days: 90, collectedAt: AT });

const host = (n: number): MergeEntry => ({ name: `OBJ-CLIENT-${n}`, type: "host", value: `198.51.100.${n}`, uid: `uid-c${n}` });
const server: MergeEntry = { name: "OBJ-SERVER-01", type: "host", value: "192.0.2.10", uid: null };
const any: MergeEntry = { name: "Any", type: "any", value: null, uid: null };
const old = (number: number, client: number) => ({ uid: `uid-r${number}`, number, name: `RULE-ALPHA-0${number}`, comment: number === 1 ? "old text" : null,
  source: [host(client)], destination: [server], service: [any], after: "DISABLED" });
const answer = (over: Partial<MergePreview["plan"]> = {}): MergePreview => ({
  vendor: "CP", policy: { id: "p1", name: "POL-ALPHA" }, dataTime: AT, insightId: insight.insightId, writing: { available: true },
  plan: {
    policyCollectedAt: AT, objectsCollectedAt: LISTED, state: "PROVEN",
    rule: { name: "OCO-11111111-1", comment: "OCO123456", action: "Accept", track: ["type=Log"], installOn: ["Policy Targets"],
      source: [host(1), host(2)], destination: [server], service: [any] },
    oldRules: [old(1, 1), old(2, 2)],
    place: { anchorUid: "uid-r1", number: 1, name: "RULE-ALPHA-01", layer: "Network", state: "SAFE", rulesBetween: 0, inTheWay: [] },
    notWider: { state: "INSIDE", cell: null, reason: "Everything the merged rule allows is allowed by one of the old rules." },
    nothingLost: { state: "INSIDE", cell: null, reason: "Everything the old rules allow is allowed by the merged rule." },
    warnings: [{ code: "HISTORY_STAYS_WITH_OLD_RULES", subject: "hits", text: "The merged rule starts with no hit count and no log history." }],
    refusals: [], ...over,
  },
});

type Sent = { url: string; body: unknown };
function mount({ canManage = true, reply = answer() as unknown, status = 200, of = insight, vendor = "CP", jobReply = { jobId: "job-7" } as unknown, jobStatus = 201 } = {}) {
  const sent: Sent[] = [];
  const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
    const path = String(url);
    if (path.includes("/offline-analyses?")) return new Response(JSON.stringify({ analyses: [], canManage }), { status: 200 });
    if (path.endsWith("/merge-preview")) {
      sent.push({ url: path, body: JSON.parse(String(init?.body)) });
      return new Response(JSON.stringify(reply), { status });
    }
    if (path.endsWith("/merge-job")) {
      sent.push({ url: path, body: JSON.parse(String(init?.body)) });
      return new Response(JSON.stringify(jobReply), { status: jobStatus });
    }
    return new Response(JSON.stringify(path.includes("/insight?") ? detail(of) : {}), { status: 200 });
  });
  vi.stubGlobal("fetch", fetchMock);
  render(<ThemeProvider theme={m3Theme}><InsightDetail policy="p1" vendor={vendor} insightId={of.insightId} days={90} openRule={vi.fn()} openObject={vi.fn()} close={vi.fn()}
    canPropose={false} planned={undefined} changeCount={0} showChanges={vi.fn()} addChange={vi.fn()} removeChange={vi.fn()} /></ThemeProvider>);
  return { sent, fetchMock };
}
const BUTTON = { name: "Show the merged rule…" };
async function openDialog() {
  const button = await screen.findByRole("button", BUTTON);
  await waitFor(() => expect(button).toBeEnabled());
  fireEvent.click(button);
  return screen.findByRole("dialog", { name: "Preview: merged rule" });
}
async function show(dialog: HTMLElement, number = "OCO123456") {
  fireEvent.change(within(dialog).getByRole("textbox", { name: /OCO number/ }), { target: { value: number } });
  const button = within(dialog).getByRole("button", { name: "Show the preview" });
  await waitFor(() => expect(button).toBeEnabled());
  fireEvent.click(button);
}
afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.unstubAllGlobals(); window.history.replaceState(null, "", "/"); });
const WRITE = { name: "Write these rules" };

describe("Show the merged rule", { timeout: 20_000 }, () => {
  it("shows the new rule, the old rules, the place and both proofs, and offers the rehearsal job", async () => {
    const { sent } = mount();
    const dialog = await openDialog();
    expect(screen.getByLabelText("Merge evidence")).toBeInTheDocument();
    expect(dialog).toHaveTextContent("Show the preview first.");
    expect(within(dialog).queryByRole("button", WRITE)).toBeNull();
    expect(within(dialog).getByRole("button", { name: "Show the preview" })).toBeDisabled();
    await show(dialog);

    const table = await within(dialog).findByRole("table", { name: "Merged rule and old rules" });
    expect(sent).toEqual([{ url: expect.stringContaining("/api/v2/policy/policies/p1/merge-preview"),
      body: { insightId: insight.insightId, requestNumber: "OCO123456", collectedAt: AT } }]);
    const merged = table.querySelector("[data-merged-rule]");
    for (const text of ["OCO-11111111-1", "OBJ-CLIENT-1 (198.51.100.1)", "OBJ-CLIENT-2", "UID uid-c2", "UID UNKNOWN", "Any", "OCO123456", "Would be created"]) {
      expect(merged).toHaveTextContent(text);
    }
    const olds = table.querySelectorAll("[data-old-rule]");
    expect(olds).toHaveLength(2);
    expect(olds[0]).toHaveTextContent("UID uid-r1");
    expect(olds[0]).toHaveTextContent("old text");
    for (const row of olds) expect(row).toHaveTextContent("Stays, would be disabled, not deleted");
    expect(dialog).toHaveTextContent("Proven: one new rule would replace rule 1 and rule 2, and the old rules would be disabled.");
    expect(within(dialog).getByRole("group", { name: "Place" })).toHaveTextContent("Directly above rule 1, layer Network.Safe. Enabled rules between the old rules: 0.");
    expect(dialog.querySelector('[data-proof="notWider"]')).toHaveTextContent("Not wider than the old rules. Everything the merged rule allows");
    expect(dialog.querySelector('[data-proof="nothingLost"]')).toHaveTextContent("Nothing is lost. Everything the old rules allow");
    expect(within(dialog).getByRole("list", { name: "Look first" })).toHaveTextContent("no hit count and no log history");
    expect(dialog).toHaveTextContent("Oldest stored object list of this domain: ");
    expect(dialog).toHaveTextContent(MERGE_JOB_WORDS);
    expect(within(dialog).getAllByRole("button").map(b => b.textContent)).toEqual(["Show the preview", "Close", "Write these rules"]);
  });

  it("sends the finding, the number and the age of the shown preview, and opens the job page", async () => {
    const { sent } = mount();
    const dialog = await openDialog();
    await show(dialog);
    fireEvent.click(await within(dialog).findByRole("button", WRITE));
    await waitFor(() => expect(window.location.pathname).toBe("/m/change/rule-jobs/job-7"));
    expect(sent[1]).toEqual({ url: expect.stringContaining("/api/v2/policy/policies/p1/merge-job"),
      body: { insightId: insight.insightId, requestNumber: "OCO123456", collectedAt: AT } });
    expect(sent).toHaveLength(2);
    expect(screen.queryByRole("dialog", { name: "Preview: merged rule" })).toBeNull();
  });

  it("says each refusal of the job button in words and stays", async () => {
    const said = "This merge cannot be written: Rule 1 carries a time condition.";
    for (const [code, message, words] of [
      ["ADMIN_REQUIRED", "x", "Your role may not make a rule change job."],
      ["MERGE_REQUEST_INVALID", "x", "The request was not accepted. Open the insight again."],
      ["REQUEST_NUMBER_INVALID", "x", "The OCO number was not accepted."],
      ["POLICY_NOT_FOUND", "x", "No stored collection of this policy was found."],
      ["POLICY_CHANGED", "x", "The policy was collected again since this insight was shown. Open the insight again."],
      ["NOT_CHECK_POINT", "x", "Writing a merge is prepared for Check Point only."],
      ["INSIGHT_GONE", "x", "This merge is no longer a finding of the stored policy. Open the insights again."],
      ["INSIGHT_NOT_PROVEN", "x", "Whether these rules can be merged is not proven, so no job was made."],
      ["PLAN_REFUSED", said, said],
      ["CANNOT_TELL", "This merge cannot be proven (CANNOT_TELL), so it is not written: one object", "so it is not written: one object"],
      ["NAME_REQUIRED", "x", "The job name was not accepted."],
      ["REHEARSAL_REQUIRED", "x", "A rehearsal of this same order that ended Done in the last 7 days is needed before a real run."],
      ["REHEARSAL_FACT_OPEN", "The disable beside the new rule is not proven.", "The disable beside the new rule is not proven."],
      ["MERGE_WRITING_OFF", "x", "Writing a merge is not available here."],
    ]) {
      mount({ jobStatus: 409, jobReply: { code, message } });
      const dialog = await openDialog();
      await show(dialog);
      fireEvent.click(await within(dialog).findByRole("button", WRITE));
      // The plan's "Look first" box is an alert too; the refusal stands after it.
      await waitFor(() => expect(within(dialog).getAllByRole("alert").at(-1), code).toHaveTextContent(words));
      expect(window.location.pathname).toBe("/");
      cleanup();
    }
  });

  it("has no button where the server says no job can be made, and says why", async () => {
    for (const [reason, words] of [
      ["NOT_PERMITTED", "Your role may not make a rule change job."],
      ["VENDOR_SWITCH_OFF", "The switch for Check Point is off."],
      ["TARGET_NOT_PERMITTED", "Writing to this domain is not permitted."],
      ["NOT_CHECK_POINT", "Writing a merge is prepared for Check Point only."],
      ["GLOBAL_DOMAIN", "Rules of the Global domain are not written."],
      ["MERGE_WRITING_OFF", "Writing a merge is not available here."],
    ]) {
      mount({ reply: { ...answer(), writing: { available: false, reason } } });
      const dialog = await openDialog();
      await show(dialog);
      await within(dialog).findByRole("table", { name: "Merged rule and old rules" });
      expect(dialog, reason).toHaveTextContent(words);
      expect(within(dialog).queryByRole("button", WRITE)).toBeNull();
      cleanup();
    }
  });

  it("says a refusal and the rule in the way, and never calls them proven", async () => {
    const reason = "Rule 2 (action Drop) stands between the old rules and overlaps with rule 3.";
    mount({ reply: answer({ state: "REFUSED", refusals: [{ code: "PLACE_NOT_SAFE", subject: "uid-r2", text: reason }],
      place: { anchorUid: "uid-r1", number: 1, name: "RULE-ALPHA-01", layer: "Network", state: "UNSAFE", rulesBetween: 1,
        inTheWay: [{ uid: "uid-r2", number: 2, name: "RULE-BLOCK", action: "Drop", state: "UNSAFE", reason }] } }) });
    const dialog = await openDialog();
    await show(dialog);
    expect(await within(dialog).findByRole("list", { name: "Look first" })).toHaveTextContent(`Refused: ${reason}`);
    expect(within(dialog).getByRole("list", { name: "Rules in the way" })).toHaveTextContent(reason);
    expect(within(dialog).getByRole("group", { name: "Place" })).toHaveTextContent("Not safe");
    expect(dialog).not.toHaveTextContent("Proven:");
    expect(within(dialog).queryByRole("button", WRITE)).toBeNull();
  });

  it("shows cannot tell as cannot tell, an unknown list age as UNKNOWN and a long cell with the rest counted", async () => {
    const many = Array.from({ length: 8 }, (_, i) => host(i + 1)), base = answer().plan;
    mount({ reply: answer({ state: "CANNOT_TELL", objectsCollectedAt: null, rule: { ...base.rule!, source: many },
      notWider: { state: "CANNOT_TELL", cell: "source", reason: "The source holds an object whose content cannot be read." } }) });
    const dialog = await openDialog();
    await show(dialog);
    expect(await within(dialog).findByText(/^Not proven: whether one new rule/)).toBeInTheDocument();
    expect(dialog.querySelector('[data-proof="notWider"]')).toHaveTextContent("Cannot tell. The source holds an object whose content cannot be read.");
    expect(dialog).toHaveTextContent("Oldest stored object list of this domain: UNKNOWN");
    const more = within(dialog).getByRole("button", { name: "+3 more sources of the new rule" });
    await waitFor(() => expect(more).toBeEnabled());
    fireEvent.click(more);
    expect(dialog.querySelector("[data-merged-rule]")).toHaveTextContent("OBJ-CLIENT-8");
    expect(within(dialog).queryByRole("button", WRITE)).toBeNull();
  });

  it("shows only the old rules, unchanged, when they cannot be merged at all", async () => {
    mount({ reply: answer({ state: "REFUSED", rule: null, place: null, notWider: null, nothingLost: null,
      refusals: [{ code: "ACTION_DIFFERS", subject: "uid-r2", text: "Rule 1 and rule 2 differ in action." }] }) });
    const dialog = await openDialog();
    await show(dialog);
    const table = await within(dialog).findByRole("table", { name: "Merged rule and old rules" });
    expect(table.querySelector("[data-merged-rule]")).toBeNull();
    expect(table.querySelectorAll("[data-old-rule]")[0]).toHaveTextContent("Nothing changes");
    expect(dialog).toHaveTextContent("Refused: Rule 1 and rule 2 differ in action.");
  });

  it("says in words that the policy changed", async () => {
    mount({ status: 409, reply: { code: "POLICY_CHANGED", message: "x" } });
    const dialog = await openDialog();
    await show(dialog);
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("The policy was collected again since this insight was shown. Open the insight again.");
    expect(within(dialog).queryByRole("table")).toBeNull();
  });

  it("is not offered in the masked view, where the server says this role may not prepare rules", async () => {
    const { sent, fetchMock } = mount({ canManage: false });
    await screen.findByLabelText("Merge evidence");
    await waitFor(() => expect(fetchMock.mock.calls.some(call => String(call[0]).includes("/offline-analyses?"))).toBe(true));
    await Promise.all(fetchMock.mock.results.map(r => r.value));
    expect(screen.queryByRole("button", BUTTON)).toBeNull();
    expect(sent).toEqual([]);
  });

  it("is not offered for a pair that is not proven or for another vendor", async () => {
    const { fetchMock } = mount({ of: { ...insight, evidenceGrade: "NOT_EVALUABLE", counter: { mergeReason: "analysis budget" } } });
    await screen.findByLabelText("Merge evidence");
    expect(screen.queryByRole("button", BUTTON)).toBeNull();
    expect(fetchMock.mock.calls.some(call => String(call[0]).includes("/offline-analyses?"))).toBe(false);
    cleanup();
    const other = mount({ vendor: "PAN" });
    await screen.findByLabelText("Merge evidence");
    expect(screen.queryByRole("button", BUTTON)).toBeNull();
    expect(other.fetchMock.mock.calls.some(call => String(call[0]).includes("/offline-analyses?"))).toBe(false);
  });
});
