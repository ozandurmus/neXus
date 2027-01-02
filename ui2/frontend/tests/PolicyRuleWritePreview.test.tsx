import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyRuleTightening } from "../src/product-modules/policy/PolicyRuleTightening";
import { proofOf, whyNotWritable } from "../src/product-modules/policy/PolicyRuleWritePreview";
import type { RuleTighteningResult, RuleWriteEntry, RuleWritePreview, RuleWriteRule } from "../src/auth/adminApi";

const LEVELS_SHA = "b".repeat(64);
const line = (position: number, source: string) => ({ position, source: [source], destination: ["198.51.100.10"], service: ["tcp/443"],
  distinctFlows: 1, flowCount: 1, daysSeen: 1, firstSeen: "", lastSeen: "", unobservedCombinations: "0" });
const RULES = [line(1, "192.0.2.10"), line(2, "192.0.2.20")];
const result: RuleTighteningResult = {
  status: "PROVISIONAL_RECOMMENDATION", reasons: [], ruleId: "r1", limitations: [], distinctFlows: 2, proposedRules: RULES,
  levelsSha256: LEVELS_SHA, resultSha256: "a".repeat(64), collectedAt: "2026-10-09T12:00:00Z",
  practical: { findings: [{ id: "RARE_FLOW", kind: "RARE_FLOW", applied: false, effect: "LEFT_OUT", values: [], valuesTotal: 0, distinctFlows: 1,
    flowCount: 1, daysSeen: 1, firstSeen: "", lastSeen: "" }], rules: RULES, rulesExact: 2, rulesPractical: 2, coveredFlows: 2, coveredCount: 2,
    leftOutFlows: 0, leftOutCount: 0, unobservedCombinations: "0", replay: null, reasons: [] },
};

const entry = (state: RuleWriteEntry["state"], name: string, over: Partial<RuleWriteEntry> = {}): RuleWriteEntry =>
  ({ state, name, anchorObjects: [], ...over });
const planned = (name: string, over: Partial<RuleWriteRule> = {}): RuleWriteRule => ({ state: "TO_WRITE", name, comment: "OCO123456",
  source: [entry("NEW", "H_192.0.2.10")], destination: [entry("FOUND", "OBJ-SERVER-01")],
  service: [{ state: "SAME", anchorObjects: ["low-ports"] }], place: { number: 470, name: "wide-rule" }, ...over });
const preview = (rules: RuleWriteRule[] = [planned("RULE-A"), planned("RULE-B")], over: Partial<RuleWritePreview["plan"]> = {}): RuleWritePreview => ({
  vendor: "CP", policy: { id: "p1", name: "POL-ALPHA" }, layer: "Network", dataTime: "2026-10-09T12:00:00Z", level: "PRACTICAL",
  anchor: { uid: "uid-old", number: 470, name: "wide-rule" }, writing: { available: true },
  plan: { rules, labels: [{ anchorUid: "uid-old", comment: "old text TO-NARROW", changed: true }],
    newObjects: [{ name: "H_192.0.2.10", type: "host", value: "192.0.2.10" }], warnings: [], refusals: [], ...over },
});

type Sent = { url: string; mapping: Record<string, string> };
const MADE = { status: 201, body: { jobId: "job-9" } as unknown };
function mount(vendor: string | undefined, reply: unknown = preview(), status = 200, analysis = result, made = MADE) {
  const sent: Sent[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
    if (String(url).includes("/offline-analyses?")) return new Response(JSON.stringify({ analyses: [], canManage: true }), { status: 200 });
    if (!(init?.body instanceof FormData)) return new Response("{}", { status: 200 });
    sent.push({ url: String(url), mapping: JSON.parse(String(init.body.get("mapping"))) });
    if (String(url).endsWith("/write-job")) return new Response(JSON.stringify(made.body), { status: made.status });
    return String(url).endsWith("/write-preview") ? new Response(JSON.stringify(reply), { status }) : new Response(JSON.stringify(analysis), { status: 200 });
  }));
  render(<ThemeProvider theme={m3Theme}><PolicyRuleTightening policy="p1" ruleId="r1" vendor={vendor} /></ThemeProvider>);
  return sent;
}
async function analyse() {
  fireEvent.click(await screen.findByRole("button", { name: "Narrow this rule from a log" }));
  const text = "src,dst,dport,proto,rule,time\n192.0.2.10,198.51.100.10,443,tcp,r1,2026-10-01T10:00:00Z\n";
  const file = new File([text], "log.csv", { type: "text/csv" });
  // jsdom has no Blob.text(); the preview reads the slice it takes of the picked file.
  vi.spyOn(file, "slice").mockReturnValue({ size: file.size, text: async () => text } as Blob);
  fireEvent.change(screen.getByLabelText("Traffic log CSV file"), { target: { files: [file] } });
  const confirm = await screen.findByRole("checkbox", { name: "I confirm the columns" });
  await waitFor(() => expect(confirm).toBeEnabled());
  fireEvent.click(confirm);
  await waitFor(() => expect(screen.getByRole("button", { name: "Find narrower rules" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Find narrower rules" }));
  await screen.findByRole("region", { name: "Narrower rules" });
}
const open = async () => {
  await waitFor(() => expect(screen.getByRole("button", { name: "Write these rules…" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Write these rules…" }));
  return screen.findByRole("dialog", { name: "Preview: rules to write" });
};
const type = (dialog: HTMLElement, number: string) =>
  fireEvent.change(within(dialog).getByRole("textbox", { name: /OCO number/ }), { target: { value: number } });
async function show(dialog: HTMLElement, number = "OCO123456") {
  type(dialog, number);
  await waitFor(() => expect(within(dialog).getByRole("button", { name: "Show the preview" })).toBeEnabled());
  fireEvent.click(within(dialog).getByRole("button", { name: "Show the preview" }));
}
const table = (dialog: HTMLElement) => within(dialog).findByRole("table", { name: "Rules to write" });
afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.unstubAllGlobals(); window.history.replaceState(null, "", "/"); });
const proven = () => preview([planned("RULE-A", { notWider: "INSIDE" }), planned("RULE-B", { notWider: "INSIDE" })]);
const writeButton = (dialog: HTMLElement, rules = 2) =>
  within(dialog).getByRole("button", { name: `Write ${rules} rules` }) as HTMLButtonElement;

describe("Write these rules", { timeout: 20_000 }, () => {
  it("sends the ticked rules of the shown level with the same mapping and the levels digest", async () => {
    const sent = mount("CP");
    await analyse();
    fireEvent.click(screen.getByRole("checkbox", { name: "Write rule 1" }));
    const dialog = await open();
    expect(dialog.textContent).toContain("Practical, 1 of 2 rules ticked");
    expect((within(dialog).getByRole("button", { name: "Show the preview" }) as HTMLButtonElement).disabled).toBe(true);
    type(dialog, "has space");
    expect((within(dialog).getByRole("button", { name: "Show the preview" }) as HTMLButtonElement).disabled).toBe(true);
    await show(dialog);
    await table(dialog);
    expect(sent[1].url).toContain("/api/v2/policy/policies/p1/rule-tightening/write-preview");
    expect(sent[1].mapping).toEqual({ source: "src", destination: "dst", port: "dport", protocol: "proto", rule: "rule", time: "time",
      practical: "true", practicalOff: undefined, ruleId: "r1", level: "PRACTICAL", positions: "2", requestNumber: "OCO123456", resultSha256: LEVELS_SHA });
  });

  it("offers the exact level with its own ticks", async () => {
    const sent = mount("CP");
    await analyse();
    fireEvent.click(screen.getByRole("button", { name: /^Exact \(2 rules\)/ }));
    const dialog = await open();
    await show(dialog);
    await table(dialog);
    expect(sent[1].mapping).toMatchObject({ level: "EXACT", positions: "1,2" });
  });

  it("names the existing service that is used and its protocol handler, as a warning that stops nothing", async () => {
    const sentence = "For udp 514 the existing service syslog is used. It has the protocol handler SYSLOG, which can also let through the extra connections that belong to its protocol.";
    mount("CP", preview([planned("RULE-A", { notWider: "INSIDE", service: [entry("FOUND", "syslog")] }), planned("RULE-B", { notWider: "INSIDE" })],
      { warnings: [{ code: "SERVICE_WITH_HANDLER", text: sentence }] }));
    await analyse();
    const dialog = await open();
    await show(dialog);
    expect(await table(dialog)).toHaveTextContent("syslog");
    expect(within(dialog).getByText(sentence)).toBeInTheDocument();
    expect(writeButton(dialog)).toBeEnabled();
  });

  it("shows every entry, the old rule and the new objects, and never says proven", async () => {
    mount("CP");
    await analyse();
    const dialog = await open();
    await show(dialog);
    const rows = within(await table(dialog)).getAllByRole("row");
    expect(rows).toHaveLength(4);
    expect(rows[1].textContent).toContain("Above rule 470");
    expect(rows[1].textContent).toContain("H_192.0.2.10new");
    expect(rows[1].textContent).toContain("OBJ-SERVER-01exists");
    expect(rows[1].textContent).toContain("low-portsexists");
    expect(rows[1].textContent).toContain("Not checked yet");
    expect(rows[3].textContent).toContain("Old rule, stays as it is");
    expect(rows[3].textContent).toContain("old text TO-NARROWlabel added");
    expect(rows[3].textContent).toContain("Only the comment changes");
    expect(dialog.textContent).toContain("2 rules above rule 470, 1 new object, 2 existing ones used");
    expect(within(dialog).getByRole("table", { name: "New objects" }).textContent).toContain("host192.0.2.10");
    expect(dialog.textContent).toContain("It stays enabled below the new rules.");
    expect(dialog.textContent).toContain("The rules would be published, not installed.");
    expect(dialog.textContent).toContain("A rule of this plan cannot be proven.");
    expect(writeButton(dialog).disabled).toBe(true);
    expect(within(dialog).queryByRole("list", { name: "Look first" })).toBeNull();
  });

  it("makes the job from the same upload and opens its page", async () => {
    const sent = mount("CP", proven());
    await analyse();
    const dialog = await open();
    expect(dialog.textContent).toContain("Show the preview first.");
    await show(dialog);
    await table(dialog);
    expect(dialog.textContent).toContain("Nothing is written to the manager yet");
    await waitFor(() => expect(writeButton(dialog)).toBeEnabled());
    fireEvent.click(writeButton(dialog));
    await waitFor(() => expect(window.location.pathname).toBe("/m/change/rule-jobs/job-9"));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent[2].url).toContain("/api/v2/policy/policies/p1/rule-tightening/write-job");
    // What was previewed is what is ordered; nothing chooses a real run here.
    expect(sent[2].mapping).toEqual(sent[1].mapping);
    expect(sent[2].mapping.rehearsal).toBeUndefined();
  });

  it("says the server's reason when the job is not made", async () => {
    mount("CP", proven(), 200, result, { status: 409, body: { code: "TOO_MANY_CHANGES", message: "One publish holds at most 100 changes and this order has 120." } });
    await analyse();
    const dialog = await open();
    await show(dialog);
    await table(dialog);
    await waitFor(() => expect(writeButton(dialog)).toBeEnabled());
    fireEvent.click(writeButton(dialog));
    expect(await within(dialog).findByText(/this order has 120/)).toBeTruthy();
    expect(window.location.pathname).toBe("/");
  });

  it("keeps the button off, with the reason, for a refusal, no permission and another vendor", () => {
    expect(whyNotWritable(null)).toEqual(["Show the preview first."]);
    expect(whyNotWritable(proven())).toEqual([]);
    expect(whyNotWritable({ ...proven(), writing: { available: false, reason: "NOT_PERMITTED" } }).join(" ")).toContain("Your role may not make a rule change job.");
    expect(whyNotWritable({ ...proven(), writing: undefined }).join(" ")).toContain("did not say");
    expect(whyNotWritable({ ...proven(), vendor: "FGT" })).toEqual(["Writing rules is prepared for Check Point only."]);
    expect(whyNotWritable({ ...proven(), vendor: "PAN", writing: { available: true, rehearsal: true } })).toEqual([]);
    expect(whyNotWritable({ ...proven(), vendor: "PAN", writing: { available: false, reason: "NOT_PERMITTED", rehearsal: false } }).join(" ")).toContain("Your role may not make a rule change job.");
    const refused = proven();
    refused.plan.refusals.push({ code: "NAME_TAKEN", text: "The name is taken." });
    expect(whyNotWritable(refused)).toEqual(["The plan has a refusal; see Look first."]);
    expect(whyNotWritable(preview([planned("a", { notWider: "WIDER" })]))).toEqual(["The plan has a refusal; see Look first."]);
    expect(whyNotWritable(preview([planned("a", { notWider: "INSIDE", state: "CANNOT_TELL" })]))).toEqual(["A rule of this plan cannot be proven."]);
    expect(whyNotWritable(preview([planned("a", { notWider: "INSIDE", state: "ALREADY_THERE" })]))).toEqual(["There is no new rule to write."]);
  });

  it("puts refusals and warnings first, says each proof in words and opens long cells", async () => {
    const many = Array.from({ length: 8 }, (_v, i) => entry("NEW", `H_192.0.2.${i}`));
    mount("CP", preview([
      planned("RULE-IN", { notWider: "INSIDE", source: many }),
      planned("RULE-WIDE", { notWider: { verdict: "WIDER", reason: "it opens another port" } }),
      planned("RULE-OPEN", { notWider: "CANNOT_TELL", notWiderReason: "a group is not stored", state: "CANNOT_TELL",
        source: [entry("CANNOT_TELL", "H_192.0.2.50", { why: "The stored list is too old." })] }),
      planned("RULE-THERE", { state: "ALREADY_THERE" }),
    ], { refusals: [{ code: "NAME_TAKEN", text: "The name is taken." }], warnings: [{ code: "X", text: "A part could not be collected." }] }));
    await analyse();
    const dialog = await open();
    await show(dialog);
    const rows = within(await table(dialog)).getAllByRole("row");
    const first = within(dialog).getByRole("list", { name: "Look first" }).textContent ?? "";
    expect(first).toMatch(/^Refused: RULE-WIDE would be wider than the old rule: it opens another port.*The name is taken.*could not be collected/);
    expect(rows[1].textContent).toContain("Not wider than the old rule");
    expect(rows[2].textContent).toContain("Refused, wider than the old rule: it opens another port");
    expect(rows[3].textContent).toContain("Not proven: a group is not stored");
    expect(rows[3].textContent).toContain("The stored list is too old.");
    expect(rows[4].textContent).toContain("Already there, not written again.");
    expect(rows[1].textContent).not.toContain("H_192.0.2.7");
    fireEvent.click(within(rows[1]).getByRole("button", { name: "+3 more sources of RULE-IN" }));
    expect(rows[1].textContent).toContain("H_192.0.2.7");
    expect(dialog.textContent).toContain("1 rule above rule 470");
    expect(dialog.textContent).toContain("1 rule is already there, 1 rule is not proven, 1 rule is refused");
  });

  it("forgets the preview when the number changes and says a refusal in words", async () => {
    mount("CP", { code: "RESULT_CHANGED", error: "x" }, 409);
    await analyse();
    const dialog = await open();
    await show(dialog);
    expect(await within(dialog).findByText(/Run the analysis again/)).toBeTruthy();
    fireEvent.change(within(dialog).getByRole("textbox", { name: /OCO number/ }), { target: { value: "OCO2" } });
    expect(within(dialog).queryByRole("alert")).toBeNull();
    fireEvent.click(within(dialog).getByRole("button", { name: "Close" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  });

  it("cannot be opened with nothing ticked", async () => {
    mount("CP");
    await analyse();
    fireEvent.click(screen.getByRole("checkbox", { name: "Write all rules" }));
    expect((screen.getByRole("button", { name: "Write these rules…" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("says that another vendor is not prepared, without button or ticks", async () => {
    mount("FGT");
    await analyse();
    expect(screen.getByText("Writing rules is prepared for Check Point first.")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Write these rules…" })).toBeNull();
    expect(screen.queryByRole("checkbox", { name: /Write/ })).toBeNull();
  });

  it("shows a Palo Alto plan with one sentence in place of the write button", async () => {
    const plan = { ...proven(), vendor: "PAN", layer: "Pre rules", policy: { id: "p1", name: "DG-ALPHA" },
      writing: { available: false, reason: "NOT_PERMITTED", rehearsal: false } };
    const sent = mount("PAN", { ...plan, plan: { ...plan.plan, objectsCollectedAt: "2026-10-09T11:00:00Z" } });
    await analyse();
    const dialog = await open();
    expect(dialog.textContent).toContain("Writing to Palo Alto starts with a rehearsal.");
    await show(dialog);
    await table(dialog);
    expect(sent[1].url).toContain("/write-preview");
    expect(dialog.textContent).toContain("DG-ALPHA · Pre rules · Stored policy of");
    expect(dialog.textContent).toContain("Oldest stored object list of Shared and the device groups used:");
    expect(dialog.textContent).toContain("Zones, user, application, category, profile, log setting, tags, group tag and target are copied from rule 470");
    expect(dialog.textContent).toContain("committed on Panorama, not pushed");
    expect(dialog.textContent).not.toContain("published, not installed");
    expect(dialog.textContent).toContain("Your role may not make a rule change job.");
    expect(dialog.textContent).not.toContain("not switched on");
    expect(within(dialog).queryByRole("button", { name: "Make rehearsal job" })).toBeNull();
    expect(within(dialog).queryByRole("button", { name: /^Write \d+ rules?$/ })).toBeNull();
  });

  it("makes only a rehearsal job for Palo Alto when the server says this person may", async () => {
    const plan = { ...proven(), vendor: "PAN", layer: "Pre rules", policy: { id: "p1", name: "DG-ALPHA" },
      writing: { available: true, rehearsal: true } };
    const sent = mount("PAN", plan);
    await analyse();
    const dialog = await open();
    await show(dialog);
    await table(dialog);
    expect(dialog.textContent).toContain("its page offers the real run, which is committed on Panorama, not pushed");
    expect(dialog.textContent).toContain("commits nothing");
    expect(within(dialog).queryByRole("button", { name: /^Write \d+ rules?$/ })).toBeNull();
    const rehearse = within(dialog).getByRole("button", { name: "Make rehearsal job" }) as HTMLButtonElement;
    await waitFor(() => expect(rehearse).toBeEnabled());
    fireEvent.click(rehearse);
    await waitFor(() => expect(window.location.pathname).toBe("/m/change/rule-jobs/job-9"));
    expect(sent[2].url).toContain("/rule-tightening/write-job");
    expect(sent[2].mapping.rehearsal).toBeUndefined();
  });

  it("keeps the rehearsal button off while a rule of the plan is not proven", async () => {
    const plan = { ...preview(), vendor: "PAN", writing: { available: true, rehearsal: true } };
    mount("PAN", plan);
    await analyse();
    const dialog = await open();
    await show(dialog);
    await table(dialog);
    expect((within(dialog).getByRole("button", { name: "Make rehearsal job" }) as HTMLButtonElement).disabled).toBe(true);
    expect(dialog.textContent).toContain("A rule of this plan cannot be proven.");
  });

  it("leaves the Check Point page as it was", async () => {
    mount("CP", proven());
    await analyse();
    const dialog = await open();
    await show(dialog);
    await table(dialog);
    expect(dialog.textContent).toContain("POL-ALPHA · Stored policy of");
    expect(dialog.textContent).toContain("The rules would be published, not installed. Installation is done by a person.");
    expect(dialog.textContent).toContain("Nothing is written to the manager yet: this makes a rule change job, which a person approves on its page.");
    expect(dialog.textContent).not.toContain("Palo Alto");
    expect(dialog.textContent).not.toContain("Panorama");
    expect(dialog.textContent).not.toContain("Oldest stored object list");
    expect(writeButton(dialog).disabled).toBe(false);
  });

  it("reads an unknown proof as not proven and a missing one as not checked", () => {
    expect(proofOf(planned("a")).verdict).toBeNull();
    expect(proofOf(planned("a", { notWider: "SOMETHING" })).verdict).toBe("CANNOT_TELL");
  });
});

describe("Object lists on the preview", { timeout: 20_000 }, () => {
  const lists = { sourceId: "mgr-1", domainRef: "domain-1", readAt: "2026-10-09T12:00:00Z", canRefresh: true };
  const withLists = (over: Partial<typeof lists> | { readAt: null } = {}) => ({ ...proven(), objectLists: { ...lists, ...over } });

  it("shows the age of the lists and keeps the write button, also when the age is unknown", async () => {
    mount("CP", withLists({ readAt: null }));
    await analyse();
    const dialog = await open();
    await show(dialog);
    await table(dialog);
    expect(dialog.textContent).toContain("Object lists of this domain last read: UNKNOWN");
    expect(within(dialog).getByRole("button", { name: /^Refresh object lists/ })).toBeTruthy();
    expect(writeButton(dialog).disabled).toBe(false);
  });

  it("offers no refresh to who may not start a policy read", async () => {
    mount("CP", withLists({ canRefresh: false }));
    await analyse();
    const dialog = await open();
    await show(dialog);
    await table(dialog);
    expect(dialog.textContent).toContain("Object lists of this domain last read: ");
    expect(within(dialog).queryByRole("button", { name: /^Refresh object lists/ })).toBeNull();
  });

  it("starts the read of the domain, shows it running and asks for a new preview when it is done", async () => {
    const calls: { url: string; body?: string }[] = [];
    const previews = vi.fn();
    mount("CP", withLists());
    const inner = globalThis.fetch;
    vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
      if (String(url).endsWith("/collect")) {
        calls.push({ url: String(url), body: String(init?.body) });
        return new Response(JSON.stringify({ jobId: "job-lists" }), { status: 202 });
      }
      if (String(url).includes("/policy/collections/job-lists")) {
        return new Response(JSON.stringify({ jobId: "job-lists", state: "COMPLETED", mode: "OBJECTS", typesRead: 20, typesUnread: 2,
          reason: "", step: 0, total: 0 }), { status: 200 });
      }
      if (String(url).endsWith("/write-preview")) previews();
      return inner(url, init);
    }));
    await analyse();
    const dialog = await open();
    await show(dialog);
    await table(dialog);
    fireEvent.click(within(dialog).getByRole("button", { name: /^Refresh object lists/ }));
    await waitFor(() => expect(dialog.textContent).toContain("Refreshing the object lists"));
    await waitFor(() => expect(calls).toHaveLength(1));
    expect(calls[0].url).toContain("/api/v2/policy/sources/mgr-1/collect");
    expect(JSON.parse(calls[0].body as string)).toEqual({ domainRef: "domain-1", mode: "OBJECTS" });
    await waitFor(() => expect(previews).toHaveBeenCalledTimes(2), { timeout: 10_000 });
    await waitFor(() => expect(dialog.textContent).toContain("Object lists refreshed only in part. 20 object types read, 2 not read."));
  });
});
