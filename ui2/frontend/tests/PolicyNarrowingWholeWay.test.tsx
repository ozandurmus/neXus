import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { useLocationPathname } from "../src/app-shell/urlParams";
import { SessionContext, type SessionInfo } from "../src/auth/SessionContext";
import type { PolicyMetadata, PolicyRule, PolicySection } from "../src/auth/adminApi";
import { RuleChangeScreen } from "../src/product-modules/change/manifest";
import { RuleDetailPanel } from "../src/product-modules/policy/PolicyRuleViewer";
import { m3Theme } from "../src/theme/m3Theme";
import answers from "./fixtures/narrowingWholeWay.json";

/**
 * The whole way from the rule detail: narrow a Low rule from a log, choose the exact rules, preview, make the write job
 * and land on its page. The answers are the fixture whose shape RuleTighteningWholeWayTest holds against the service.
 */
const SESSION: SessionInfo = {
  displayName: "Synthetic operator", onSignOut: () => {}, entitledModules: ["operations"],
  roleTokens: ["role:security_admin"], permissions: ["Admin", "Operations"],
};
const NARROW = { name: "Narrow this rule from a log" };
const empty = { refs: [], negated: false };
const rule: PolicyRule = { id: "rule-wide", uuid: answers.preview.anchor.uid, name: "wide-rule", number: 7, enabled: true, source: empty,
  destination: empty, service: empty, application: empty, action: "Accept", log: "Log", comment: "old text", extras: {},
  permissiveness: { level: "Low", reasons: [] } };
const metadata: PolicyMetadata = { id: "p1", name: "POL-ALPHA", sourceId: "mgr-1", sourceName: "MGR-ALPHA", vendor: "CP", containerId: "domain-1",
  containerName: "DOM-ALPHA", collectedAt: "2026-10-09T12:00:00Z", artefactRef: "a1", targets: [] };
const section: PolicySection = { id: "s1", name: "Network", source: "CP access layer", parentRuleId: null, rules: [rule], total: 1 };

const POLICY = "/api/v2/policy/policies/p1";
const JOB = "/api/v2/change/rule-jobs/job-1";
const ROUTES: Record<string, { status?: number; body: unknown }> = {
  [`GET ${POLICY}/offline-analyses`]: { body: answers.analyses },
  [`POST ${POLICY}/rule-tightening`]: { body: answers.tighten },
  [`POST ${POLICY}/rule-tightening/write-preview`]: { body: answers.preview },
  [`POST ${POLICY}/rule-tightening/write-job`]: { status: 201, body: answers.made },
  [`GET ${JOB}`]: { body: answers.job },
  [`GET ${JOB}/run`]: { body: answers.run },
  [`GET ${JOB}/approval`]: { body: answers.approval },
  "GET /api/v2/rule-change-settings": { body: answers.settings },
  "GET /api/v2/rule-change-settings/managers/mgr-1/accounts": { body: answers.accounts },
};

function server() {
  const sent: { path: string; mapping: Record<string, string> }[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const [path] = String(input).replace(/^https?:\/\/[^/]+/, "").split("?");
    if (init?.body instanceof FormData) sent.push({ path, mapping: JSON.parse(String(init.body.get("mapping"))) });
    const answer = ROUTES[`${init?.method ?? "GET"} ${path}`] ?? { status: 404, body: {} };
    return new Response(JSON.stringify(answer.body), { status: answer.status ?? 200, headers: { "Content-Type": "application/json" } });
  }));
  return sent;
}

/** The rule detail, until the address is a rule change page. */
function Screens() {
  return useLocationPathname().startsWith("/m/change/rule-jobs/") ? <RuleChangeScreen />
    : <RuleDetailPanel rule={rule} section={section} metadata={metadata} objects={new Map()} openObject={vi.fn()} />;
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  window.history.replaceState(null, "", "/");
});

describe("Narrowing, selecting and writing in one go", () => {
  it("goes from a Low rule to the rehearsal job, whose real run is refused with its reason", async () => {
    const sent = server();
    render(<ThemeProvider theme={m3Theme}><SessionContext.Provider value={SESSION}><Screens /></SessionContext.Provider></ThemeProvider>);

    fireEvent.click(await screen.findByRole("button", NARROW));
    const text = "src,dst,dport,proto,rule,time\n198.51.100.11,192.0.2.10,443,tcp,rule-wide,2026-10-01T10:00:00Z\n";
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

    fireEvent.click(screen.getByRole("button", { name: /^Exact \(3 rules\)/ }));
    // Unticked and ticked again: the choice that is sent follows the ticks.
    fireEvent.click(screen.getByRole("checkbox", { name: "Write rule 2" }));
    fireEvent.click(screen.getByRole("checkbox", { name: "Write rule 2" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Write these rules…" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Write these rules…" }));
    const dialog = await screen.findByRole("dialog", { name: "Preview: rules to write" });
    expect(dialog.textContent).toContain("Exact, 3 of 3 rules ticked");
    fireEvent.change(within(dialog).getByRole("textbox", { name: /OCO number/ }), { target: { value: "OCO123456" } });
    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Show the preview" })).toBeEnabled());
    fireEvent.click(within(dialog).getByRole("button", { name: "Show the preview" }));
    await within(dialog).findByRole("table", { name: "Rules to write" });
    expect(dialog.textContent).toContain("3 rules above rule 7, 9 new objects, 3 existing ones used");

    const write = within(dialog).getByRole("button", { name: "Write 3 rules" });
    await waitFor(() => expect(write).toBeEnabled());
    fireEvent.click(write);

    await waitFor(() => expect(window.location.pathname).toBe("/m/change/rule-jobs/job-1"));
    expect(await screen.findByRole("radio", { name: "Rehearsal (nothing is published)" })).toBeChecked();
    const real = screen.getByRole("radio", { name: "Real run (published, not installed)" });
    expect(real).not.toBeChecked();
    expect(real).toBeDisabled();
    expect(screen.getByText("Only the rehearsal can be chosen.")).toBeTruthy();
    expect(screen.getByRole("list", { name: "Open before a real run" }).textContent)
      .toContain("A rehearsal of this same order that ended Done in the last 7 days is needed before a real run.");

    expect(sent.map(s => s.path)).toEqual([`${POLICY}/rule-tightening`, `${POLICY}/rule-tightening/write-preview`,
      `${POLICY}/rule-tightening/write-job`]);
    expect(sent[1].mapping).toMatchObject({ ruleId: "rule-wide", level: "EXACT", positions: "1,2,3", requestNumber: "OCO123456",
      resultSha256: "synthetic-levels" });
    expect(sent[2].mapping).toEqual(sent[1].mapping);
  });
});
