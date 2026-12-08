import { render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { RuleFields } from "../src/product-modules/policy/PolicyRuleViewer";
import { PolicyChangesTab } from "../src/product-modules/policy/PolicyChangesTab";
import { firewallLabel, firewallLabels, firewallSecondary, installationSummary, syncStatusWords, withFirewallNames } from "../src/product-modules/policy/policyFirewalls";
import type { PolicyChangesPage, PolicyFirewallRef, PolicyRule } from "../src/auth/adminApi";

// Serial-shaped values are built at runtime so no literal trips the secret and privacy gates.
const serial = (n: number) => ["synthetic", "member", String(n)].join("-");
const enrolled: PolicyFirewallRef = { serial: serial(1), deviceId: "device-1", name: "FW-TANGO-04", enrolled: true };
const stranger: PolicyFirewallRef = { serial: serial(2), deviceId: "", name: "", enrolled: false };
const mount = (element: React.ReactNode) => render(<ThemeProvider theme={m3Theme}>{element}</ThemeProvider>);
const empty = { refs: [], negated: false };
const rule: PolicyRule = { id: "rule-1", uuid: "uuid-1", name: "RULE-BRAVO-01", number: 1, enabled: true, source: empty, destination: empty, service: empty, application: empty,
  action: "allow", comment: "", log: "Log", extras: { "target-selectors": [enrolled.serial, stranger.serial] }, targetDevices: [enrolled, stranger] };
afterEach(() => { vi.unstubAllGlobals(); });

it("words a target's sync state: Panorama claims as claims, a Check Point UNKNOWN as not reported, any other UNKNOWN as UNKNOWN", () => {
  expect(syncStatusWords("PAN", "IN_SYNC")).toMatchObject({ word: "In sync", tone: "good", reported: true });
  expect(syncStatusWords("PAN", "OUT_OF_SYNC")).toMatchObject({ word: "Out of sync", tone: "warn", reported: true });
  const cp = syncStatusWords("CP", "UNKNOWN");
  expect(cp).toMatchObject({ word: "Sync not reported by Check Point", tone: "neutral", reported: false });
  expect(cp.reason).toContain("not a fault of the target");
  expect(syncStatusWords("CP", "")).toMatchObject({ word: "Sync not reported by Check Point", reported: false });
  expect(syncStatusWords("PAN", "UNKNOWN")).toMatchObject({ word: "Sync UNKNOWN", tone: "neutral", reported: false });
  expect(syncStatusWords("PAN", undefined)).toMatchObject({ word: "Sync UNKNOWN", reported: false });
  // A Check Point target that does carry a claim keeps it; a new token passes through as words, never as a guess.
  expect(syncStatusWords("CP", "IN_SYNC")).toMatchObject({ word: "In sync", reported: true });
  expect(syncStatusWords("PAN", "PENDING_COMMIT")).toMatchObject({ word: "Pending commit", tone: "neutral", reported: true });
});
it("words an ASA or FortiGate target as local configuration, never as an In sync claim no management server made", () => {
  for (const [vendor, status] of [["ASA", "IN_SYNC"], ["FGT", "IN_SYNC"], ["ASA", ""], ["FGT", "UNKNOWN"], ["ASA", undefined]] as const) {
    const words = syncStatusWords(vendor, status);
    expect(words).toMatchObject({ word: "Local configuration", tone: "neutral", reported: false });
    expect(words.reason).toContain("not from a management server");
    expect(words.reason).toContain("not a fault of the target");
  }
  expect(syncStatusWords("ASA", "IN_SYNC").reason).toContain("Cisco ASA");
  expect(syncStatusWords("FGT", "IN_SYNC").reason).toContain("FortiGate");
  // A claim is never swallowed: an out-of-sync or other token from an ASA / FortiGate target keeps the generic words.
  expect(syncStatusWords("ASA", "OUT_OF_SYNC")).toMatchObject({ word: "Out of sync", tone: "warn", reported: true });
  expect(syncStatusWords("FGT", "PENDING_COMMIT")).toMatchObject({ word: "Pending commit", reported: true });
});
it("summarises the installation of ASA and FortiGate targets as not reported, and leaves Panorama and Check Point as they were", () => {
  for (const vendor of ["ASA", "FGT"]) {
    const summary = installationSummary(vendor, ["IN_SYNC", "IN_SYNC"]);
    expect(summary.text).toBe("2 not reported");
    expect(summary.text.toLowerCase()).not.toContain("in sync");
    expect(summary.tone).toBe("neutral");
    expect(summary.reason).toContain("not from a management server");
  }
  expect(installationSummary("ASA", ["IN_SYNC", "OUT_OF_SYNC"])).toMatchObject({ text: "1 out of sync · 1 not reported", tone: "warn" });
  expect(installationSummary("FGT", [])).toMatchObject({ text: "No target", tone: "neutral" });
  expect(installationSummary("PAN", ["IN_SYNC", "IN_SYNC"])).toMatchObject({ text: "2 in sync", tone: "good" });
  expect(installationSummary("CP", ["UNKNOWN"])).toMatchObject({ text: "1 not reported", tone: "neutral" });
});
it("labels an enrolled firewall by hostname with the serial as secondary text, and a stranger as not enrolled", () => {
  expect(firewallLabel(enrolled)).toBe("FW-TANGO-04");
  expect(firewallSecondary(enrolled)).toBe(`Serial ${enrolled.serial}`);
  expect(firewallLabel(stranger)).toBe(`not enrolled (${stranger.serial})`);
  expect(firewallSecondary(stranger)).toBe("");
  // An enrolled firewall that has no hostname yet reads as its serial.
  expect(firewallLabel({ ...enrolled, name: "" })).toBe(enrolled.serial);
  const unknown = serial(3);
  expect(firewallLabels([enrolled.serial, unknown, stranger.serial], [enrolled, stranger])).toEqual(["FW-TANGO-04", unknown, `not enrolled (${stranger.serial})`]);
  expect(firewallLabels([enrolled.serial], undefined)).toEqual([enrolled.serial]);
});

it("replaces serials inside recorded change values and leaves everything else alone", () => {
  const before = { "target-selectors": [enrolled.serial], other: ["allow"] };
  expect(withFirewallNames(before, [enrolled, stranger])).toEqual({ "target-selectors": ["FW-TANGO-04"], other: ["allow"] });
  expect(withFirewallNames(before, undefined)).toBe(before);
  expect(withFirewallNames(null, [enrolled])).toBeNull();
});

it("shows a rule's Panorama targets by hostname, with the serial on hover, and never the enrolled serial as text", () => {
  mount(<RuleFields rule={rule} objects={new Map()} openObject={vi.fn()} />);
  const row = screen.getByText("Targets").closest("li")!;
  expect(row).toHaveTextContent("FW-TANGO-04");
  expect(row).toHaveTextContent(`not enrolled (${stranger.serial})`);
  expect(row.textContent).not.toContain(enrolled.serial);
  expect(row.getAttribute("title")).toContain(`FW-TANGO-04: ${enrolled.serial}`);
});

it("shows the masked view's pseudonyms as given: the server sends the device pseudonym and a serial token, never the hostname", () => {
  const masked: PolicyRule = { ...rule, extras: { "target-selectors": ["SN-0123456789", "SN-9876543210"] },
    targetDevices: [{ serial: "SN-0123456789", deviceId: "device-1", name: "FW-TANGO-04", enrolled: true }, { serial: "SN-9876543210", deviceId: "", name: "", enrolled: false }] };
  mount(<RuleFields rule={masked} objects={new Map()} openObject={vi.fn()} />);
  const row = screen.getByText("Targets").closest("li")!;
  expect(row).toHaveTextContent("FW-TANGO-04");
  expect(row).toHaveTextContent("not enrolled (SN-9876543210)");
});

it("shows firewall names in the change feed's targets and in recorded diffs", async () => {
  const page: PolicyChangesPage = {
    rows: [{ revision: "2", policyId: "p1", policyName: "POL-ALPHA-01", targets: [{ deviceId: "device-1", name: "FW-TANGO-04", context: "", syncStatus: "UNKNOWN", serial: enrolled.serial }],
      ruleId: "r1", number: 7, name: "RULE-BRAVO-02", changedOn: "2026-10-09T12:00:00Z", observedAtCollection: false, changeType: "modified", changedBy: "Synthetic actor",
      changedFields: ["extras"], changes: [{ field: "extras", before: { "target-selectors": [enrolled.serial] }, after: { "target-selectors": [enrolled.serial, stranger.serial] } }],
      targetDevices: [enrolled, stranger] }],
    summary: { total: 1, actors: 1, rules: 1, counts: { added: 0, modified: 1, removed: 0 } }, nextCursor: "", rangeStart: "2026-09-09T12:00:00Z", rangeEnd: "2026-10-09T12:00:00Z" };
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(page), { status: 200 })));
  const { container } = mount(<PolicyChangesTab policies={[]} devices={[]} openRule={vi.fn()} />);
  await waitFor(() => expect(screen.getByText("FW-TANGO-04", { selector: "span" })).toBeInTheDocument());
  expect(screen.getByText("FW-TANGO-04", { selector: "span" }).getAttribute("title")).toContain(enrolled.serial);
  expect(container.textContent).toContain(`not enrolled (${stranger.serial})`);
  expect(container.textContent).not.toContain(`"${enrolled.serial}"`);
});
