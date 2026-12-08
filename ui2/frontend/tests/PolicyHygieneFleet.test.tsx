import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyHygieneFleet, reasonList } from "../src/product-modules/policy/PolicyHygieneFleet";
import type { PolicyHygieneSummaryWithHa } from "../src/product-modules/policy/PolicyHygieneSummaryTable";
import type { PolicyHygieneSummary } from "../src/auth/adminApi";
import type { ContainerSummary } from "../src/product-modules/policy/PolicyScreen";
import { downloadText } from "../src/ui-kit/csv";
import { buildHygieneFleetCsv, hygieneFleetCsvFileName } from "../src/product-modules/policy/policyHygieneFleetCsv";

vi.mock("../src/ui-kit/csv", async original => ({ ...(await original<typeof import("../src/ui-kit/csv")>()), downloadText: vi.fn() }));

const now = new Date("2026-11-23T10:00:00Z");
const rows = [{ sourceId: "s1", sourceName: "MGR-BRAVO-01", vendor: "PAN", containerId: "c1", containerName: "DOM-TANGO-01", collectedAt: "2026-11-23T08:00:00Z", policyIds: ["p1"], gateways: ["FW-TANGO-04"] }] as unknown as ContainerSummary[];
const counts = { shadowed: 0, conflict: 0, disabled: 1, unused: 0, expired: 0, broad: 0, unknown: 7 };
const base: PolicyHygieneSummary = { containers: [{ sourceId: "s1", sourceName: "MGR-BRAVO-01", vendor: "PAN", containerId: "c1", containerName: "DOM-TANGO-01", snapshotAt: "2026-11-23T08:00:00Z", state: "READY", rules: 9, counts }],
  totals: counts, rules: 9, pending: 0, days: 90 };
function mount(summary: PolicyHygieneSummaryWithHa) {
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(summary), { status: 200 })));
  return render(<ThemeProvider theme={m3Theme}><PolicyHygieneFleet rows={rows} now={now} /></ThemeProvider>);
}
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); vi.useRealTimers(); vi.mocked(downloadText).mockClear(); });

it("lists the top five UNKNOWN reasons with rule counts, '+N more', and the top three blocker reasons", async () => {
  mount({ ...base,
    unknownReasons: { "zone or install-on coverage is unproven": 40, "earlier rule has unsupported constraints": 30, "negated selector": 20, "analysis budget": 10, "missing selector": 5, "unresolved object": 1, "zone evidence not collected": 1 },
    blockerReasons: { "negated selector": 12, "unresolved object": 3, "missing selector": 2, "analysis budget": 1 } });
  const box = await screen.findByLabelText("Why UNKNOWN");
  expect(box).toHaveTextContent("zone or install-on coverage is unproven (40 rules)");
  expect(box).toHaveTextContent("missing selector (5 rules)");
  expect(box).toHaveTextContent("+2 more");
  expect(box).not.toHaveTextContent("zone evidence not collected");
  expect(box).toHaveTextContent("Behind an earlier rule that is itself UNKNOWN for: negated selector (12 rules); unresolved object (3 rules); missing selector (2 rules); +1 more");
  expect(box).not.toHaveTextContent("analysis budget (1 rule)");
});
it("uses the singular for one rule and omits the blocker line when no blocker is named", async () => {
  mount({ ...base, unknownReasons: { "negated selector": 1 } });
  const box = await screen.findByLabelText("Why UNKNOWN");
  expect(box).toHaveTextContent("negated selector (1 rule)");
  expect(box).not.toHaveTextContent("Behind an earlier rule");
  expect(box).not.toHaveTextContent("more");
});
it("renders nothing when the service sent no maps or no rule is UNKNOWN", async () => {
  const first = mount(base);
  await screen.findByText("Findings");
  await waitFor(() => expect(screen.getByLabelText("Hygiene fleet summary")).toHaveTextContent("UNKNOWN counted separately"));
  expect(screen.queryByLabelText("Why UNKNOWN")).toBeNull();
  expect(screen.getByLabelText("Hygiene fleet summary")).not.toHaveTextContent("0 rules");
  first.unmount();
  const zero = { ...counts, unknown: 0 };
  mount({ ...base, totals: zero, unknownReasons: { "negated selector": 4 }, blockerReasons: { "negated selector": 2 } });
  await screen.findByText("Findings");
  await waitFor(() => expect(screen.getByLabelText("Hygiene fleet summary")).toHaveTextContent("rule findings across"));
  expect(screen.queryByLabelText("Why UNKNOWN")).toBeNull();
});
it("reasonList ranks by count then name and ignores empty or invalid counts", () => {
  expect(reasonList(undefined, 3)).toEqual({ shown: [], more: 0 });
  expect(reasonList({ b: 2, a: 2, c: 0, d: Number.NaN, e: 5 }, 2)).toEqual({ shown: ["e (5 rules)", "a (2 rules)"], more: 1 });
});
it("renders HA_POLICY_DIVERGENT warning, counted-once summary note, and per-row HA pair badges", async () => {
  mount({
    containers: [
      { sourceId: "dev-tango-04", sourceName: "FW-TANGO-04", vendor: "ASA", containerId: "c-asa-1", containerName: "single", snapshotAt: "2026-11-23T08:00:00Z", state: "READY", rules: 12, counts, pairRef: "00000000-0000-3000-8000-000000000001", haContext: "single", haOutcome: "SAME", haReason: null },
      { sourceId: "dev-romeo-01", sourceName: "FW-ROMEO-01", vendor: "FGT", containerId: "c-fgt-1", containerName: "DOM-ROMEO-01", snapshotAt: "2026-11-23T08:00:00Z", state: "READY", rules: 5, counts, pairRef: "00000000-0000-3000-8000-000000000002", haContext: "DOM-ROMEO-01", haOutcome: "HA_POLICY_DIVERGENT", haReason: null },
      { sourceId: "dev-romeo-02", sourceName: "FW-ROMEO-02", vendor: "FGT", containerId: "c-fgt-2", containerName: "DOM-ROMEO-01", snapshotAt: "2026-11-23T08:00:00Z", state: "READY", rules: 6, counts, pairRef: "00000000-0000-3000-8000-000000000002", haContext: "DOM-ROMEO-01", haOutcome: "HA_POLICY_DIVERGENT", haReason: null },
      { sourceId: "dev-bravo-01", sourceName: "FW-BRAVO-01", vendor: "ASA", containerId: "c-asa-3", containerName: "single", snapshotAt: "2026-11-23T08:00:00Z", state: "READY", rules: 4, counts, pairRef: "00000000-0000-3000-8000-000000000003", haContext: "single", haOutcome: "UNKNOWN", haReason: "PAIR_IDENTITY_NOT_MATCH" },
    ],
    totals: { ...counts, disabled: 4, unknown: 28 },
    rules: 27,
    pending: 0,
    days: 90,
    haPairsCountedOnce: 1,
    haPairsDivergent: 1,
    haPairsUnknown: 1,
  });
  const section = await screen.findByLabelText("Hygiene fleet summary");
  await waitFor(() => expect(section).toHaveTextContent("1 HA pair context flagged HA_POLICY_DIVERGENT: member policies differ, so both members are counted separately and never merged."));
  expect(section).toHaveTextContent("Identical HA pairs (1 pair) are counted once for policy-content findings; unused and hit-counter UNKNOWN findings are member-specific and counted per member wherever hit counters are read (Cisco ASA and FortiGate hit counters are not read in this phase).");
  expect(section).toHaveTextContent("(1 identical HA pair counted once)");
  const same = screen.getByText("HA pair · identical content counted once; hit-derived per member");
  expect(same.closest("[title]")).toHaveAttribute("title", "Both members' policy-relevant content is identical, so content findings are counted once. Unused and hit-counter UNKNOWN findings are member-specific and counted per member wherever hit counters are read; Cisco ASA and FortiGate hit counters are not read in this phase.");
  const divergent = screen.getAllByText("HA_POLICY_DIVERGENT · members differ");
  expect(divergent).toHaveLength(2);
  divergent.forEach((chip) => expect(chip.closest("[title]")).toHaveAttribute("title", "The two members differ in policy-relevant content, so each member is counted on its own; this is not merged."));
  const unknown = screen.getByText("HA pair · comparison UNKNOWN (PAIR_IDENTITY_NOT_MATCH)");
  expect(unknown.closest("[title]")).toHaveAttribute("title", "The comparison could not be decided from the stored evidence; the members are counted separately, not as a pair.");
});
it("omits HA pair warnings and row badges when HA fields are absent", async () => {
  mount(base);
  const section = await screen.findByLabelText("Hygiene fleet summary");
  await waitFor(() => expect(section).toHaveTextContent("rule findings across 1 analysed container"));
  expect(section).not.toHaveTextContent("HA_POLICY_DIVERGENT");
  expect(section).not.toHaveTextContent("HA pair ·");
  expect(section.querySelector("[title*='HA']")).toBeNull();
  expect(section).not.toHaveTextContent("comparison UNKNOWN");
  expect(section).not.toHaveTextContent("Identical HA pairs");
});
type Missing = { noStoredConfiguration: number; notReadable: number };
const covered = (cisco_asa: Missing, fortinet?: Missing): PolicyHygieneSummaryWithHa => ({ ...base,
  localGateways: { cisco_asa: { enrolled: 9, listed: 5, ...cisco_asa }, ...(fortinet ? { fortinet: { enrolled: 4, listed: 4, ...fortinet } } : {}) } });
it("says how many enrolled gateways are not in the counts and why, counts only", async () => {
  mount(covered({ noStoredConfiguration: 3, notReadable: 1 }, { noStoredConfiguration: 0, notReadable: 0 }));
  const section = await screen.findByLabelText("Hygiene fleet summary");
  await waitFor(() => expect(section).toHaveTextContent("4 enrolled Cisco ASA gateways are not in these counts: 3 have no stored configuration yet, 1 has a stored configuration that could not be read. Their policy is UNKNOWN here, not 'no findings'."));
});
it("names both vendors, sums the reasons and uses the singular for one gateway", async () => {
  const first = mount(covered({ noStoredConfiguration: 1, notReadable: 0 }, { noStoredConfiguration: 0, notReadable: 2 }));
  let section = await screen.findByLabelText("Hygiene fleet summary");
  await waitFor(() => expect(section).toHaveTextContent("3 enrolled Cisco ASA / FortiGate gateways are not in these counts: 1 has no stored configuration yet, 2 have a stored configuration that could not be read."));
  first.unmount();
  mount(covered({ noStoredConfiguration: 0, notReadable: 0 }, { noStoredConfiguration: 1, notReadable: 0 }));
  section = await screen.findByLabelText("Hygiene fleet summary");
  await waitFor(() => expect(section).toHaveTextContent("1 enrolled FortiGate gateway is not in these counts: 1 has no stored configuration yet. Their policy"));
});
it("prints nothing about missing gateways when the coverage is absent or every count is zero", async () => {
  const first = mount(base);
  let section = await screen.findByLabelText("Hygiene fleet summary");
  await waitFor(() => expect(section).toHaveTextContent("rule findings across 1 analysed container"));
  expect(section).not.toHaveTextContent("not in these counts");
  first.unmount();
  mount(covered({ noStoredConfiguration: 0, notReadable: 0 }, { noStoredConfiguration: 0, notReadable: 0 }));
  section = await screen.findByLabelText("Hygiene fleet summary");
  await waitFor(() => expect(section).toHaveTextContent("rule findings across 1 analysed container"));
  expect(section).not.toHaveTextContent("not in these counts");
});

const expiredCounts = { ...counts, expired: 12, unknown: 0 };
const withSplit: PolicyHygieneSummaryWithHa = { ...base, totals: expiredCounts,
  containers: [{ ...base.containers[0], counts: expiredCounts, expiredDetail: { ended: 7, expiring: 5, asOf: "2026-11-23T07:30:00Z" } }],
  expiredDetailTotals: { ended: 7, expiring: 5, asOf: "2026-11-23T07:30:00Z" } };
const expiredCell = (container: HTMLElement) => {
  const header = within(container).getByRole("columnheader", { name: "Expired or expiring" });
  const index = within(header.closest("tr") as HTMLElement).getAllByRole("columnheader").indexOf(header);
  return (tr: HTMLElement) => within(tr).getAllByRole("cell")[index];
};

it("splits the expired number under the cell and in the total row, and the hover names the 14-day window and the as-of time", async () => {
  const { container } = mount(withSplit);
  await screen.findByText("DOM-TANGO-01");
  const at = expiredCell(container);
  const row = screen.getByText("DOM-TANGO-01").closest("tr") as HTMLElement;
  expect(at(row)).toHaveTextContent("12");
  expect(at(row)).toHaveTextContent("7 ended · 5 ending soon");
  const total = screen.getByRole("row", { name: /Total/ });
  expect(at(total)).toHaveTextContent("7 ended · 5 ending soon");
  for (const cell of [at(row), at(total)]) {
    const title = cell.getAttribute("title") ?? "";
    expect(title).toContain("has ended");
    expect(title).toContain("26 hour margin");
    expect(title).toContain("within 14 days");
    expect(title).toContain("as of 2026-11-23");
  }
});
it("shows only the old number when the answer carries no split, never an invented '0 ended'", async () => {
  const { container } = mount({ ...withSplit, expiredDetailTotals: undefined, containers: [{ ...withSplit.containers[0], expiredDetail: undefined }] });
  await screen.findByText("DOM-TANGO-01");
  const at = expiredCell(container);
  const row = screen.getByText("DOM-TANGO-01").closest("tr") as HTMLElement;
  expect(at(row)).toHaveTextContent(/^12$/);
  expect(at(screen.getByRole("row", { name: /Total/ }))).toHaveTextContent(/^12$/);
  expect(at(row)).not.toHaveAttribute("title");
  expect(container).not.toHaveTextContent("ended ·");
});
it("a genuine zero split is shown as zero, and a PENDING row shows no split", async () => {
  const pending = { ...base.containers[0], containerId: "c2", containerName: "DOM-TANGO-02", state: "PENDING" as const, counts: undefined, rules: undefined };
  const { container } = mount({ ...withSplit, pending: 1, containers: [{ ...withSplit.containers[0], counts: { ...expiredCounts, expired: 0 }, expiredDetail: { ended: 0, expiring: 0, asOf: "2026-11-23T07:30:00Z" } }, pending] });
  await screen.findByText("DOM-TANGO-01");
  expect((screen.getByText("DOM-TANGO-01").closest("tr") as HTMLElement)).toHaveTextContent("0 ended · 0 ending soon");
  expect(screen.getByText("DOM-TANGO-02").closest("tr") as HTMLElement).toHaveTextContent("Not analysed yet");
  expect(screen.getByText("DOM-TANGO-02").closest("tr") as HTMLElement).not.toHaveTextContent("ended ·");
  expect(container).toBeTruthy();
});

it("Export CSV: absent before the summary loads and for an empty list, present after, and a click downloads exactly the model's text", async () => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date("2026-12-05T10:00:00Z"));
  let release: (r: Response) => void = () => undefined;
  vi.stubGlobal("fetch", vi.fn(() => new Promise<Response>(resolve => { release = resolve; })));
  const first = render(<ThemeProvider theme={m3Theme}><PolicyHygieneFleet rows={rows} now={now} /></ThemeProvider>);
  await screen.findByLabelText("Hygiene fleet summary");
  expect(screen.queryByRole("button", { name: "Export CSV" })).toBeNull();
  release(new Response(JSON.stringify(base), { status: 200 }));
  const button = await screen.findByRole("button", { name: "Export CSV" });
  expect(screen.getByLabelText("Hygiene fleet summary")).toHaveTextContent("containers still being analysed are marked, not zero");
  fireEvent.click(button);
  expect(downloadText).toHaveBeenCalledTimes(1);
  expect(downloadText).toHaveBeenCalledWith(hygieneFleetCsvFileName(base as PolicyHygieneSummaryWithHa, now.toISOString()), buildHygieneFleetCsv(base as PolicyHygieneSummaryWithHa, now.toISOString()));
  expect(vi.mocked(downloadText).mock.calls[0][0]).toBe("policy-hygiene-fleet-2026-11-23.csv");
  first.unmount();
  mount({ ...base, containers: [], totals: { ...counts, disabled: 0, unknown: 0 }, rules: 0 });
  await screen.findByLabelText("Hygiene fleet summary");
  await screen.findByLabelText("Hygiene by container");
  expect(screen.queryByRole("button", { name: "Export CSV" })).toBeNull();
});
