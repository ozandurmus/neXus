import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import type { CpFailoverSummary, CpFailoverUnit, HaPairViewFacts } from "../src/auth/adminApi";
import { m3Theme } from "../src/theme/m3Theme";
import { HaPairLine, haRoleWord } from "../src/product-modules/operations/HaPairLine";
import { HaReadinessList } from "../src/product-modules/operations/HaReadinessList";
import { FailoverDetail } from "../src/product-modules/operations/failover/FailoverDetail";

const api = vi.hoisted(() => ({ units: vi.fn(), approvals: vi.fn(), runs: vi.fn(), detail: vi.fn(), readiness: vi.fn(), approve: vi.fn(), second: vi.fn(), start: vi.fn(),
  incidents: vi.fn(), release: vi.fn(), resume: vi.fn(), approveResume: vi.fn() }));
vi.mock("../src/auth/adminApi", () => ({ listCpFailoverUnits: api.units, listCpFailoverApprovals: api.approvals,
  listCpFailoverRuns: api.runs, getCpFailoverRun: api.detail, runCpFailoverReadiness: api.readiness,
  approveCpFailover: api.approve, secondApproveCpFailover: api.second, startCpFailover: api.start,
  listFailoverIncidents: api.incidents, releaseFailoverIncident: api.release,
  resumeCpFailoverReturn: api.resume, approveCpFailoverResume: api.approveResume }));

const at = "2026-12-01T09:00:00Z";
const members = [{ device_id: "dev-1", hostname: "FW-TANGO-04", ha_role: null }, { device_id: "dev-2", hostname: "FW-TANGO-05", ha_role: null }];
const view = (state: HaPairViewFacts["state"], reason: string | null, roles: [string, string] = ["active", "standby"]): HaPairViewFacts => ({
  vendor: "cisco_asa", state, reason, sync: "UNKNOWN", syncReason: "NOT_COLLECTED",
  members: [{ device_id: "dev-1", role: roles[0] }, { device_id: "dev-2", role: roles[1] }] });
const row = (ha?: HaPairViewFacts, extra: Partial<CpFailoverSummary> = {}): CpFailoverSummary => ({
  clusterId: "CLS-TANGO-04", unitId: "CLS-TANGO-04", cluster_member_ref: "CLS-TANGO-04", vendor: "cisco_asa", members: members as never,
  masked: false, activeWindow: false, lastRunState: null, lastRunOutcome: null, lastRunAt: null, canRunReadiness: false, readinessAvailable: true,
  readiness: null, ...(ha ? { haView: ha } : {}), ...extra } as CpFailoverSummary);
afterEach(cleanup);

it.each([
  ["HEALTHY", null, "Pair healthy", null],
  ["DEGRADED", "MEMBER_FAILED", "Pair degraded", "A member reports it has failed"],
  ["DEGRADED", "ROLES_NOT_COMPLEMENTARY", "Pair degraded", "Both members report the same role"],
  ["DEGRADED", "ROLE_NOT_OBSERVED", "Pair degraded", "A member's role has not been observed"],
  ["DEGRADED", "ROLE_NOT_RECOGNISED", "Pair degraded", "A member reports a role this view does not recognise"],
  ["DEGRADED", "PAIR_INCOMPLETE", "Pair degraded", "The pair does not have two enrolled members"],
  ["UNKNOWN", null, "Pair state unknown", null],
] as const)("prints pair state %s / %s as %s", (state, reason, word, reasonWord) => {
  const { container } = render(<HaPairLine row={row(view(state, reason))} />);
  expect(screen.getByText(word)).toBeInTheDocument();
  if (reasonWord) expect(screen.getAllByText(reasonWord).length).toBeGreaterThan(0); else expect(container.textContent).not.toMatch(/A member|Both members|The pair does not/);
  expect(container).toHaveTextContent("FW-TANGO-04: Active");
  expect(container).toHaveTextContent("FW-TANGO-05: Standby");
  expect(container).toHaveTextContent("Configuration sync: unknown · not collected for this pair");
});
it("a missing role prints Unknown, never the other member's role", () => {
  const { container } = render(<HaPairLine row={row(view("DEGRADED", "ROLE_NOT_OBSERVED", ["active", "unknown"]))} />);
  expect(container).toHaveTextContent("FW-TANGO-04: Active");
  expect(container).toHaveTextContent("FW-TANGO-05: Unknown");
  expect(container).not.toHaveTextContent("FW-TANGO-05: Active");
  expect([haRoleWord(null), haRoleWord(undefined), haRoleWord(""), haRoleWord("unknown")]).toEqual(["Unknown", "Unknown", "Unknown", "Unknown"]);
});
it("a masked row prints the masked label, never the hostname", () => {
  const masked = row(view("DEGRADED", "MEMBER_FAILED"), { masked: true, maskedMembers: [{ device_id: "dev-1", maskedLabel: "FW-JULIET-06" }, { device_id: "dev-2", maskedLabel: "FW-JULIET-07" }] } as never);
  const { container } = render(<HaPairLine row={masked} />);
  expect(container).toHaveTextContent("FW-JULIET-06: Active");
  expect(container).toHaveTextContent("FW-JULIET-07: Standby");
  expect(container).not.toHaveTextContent("FW-TANGO");
});
it("a row without haView renders nothing", () => {
  const { container } = render(<HaPairLine row={row()} />);
  expect(container).toBeEmptyDOMElement();
});

// ---- list rows
const listCluster = (ref: string, vendor: string) => ({ ref, title: ref, members: members.map(m => ({ ...m, vendor_hint: vendor, inventory_collected_at: at })) as never });
it("a supported row shows exactly one pair verdict (healthy, degraded or unknown), none for Check Point", () => {
  const ready = { status: "READY" as const, observedAt: at, failedCheck: "", checks: [] };
  const mk = (ref: string, vendor: string, ha?: HaPairViewFacts) => row(ha, { clusterId: ref, unitId: ref, cluster_member_ref: ref, vendor: vendor as never, readiness: ready });
  const rows = {
    "CLS-ROMEO-02": [mk("CLS-ROMEO-02", "cisco_asa", view("DEGRADED", "MEMBER_FAILED"))],
    "CLS-JULIET-03": [mk("CLS-JULIET-03", "fortinet", { ...view("UNKNOWN", null), vendor: "fortinet" })],
    "CLS-BRAVO-04": [mk("CLS-BRAVO-04", "cisco_asa", view("HEALTHY", null))],
    "CLS-ALPHA-05": [mk("CLS-ALPHA-05", "check_point")],
  };
  render(<ThemeProvider theme={m3Theme}><HaReadinessList clusters={[listCluster("CLS-ROMEO-02", "cisco_asa"), listCluster("CLS-JULIET-03", "fortinet"),
    listCluster("CLS-BRAVO-04", "cisco_asa"), listCluster("CLS-ALPHA-05", "check_point")]} rows={rows} running={null} busy={false} progress={{}} error={null}
    onOpen={vi.fn()} onRun={vi.fn()} onBulkRun={vi.fn()} /></ThemeProvider>);
  fireEvent.click(screen.getByRole("button", { name: /^All: \d+ clusters$/ }));
  const tr = (name: string) => screen.getByRole("row", { name });
  expect(within(tr("CLS-ROMEO-02")).getByText("Pair degraded")).toBeInTheDocument();
  expect(within(tr("CLS-JULIET-03")).getByText("Pair state unknown")).toBeInTheDocument();
  expect(within(tr("CLS-BRAVO-04")).getByText("Pair healthy")).toBeInTheDocument();
  for (const n of ["CLS-ROMEO-02", "CLS-JULIET-03", "CLS-BRAVO-04"]) expect(tr(n).querySelectorAll("[data-ha-pair]")).toHaveLength(1);
  expect(tr("CLS-ALPHA-05").querySelector("[data-ha-pair]")).toBeNull();
});

it("a failed summary read shows one unknown verdict per supported row, never the stale pair facts", () => {
  const ready = { status: "READY" as const, observedAt: at, failedCheck: "", checks: [] };
  const rows = { "CLS-ROMEO-02": [row(view("HEALTHY", null), { clusterId: "CLS-ROMEO-02", unitId: "CLS-ROMEO-02", cluster_member_ref: "CLS-ROMEO-02", vendor: "cisco_asa" as never, readiness: ready })] };
  render(<ThemeProvider theme={m3Theme}><HaReadinessList clusters={[listCluster("CLS-ROMEO-02", "cisco_asa")]} rows={rows} running={null} busy={false} progress={{}} error={null}
    summaryFailed onOpen={vi.fn()} onRun={vi.fn()} onBulkRun={vi.fn()} /></ThemeProvider>);
  fireEvent.click(screen.getByRole("button", { name: /^All: \d+ clusters$/ }));
  const r = screen.getByRole("row", { name: "CLS-ROMEO-02" });
  expect(r.querySelectorAll("[data-ha-pair]")).toHaveLength(1);
  expect(within(r).getByText("Pair state unknown")).toBeInTheDocument();
  expect(within(r).queryByText("Pair healthy")).toBeNull();
});

// ---- detail
const unit = (extra: Partial<CpFailoverUnit> = {}): CpFailoverUnit => ({ clusterId: "CLS-TANGO-04", unitId: "CLS-TANGO-04", cluster_member_ref: "CLS-TANGO-04",
  vendor: "cisco_asa", mode: "ACTIVE_STANDBY", readinessObservedAt: at, canApprove: false, canStart: false, canSchedule: false, masked: false,
  members: members as never, ...extra } as CpFailoverUnit);
beforeEach(() => {
  vi.resetAllMocks(); sessionStorage.clear();
  api.approvals.mockResolvedValue([]); api.runs.mockResolvedValue([]); api.detail.mockResolvedValue(null);
  api.incidents.mockResolvedValue({ canRelease: false, roleNote: null, incidents: [] });
});
const renderDetail = (u: CpFailoverUnit, rows: CpFailoverSummary[]) => render(<ThemeProvider theme={m3Theme}>
  <FailoverDetail unit={u} units={[u]} singleAdmin={false} summaryRows={rows} onSelectUnit={vi.fn()} onRefreshUnits={vi.fn()} /></ThemeProvider>);
it("the detail of an ASA pair with a DEGRADED pair state shows the state and its reason in the header", async () => {
  const { container } = renderDetail(unit(), [row(view("DEGRADED", "ROLES_NOT_COMPLEMENTARY"))]);
  const header = container.querySelector("[data-failover-detail-header]") as HTMLElement;
  expect(within(header).getByText("Pair degraded")).toBeInTheDocument();
  expect(within(header).getAllByText("Both members report the same role").length).toBeGreaterThan(0);
  await waitFor(() => expect(api.incidents).toHaveBeenCalled());
});
it("the detail of a Check Point unit shows no pair line", async () => {
  const { container } = renderDetail(unit({ vendor: "check_point" }), [row(undefined, { vendor: "check_point" })]);
  expect(container.querySelector("[data-ha-pair]")).toBeNull();
  await waitFor(() => expect(api.incidents).toHaveBeenCalled());
});
it("a refusal reason prints its label with the raw token as the title", async () => {
  renderDetail(unit({ vendor: "check_point", refusalReason: "OPEN_INCIDENT" }), [row(undefined, { vendor: "check_point" })]);
  const el = screen.getByTitle("OPEN_INCIDENT");
  expect(el.textContent).not.toBe("OPEN_INCIDENT");
  expect(el.textContent?.length).toBeGreaterThan(0);
  await waitFor(() => expect(api.incidents).toHaveBeenCalled());
});

it("each member shows the age of its own pair claim, UNKNOWN for a claim stored without a time, nothing without a claim", () => {
  const facts = view("HEALTHY", null);
  const withClaim = render(<HaPairLine row={row({ ...facts, members: [
    { ...facts.members[0]!, pairClaim: { recorded_at: new Date(Date.now() - 3 * 3600_000).toISOString() } },
    { ...facts.members[1]!, pairClaim: { recorded_at: null } }] })} />);
  expect(withClaim.container).toHaveTextContent("FW-TANGO-04: Active · pair claim recorded 3 h ago");
  expect(withClaim.container).toHaveTextContent("FW-TANGO-05: Standby · pair claim age UNKNOWN");
  cleanup();
  const without = render(<HaPairLine row={row(facts)} />);
  expect(without.container).not.toHaveTextContent("pair claim");
});
