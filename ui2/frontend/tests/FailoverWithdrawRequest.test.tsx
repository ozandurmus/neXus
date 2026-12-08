import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { CpFailoverPanel } from "../src/product-modules/operations/CpFailoverPanel";
import type { CpFailoverApproval } from "../src/auth/adminApi";

const api = vi.hoisted(() => ({ units: vi.fn(), approvals: vi.fn(), runs: vi.fn(), detail: vi.fn(), readiness: vi.fn(), approve: vi.fn(), second: vi.fn(),
  start: vi.fn(), revoke: vi.fn(), incidents: vi.fn(), release: vi.fn(), resume: vi.fn(), approveResume: vi.fn() }));
vi.mock("../src/auth/adminApi", () => ({ listCpFailoverUnits: api.units, listCpFailoverApprovals: api.approvals,
  listCpFailoverRuns: api.runs, getCpFailoverRun: api.detail, runCpFailoverReadiness: api.readiness,
  approveCpFailover: api.approve, secondApproveCpFailover: api.second, startCpFailover: api.start, revokeCpFailoverApproval: api.revoke,
  listFailoverIncidents: api.incidents, releaseFailoverIncident: api.release,
  resumeCpFailoverReturn: api.resume, approveCpFailoverResume: api.approveResume }));

type Vendor = "check_point" | "palo_alto" | "cisco_asa" | "fortinet";
const REQUEST_ID = "00000000-0000-4000-8000-0000000000a1";
const unitOf = (vendor: Vendor, overrides = {}) => ({ clusterId: "opaque-cluster", unitId: "opaque-cluster", cluster_member_ref: "CLS-TANGO-04", vendor,
  mode: "HA", readinessObservedAt: "2026-10-06T09:00:00Z", canApprove: true, canStart: true, canSchedule: false, masked: false,
  members: [{ device_id: "opaque-1", hostname: "FW-TANGO-04", ha_role: "ACTIVE" }, { device_id: "opaque-2", hostname: "FW-TANGO-05", ha_role: "STANDBY" }], ...overrides });
const approval = (overrides: Partial<CpFailoverApproval> = {}): CpFailoverApproval => ({ approvalId: REQUEST_ID, requestId: REQUEST_ID, revision: 1, reason: "change CHG-1",
  policy: "ADMIN_SINGLE", approved: true, executionNonce: "nonce-opaque", canStart: true, canApprove: true,
  windowFrom: new Date(Date.now() - 60_000).toISOString(), windowUntil: new Date(Date.now() + 3_600_000).toISOString(), revokedAt: null, ...overrides });
const twoPerson = (overrides: Partial<CpFailoverApproval> = {}) => approval({ policy: "OPERATION_ADMIN_TWO_PERSON", approved: false, canStart: false, executionNonce: undefined, ...overrides });
const failoverRun = (overrides = {}) => ({ runId: "run-opaque", approvalId: REQUEST_ID, scheduledFor: "", state: "DONE", step: "DONE", kind: "FAILOVER",
  outcome: "SUCCESS", failedCheck: null, message: null, steps: [], checks: [], mutationPossible: false, ...overrides });
/** The detail remembers the request this browser made; an approved request is the screen's current one through that draft. */
const rememberDraft = (vendor: Vendor = "check_point", requestId = REQUEST_ID) => sessionStorage.setItem(`failover-request:${vendor}:opaque-cluster`,
  JSON.stringify({ requestId, from: new Date(Date.now() - 60_000).toISOString(), until: new Date(Date.now() + 3_600_000).toISOString(), reason: "change CHG-1" }));
const show = async (vendor: Vendor = "check_point", unit = unitOf(vendor)) => {
  api.units.mockResolvedValue([unit]);
  render(<ThemeProvider theme={m3Theme}><CpFailoverPanel memberDeviceId="opaque-1" vendor={vendor} /></ThemeProvider>);
  await screen.findByLabelText("Failover detail CLS-TANGO-04");
  await waitFor(() => expect(api.runs).toHaveBeenCalled());
  await new Promise(resolve => setTimeout(resolve, 0));
};
const WITHDRAW = { name: "Withdraw request" };
const withdrawn = () => api.approvals.mockResolvedValue([approval({ revokedAt: new Date().toISOString() })]);
let ids = 0;

beforeEach(() => {
  vi.resetAllMocks(); sessionStorage.clear(); ids = 0;
  vi.spyOn(crypto, "randomUUID").mockImplementation(() => `00000000-0000-4000-8000-0000000000b${++ids}` as `${string}-${string}-${string}-${string}-${string}`);
  api.approvals.mockResolvedValue([]); api.runs.mockResolvedValue([]); api.detail.mockResolvedValue(failoverRun());
  api.incidents.mockResolvedValue({ canRelease: true, roleNote: null, incidents: [] });
  api.revoke.mockResolvedValue({ revoked: true });
});
afterEach(() => { vi.unstubAllGlobals(); });

it.each(["check_point", "palo_alto"] as const)("%s: an approved request that has not started is withdrawn with one call and disappears", async vendor => {
  rememberDraft(vendor); api.approvals.mockResolvedValue([approval()]);
  api.revoke.mockImplementation(async () => { withdrawn(); return { revoked: true }; });
  await show(vendor);
  const button = await screen.findByRole("button", WITHDRAW);
  expect(screen.getByText("The request has not started a failover. Withdrawing it ends it now; no device is contacted.")).toBeInTheDocument();
  fireEvent.click(button);
  await waitFor(() => expect(screen.queryByRole("button", WITHDRAW)).toBeNull());
  expect(api.revoke).toHaveBeenCalledTimes(1);
  expect(api.revoke).toHaveBeenCalledWith(expect.objectContaining({ vendor, unitId: "opaque-cluster" }), REQUEST_ID);
  expect(screen.queryByText(/revoke/i)).toBeNull();
  expect(sessionStorage.getItem(`failover-request:${vendor}:opaque-cluster`)).toBeNull();
});

it.each([["check_point", "/api/v2/cp-failover"], ["palo_alto", "/api/v2/pan-failover"]] as const)("%s: the call goes to the vendor's own revoke route with an empty body", async (vendor, prefix) => {
  const fetchMock = vi.fn(async (input: RequestInfo | URL, _init?: RequestInit) => ({ ok: true, status: 200, headers: new Headers(),
    json: async () => String(input) === "/session/status" ? { csrf_token: "token-opaque" } : { revoked: true } }));
  vi.stubGlobal("fetch", fetchMock);
  const real = await vi.importActual<typeof import("../src/auth/adminApi")>("../src/auth/adminApi");
  await expect(real.revokeCpFailoverApproval(unitOf(vendor) as never, "approval/opaque")).resolves.toEqual({ revoked: true });
  const post = fetchMock.mock.calls.filter(([, init]) => init?.method === "POST");
  expect(post).toHaveLength(1);
  expect(String(post[0][0])).toBe(`${prefix}/approvals/approval%2Fopaque/revoke`);
  expect(post[0][1]?.body).toBe("{}");
});

it("a request waiting for its second administrator shows the button with its siblings; withdrawing hides all three", async () => {
  api.approvals.mockResolvedValue([twoPerson()]);
  api.revoke.mockImplementation(async () => { api.approvals.mockResolvedValue([twoPerson({ revokedAt: new Date().toISOString() })]); return { revoked: true }; });
  await show();
  expect(await screen.findByRole("button", WITHDRAW)).toBeInTheDocument();
  expect(screen.getByText("Awaiting second approval")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Approve request revision 1" })).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", WITHDRAW));
  await waitFor(() => expect(screen.queryByRole("button", WITHDRAW)).toBeNull());
  expect(screen.queryByText("Awaiting second approval")).toBeNull();
  expect(screen.queryByRole("button", { name: /Approve request revision/ })).toBeNull();
  expect(api.revoke).toHaveBeenCalledTimes(1);
});

it.each([
  ["the request already has a run", () => { rememberDraft(); api.approvals.mockResolvedValue([approval()]); api.runs.mockResolvedValue([failoverRun()]); }, "check_point", {}],
  ["the request is revoked", () => { rememberDraft(); api.approvals.mockResolvedValue([approval({ revokedAt: new Date().toISOString() })]); }, "check_point", {}],
  ["the request's window ended", () => { rememberDraft(); api.approvals.mockResolvedValue([approval({ windowUntil: new Date(Date.now() - 1000).toISOString() })]); }, "check_point", {}],
  ["the reader cannot approve", () => { rememberDraft(); api.approvals.mockResolvedValue([approval()]); }, "check_point", { canApprove: false }],
  ["the unit is masked (aiview)", () => { rememberDraft(); api.approvals.mockResolvedValue([approval()]); }, "check_point", { masked: true }],
  ["the vendor is Cisco ASA", () => { rememberDraft("cisco_asa"); api.approvals.mockResolvedValue([approval()]); }, "cisco_asa", {}],
  ["the vendor is FortiGate", () => { rememberDraft("fortinet"); api.approvals.mockResolvedValue([approval()]); }, "fortinet", {}],
] as const)("no Withdraw request button when %s", async (_name, arrange, vendor, overrides) => {
  arrange(); await show(vendor, unitOf(vendor, overrides));
  expect(screen.queryByRole("button", WITHDRAW)).toBeNull();
  expect(api.revoke).not.toHaveBeenCalled();
});

it("a withdrawn-already answer reads 'already withdrawn or used' and keeps the request visible", async () => {
  api.approvals.mockResolvedValue([twoPerson()]); api.revoke.mockResolvedValue({ revoked: false });
  await show();
  fireEvent.click(await screen.findByRole("button", WITHDRAW));
  expect(await screen.findByRole("alert")).toHaveTextContent("The request was already withdrawn or used.");
  expect(screen.getByRole("button", WITHDRAW)).toBeEnabled(); expect(screen.getByText("Awaiting second approval")).toBeInTheDocument();
});

it.each([
  ["ALREADY_USED", "The failover has already started, so the request can no longer be withdrawn."],
  ["ALREADY_REVOKED", "This request was already withdrawn."],
  ["NOT_FOUND", "This request no longer exists."],
] as const)("a revoked:false answer with reason %s shows its words and refreshes the list", async (reason, words) => {
  api.approvals.mockResolvedValue([twoPerson()]); api.revoke.mockResolvedValue({ revoked: false, reason });
  await show();
  const before = api.approvals.mock.calls.length;
  fireEvent.click(await screen.findByRole("button", WITHDRAW));
  expect(await screen.findByRole("alert")).toHaveTextContent(words);
  expect(screen.getByRole("alert")).not.toHaveTextContent("already withdrawn or used");
  expect(api.approvals.mock.calls.length).toBeGreaterThan(before);
});

it("a refusal shows the server's own text and keeps the request visible", async () => {
  api.approvals.mockResolvedValue([twoPerson()]); api.revoke.mockRejectedValue({ status: 403, body: { error: "FORBIDDEN" } });
  await show();
  fireEvent.click(await screen.findByRole("button", WITHDRAW));
  expect(await screen.findByRole("alert")).toHaveTextContent("FORBIDDEN (HTTP 403)");
  expect(screen.getByRole("button", WITHDRAW)).toBeInTheDocument(); expect(screen.getByText("Awaiting second approval")).toBeInTheDocument();
});

it("two quick clicks make one call", async () => {
  api.approvals.mockResolvedValue([twoPerson()]);
  let release: (value: { revoked: boolean }) => void = () => undefined;
  api.revoke.mockImplementation(() => new Promise(resolve => { release = resolve; }));
  await show();
  const button = await screen.findByRole("button", WITHDRAW);
  fireEvent.click(button); fireEvent.click(button);
  await waitFor(() => expect(button).toBeDisabled());
  expect(api.revoke).toHaveBeenCalledTimes(1);
  release({ revoked: true });
  await waitFor(() => expect(button).toBeEnabled());
});

it("after a withdraw the next Fail over click makes a new request id", async () => {
  rememberDraft(); api.approvals.mockResolvedValue([approval()]);
  api.revoke.mockImplementation(async () => { withdrawn(); return { revoked: true }; });
  api.approve.mockResolvedValue(approval({ requestId: "00000000-0000-4000-8000-0000000000b1", approvalId: "00000000-0000-4000-8000-0000000000b1" }));
  api.start.mockResolvedValue({ runId: "run-opaque" });
  await show();
  fireEvent.click(await screen.findByRole("button", WITHDRAW));
  await waitFor(() => expect(screen.queryByRole("button", WITHDRAW)).toBeNull());
  await waitFor(() => expect(screen.getByRole("button", { name: "Fail over" })).toBeEnabled());
  fireEvent.click(screen.getByRole("button", { name: "Fail over" }));
  fireEvent.change(await screen.findByLabelText(/Work log note/), { target: { value: "change CHG-2" } });
  expect(screen.getByLabelText(/Work log note/)).toBeEnabled();
  fireEvent.click(screen.getByRole("button", { name: "Fail over now" }));
  await waitFor(() => expect(api.approve).toHaveBeenCalledTimes(1));
  const requestId = api.approve.mock.calls[0][4];
  expect(requestId).toBe("00000000-0000-4000-8000-0000000000b1");
  expect(requestId).not.toBe(REQUEST_ID);
});
