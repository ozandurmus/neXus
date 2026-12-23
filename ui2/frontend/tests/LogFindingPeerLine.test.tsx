import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import { m3Theme } from "../src/theme/m3Theme";
import { JobWindowContext } from "../src/app-shell/JobWindow";
import { LogFindingPeerLine, peerLineText } from "../src/product-modules/inventory/LogFindingPeerLine";
import { LogFindingsPanel } from "../src/product-modules/inventory/LogFindingsPanel";
import type { LogFinding, LogFindingPeer } from "../src/auth/adminApi";

/**
 * The peer member's own count beside a finding on a cluster member: a button, one detail fetch, one sentence that says what
 * it counts and that it is not corroboration; UNKNOWN says why and is never 0. Masked synthetic state only (FW-TANGO-04).
 */
const ID = "a".repeat(32);
const json = (body: unknown, status = 200) => Promise.resolve(new Response(JSON.stringify(body), { status }));
afterEach(() => vi.unstubAllGlobals());

const NOTE = "the peer's own log count; it is not corroboration of this finding";
const peer = (over: Partial<LogFindingPeer> = {}): LogFindingPeer => ({
  device_ref: "peer-device-ref", label: "FW-JULIET-06", source: "cp_messages", marker_id: "hw.edac.ce", day: "2026-11-24", state: "COUNT",
  lines: 12, note: NOTE, ...over,
});
const envelope = { enabled: true, shadow: false, shadow_until: null, phase: "P1", layers: ["A"], time_basis: "DEVICE_LOCAL" };

function stubDetail(answer: unknown | number) {
  const fetchMock = vi.fn((url: string) => {
    if (url.includes("csrf") || url.includes("/session")) return json({ token: "t", csrf_token: "t" });
    if (url === `/api/v2/log-findings/${ID}`) return typeof answer === "number" ? json({ error: "X" }, answer) : json(answer);
    return json({}, 404);
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

const view = () => render(
  <ThemeProvider theme={m3Theme}>
    <JobWindowContext.Provider value={{ open: true, label: null }}><LogFindingPeerLine findingId={ID} /></JobWindowContext.Provider>
  </ThemeProvider>);

const detailUrlCalls = (m: ReturnType<typeof stubDetail>) => m.mock.calls.filter((c) => c[0] === `/api/v2/log-findings/${ID}`).length;

describe("LogFindingPeerLine", () => {
  it("reads nothing until the button is pressed, then prints the peer's own count with the not-corroboration words", async () => {
    const m = stubDetail({ ...envelope, finding: { finding_id: ID, peer: peer() } });
    view();
    expect(detailUrlCalls(m)).toBe(0);
    fireEvent.click(screen.getByText("Peer member"));
    const line = await screen.findByTestId("finding-peer-line");
    expect(line.textContent).toBe("peer member FW-JULIET-06: 12 lines of marker hw.edac.ce on the same day (messages, device-local day 2026-11-24); not corroboration");
    expect(line.getAttribute("data-peer-state")).toBe("COUNT");
    expect(detailUrlCalls(m)).toBe(1);
  });

  it("prints a real zero as a zero count and one line in the singular", () => {
    expect(peerLineText(peer({ lines: 0 }))).toContain(": 0 lines of marker hw.edac.ce");
    expect(peerLineText(peer({ lines: 1 }))).toContain(": 1 line of marker");
  });

  it.each([
    ["PEER_NOT_RESOLVED", "the registry names no other member of this cluster"],
    ["PEER_AMBIGUOUS", "the registry names more than one other member of this cluster"],
    ["PEER_COVERAGE_NOT_EVALUATED", "the peer's logs of that day were not checked"],
    ["PEER_NOT_INDEXED", "no indexed lines of the peer for that marker and day"],
    ["PEER_READ_FAILED", "reading the peer failed; this is a collection failure, not a registry fact"],
  ])("an UNKNOWN peer (%s) says why and never shows a number", async (reason, words) => {
    stubDetail({ ...envelope, finding: { finding_id: ID, peer: peer({ state: "UNKNOWN", lines: undefined, reason, label: null, device_ref: null }) } });
    view();
    fireEvent.click(screen.getByText("Peer member"));
    const line = await screen.findByTestId("finding-peer-line");
    expect(line.textContent).toContain("peer member: UNKNOWN (");
    expect(line.textContent).toContain(words);
    expect(line.textContent).toContain("not corroboration");
    expect(line.textContent).not.toMatch(/\d+ lines?\b/);
    expect(line.getAttribute("data-peer-state")).toBe("UNKNOWN");
  });

  it("names the template of a layer B finding instead of a marker", () => {
    expect(peerLineText(peer({ marker_id: null, template_id: "t" + "1".repeat(31) }))).toContain("12 lines of the same template on the same day");
  });

  it("a failed read is UNKNOWN, not zero, and the button stays for another try", async () => {
    stubDetail(500);
    view();
    fireEvent.click(screen.getByText("Peer member"));
    const alert = await screen.findByTestId("finding-peer-error");
    expect(alert.textContent).toContain("UNKNOWN, not zero");
    expect(screen.queryByTestId("finding-peer-line")).toBeNull();
    expect(screen.getByText("Peer member")).toBeTruthy();
  });

  it("an answer without a peer says the registry holds no cluster for the device", async () => {
    stubDetail({ ...envelope, finding: { finding_id: ID } });
    view();
    fireEvent.click(screen.getByText("Peer member"));
    const line = await screen.findByTestId("finding-peer-line");
    expect(line.textContent).toContain("none; the registry holds no cluster for this device");
  });
});

/** Opens every closed row of the findings table; an opened row shows its newest occurrence. */
async function openRows() {
  await screen.findAllByTestId("log-finding-row");
  for (const row of screen.getAllByTestId("log-finding-row")) {
    if (row.getAttribute("data-open") === "false") fireEvent.click(within(row).getByTestId("log-finding-what"));
  }
}

describe("LogFindingsPanel peer button", () => {
  const finding = (): LogFinding => ({
    finding_id: ID, device_id: "FW-TANGO-04", source_key: "cp_messages", layer: "A", rule_id: "layer-a-severity", kind: "MARKER",
    marker_id: "hw.edac.ce", key_token: "CPU_SrcID#1_MC#0_Chan#2_DIMM#0", window_day: "2026-11-24", window_start: "2026-11-24T00:30:00",
    window_end: "2026-11-24T04:54:00", time_basis: "DEVICE_LOCAL", severity: "ATTENTION", severity_rule: "WEIGHT_AT_LEAST_0_5",
    score: { s: 0.8, r: null, c: null, score: null, note: "" }, provenance: "PROVISIONAL",
    counts: { lines: 45, peak_bucket_lines: 10, history_days: 1, baseline_days: 0, presence_days: 0, cohort_devices: 0, prevalence_devices: 0, counts: "" },
    chronic: false, fleet_background: false, labels: [], incident_group: "0123456789abcdef", coverage_state: "EVALUATED",
    evidence_pointers: [], versions: { masking_rule_set: "logmask-v8", marker_list: "markers-p1-1", config: "p1-config-1", catalog: null },
    review_state: "OPEN", review_at: null, first_raised_at: null, updated_at: null,
  });
  const summary = { windows_total: 4, windows_evaluated: 4, by_state: { EVALUATED: 4 }, counts: "recorded windows" };

  function stubPanel() {
    vi.stubGlobal("fetch", vi.fn((url: string) => {
      if (url.includes("csrf") || url.includes("/session")) return json({ token: "t", csrf_token: "t" });
      if (url.startsWith("/api/v2/log-findings/coverage")) {
        return json({ ...envelope, device_id: "FW-TANGO-04", window_days: 7, summary, sources: [{ source_key: "cp_messages", ...summary }], windows: [] });
      }
      if (url.startsWith("/api/v2/log-findings?")) return json({ ...envelope, device_id: "FW-TANGO-04", days: 7, truncated: false, findings: [finding()] });
      if (url === `/api/v2/log-findings/${ID}`) return json({ ...envelope, finding: { ...finding(), peer: peer() } });
      return json({}, 404);
    }));
  }
  const panel = (clusterMember?: boolean) => render(
    <ThemeProvider theme={m3Theme}>
      <JobWindowContext.Provider value={{ open: true, label: null }}><LogFindingsPanel deviceId="FW-TANGO-04" clusterMember={clusterMember} /></JobWindowContext.Provider>
    </ThemeProvider>);

  it("offers the button in an opened finding of a cluster member, and reads the peer on a click", async () => {
    stubPanel();
    panel(true);
    await openRows();
    fireEvent.click(screen.getByText("Peer member"));
    await waitFor(() => expect(screen.getByTestId("finding-peer-line").textContent).toContain("peer member FW-JULIET-06: 12 lines"));
  });

  it("offers no button for a device that is no cluster member", async () => {
    stubPanel();
    panel(false);
    await openRows();
    expect(screen.queryByText("Peer member")).toBeNull();
  });
});
