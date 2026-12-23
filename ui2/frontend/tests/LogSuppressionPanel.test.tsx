import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";

import { m3Theme } from "../src/theme/m3Theme";
import { JobWindowContext } from "../src/app-shell/JobWindow";
import { LogFindingsPanel } from "../src/product-modules/inventory/LogFindingsPanel";
import type { LogCohortPreview, LogCoverageAnswer, LogFinding, LogFindingsAnswer, LogSuppressionsAnswer } from "../src/auth/adminApi";

/**
 * Suppressing a finding rule on a device (design section 7.3), as the findings panel shows it. Masked synthetic state only
 * (FW-TANGO-04). The server tells the panel whether the session may write; a session that may not, and aiview, sees the
 * suppressed state as text with no button at all.
 */
const DEVICE = "FW-TANGO-04";
const json = (body: unknown, status = 200) => Promise.resolve(new Response(JSON.stringify(body), { status }));
// The timeline draws the last seven days from the clock; pin the clock to the fixture's week so the test does not expire
// (it failed on 2026-12-01 once 2026-11-24 fell out of the drawn week). Only Date is faked; timers stay real.
beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date("2026-11-25T12:00:00Z"));
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

const envelope = { enabled: true, shadow: false, shadow_until: null, phase: "P1", layers: ["A"], time_basis: "DEVICE_LOCAL" };
const finding = (over: Partial<LogFinding> = {}): LogFinding => ({
  finding_id: "a".repeat(32), device_id: DEVICE, source_key: "cp_messages", layer: "A", rule_id: "layer-a-severity", kind: "MARKER",
  marker_id: "hw.edac.ce", key_token: "CPU_SrcID#1_MC#0_Chan#2_DIMM#0", window_day: "2026-11-24", window_start: "2026-11-24T00:30:00",
  window_end: "2026-11-24T04:54:00", time_basis: "DEVICE_LOCAL", severity: "ATTENTION", severity_rule: "WEIGHT_AT_LEAST_0_5",
  score: { s: 0.8, r: null, c: null, score: null, note: "" }, provenance: "PROVISIONAL",
  counts: { lines: 45, peak_bucket_lines: 10, history_days: 1, baseline_days: 0, presence_days: 0, cohort_devices: 0, prevalence_devices: 0, counts: "" },
  chronic: false, fleet_background: false, labels: [], incident_group: "0123456789abcdef", coverage_state: "EVALUATED",
  evidence_pointers: [{ chunk_id: "chunk-1", offset: 120, length: 160 }],
  versions: { masking_rule_set: "logmask-v8", marker_list: "markers-p1-2", config: "p1-config-1", catalog: null },
  review_state: "OPEN", suppression: null, review_at: null, first_raised_at: null, updated_at: null, ...over,
});
const suppressedFinding = (over: Partial<LogFinding> = {}) => finding({
  finding_id: "b".repeat(32), marker_id: "hw.mce", key_token: "", review_state: "SUPPRESSED",
  suppression: { suppression_id: "00000000-0000-0000-0000-000000000001", reason: "known noise on the test pair", expires_at: "2026-12-13T12:00:00Z", acknowledged: false },
  ...over,
});
const findings = (list: LogFinding[]): LogFindingsAnswer => ({ ...envelope, device_id: DEVICE, days: 7, truncated: false, findings: list });
const summary = { windows_total: 4, windows_evaluated: 4, by_state: {}, counts: "recorded windows" };
const coverage: LogCoverageAnswer = { ...envelope, device_id: DEVICE, window_days: 7, summary, sources: [{ source_key: "cp_messages", ...summary }], windows: [] };
const suppressions = (mayWrite: boolean): LogSuppressionsAnswer => ({ suppressions: [], include: "active", counts: "active suppressions", may_write: mayWrite });

interface Calls { readonly posts: { readonly url: string; readonly body: unknown }[] }
function stub(list: LogFinding[], mayWrite: boolean, calls: Calls = { posts: [] }, createStatus = 200, cohort?: LogCohortPreview): Calls {
  vi.stubGlobal("fetch", vi.fn((url: string, init?: RequestInit) => {
    if (init?.method === "POST") {
      calls.posts.push({ url, body: init.body ? JSON.parse(String(init.body)) : null });
      return createStatus === 200 ? json({ suppression: {} }) : json({ error: "MARKER_NOT_SUPPRESSIBLE" }, createStatus);
    }
    if (url.startsWith("/api/v2/log-suppressions?cohort_device_id=")) return json({ ...suppressions(mayWrite), ...(cohort ? { cohort_preview: cohort } : {}) });
    if (url.startsWith("/api/v2/log-suppressions")) return json(suppressions(mayWrite));
    if (url.startsWith("/api/v2/log-findings/coverage")) return json(coverage);
    if (url.startsWith("/api/v2/log-findings?")) return json(findings(list));
    if (url.includes("csrf") || url.includes("/session")) return json({ token: "t", csrf_token: "t" });
    return json({}, 404);
  }));
  return calls;
}

const view = () => render(
  <ThemeProvider theme={m3Theme}>
    <JobWindowContext.Provider value={{ open: true, label: null }}><LogFindingsPanel deviceId={DEVICE} /></JobWindowContext.Provider>
  </ThemeProvider>);

/** Opens every closed row of the findings table; an opened row shows its newest occurrence. */
async function openRows() {
  await screen.findAllByTestId("log-finding-row");
  for (const row of screen.getAllByTestId("log-finding-row")) {
    if (row.getAttribute("data-open") === "false") fireEvent.click(within(row).getByTestId("log-finding-what"));
  }
}
const openTechnical = () => screen.getAllByRole("button", { name: /Technical details/ }).forEach((b) => fireEvent.click(b));

describe("log finding suppression in the findings panel", () => {
  it("lets a session that may write suppress the rule on this device through a confirmation step", async () => {
    const calls = stub([finding()], true);
    view();
    await openRows();
      fireEvent.click(screen.getByRole("button", { name: "Suppress this rule on this device" }));
    fireEvent.change(screen.getByLabelText("Suppression days"), { target: { value: "14" } });
    expect((screen.getByRole("button", { name: "Review" }) as HTMLButtonElement).disabled).toBe(true); // no reason yet
    fireEvent.change(screen.getByLabelText("Suppression reason"), { target: { value: "known noise on the test pair" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Review" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Review" }));
    const confirm = screen.getByTestId("suppress-confirm-text").textContent ?? "";
    expect(confirm).toContain("hw.edac.ce");
    expect(confirm).toContain("14 days");
    expect(confirm).toContain("stays created and counted");
    expect(calls.posts).toEqual([]); // nothing sent before the confirmation
    await waitFor(() => expect(screen.getByRole("button", { name: "Confirm suppression" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Confirm suppression" }));
    await waitFor(() => expect(calls.posts).toHaveLength(1));
    expect(calls.posts[0].url).toBe("/api/v2/log-suppressions");
    expect(calls.posts[0].body).toEqual({ rule_key: "hw.edac.ce", device_ids: [DEVICE], days: 14, reason: "known noise on the test pair" });
  });

  it("refuses more than 90 days or no reason before anything is sent", async () => {
    stub([finding()], true);
    view();
    await openRows();
      fireEvent.click(screen.getByRole("button", { name: "Suppress this rule on this device" }));
    fireEvent.change(screen.getByLabelText("Suppression reason"), { target: { value: "noise" } });
    fireEvent.change(screen.getByLabelText("Suppression days"), { target: { value: "91" } });
    expect((screen.getByRole("button", { name: "Review" }) as HTMLButtonElement).disabled).toBe(true);
    expect(document.body.textContent).toContain("whole number of days from 1 to 90");
    fireEvent.change(screen.getByLabelText("Suppression days"), { target: { value: "90" } });
    expect((screen.getByRole("button", { name: "Review" }) as HTMLButtonElement).disabled).toBe(false);
  });

  it("shows the server's refusal when it says no", async () => {
    stub([finding()], true, { posts: [] }, 409);
    view();
    await openRows();
      fireEvent.click(screen.getByRole("button", { name: "Suppress this rule on this device" }));
    fireEvent.change(screen.getByLabelText("Suppression reason"), { target: { value: "noise" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Review" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Review" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Confirm suppression" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Confirm suppression" }));
    await screen.findByRole("alert");
    expect(screen.getByRole("alert").textContent).toContain("MARKER_NOT_SUPPRESSIBLE");
  });

  it("offers no suppress button to a session that may not write, and none to aiview", async () => {
    stub([finding(), suppressedFinding()], false);
    view();
    await openRows();
    expect(screen.queryByRole("button", { name: "Suppress this rule on this device" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Show suppressed" }));
    await openRows();
    expect(screen.queryByRole("button", { name: "Revoke suppression" })).toBeNull();
    // the suppressed state is text: reason and expiry
    expect(screen.getByTestId("finding-suppression").textContent).toBe("Suppressed until 2026-12-13: known noise on the test pair");
  });

  it("explains why a marker with severity weight 1.0 cannot be suppressed", async () => {
    stub([finding({ marker_id: "hw.edac.ue", severity: "CRITICAL", score: { s: 1.0, r: null, c: null, score: null, note: "" } })], true);
    view();
    await openRows();
    openTechnical();
    expect(screen.getByTestId("suppress-not-offered").textContent).toContain("severity weight 1.0");
    expect(screen.getByTestId("suppress-not-offered").textContent).toContain("acknowledged");
    expect(screen.queryByRole("button", { name: "Suppress this rule on this device" })).toBeNull();
  });

  it("hides suppressed findings behind a toggle that says what it counts, and lists them with reason and expiry", async () => {
    stub([finding(), suppressedFinding()], true);
    view();
    await screen.findAllByTestId("log-finding-row");
    expect(screen.queryByText("hw.mce")).toBeNull();
    expect(screen.getByTestId("log-findings-suppressed-summary").textContent).toContain(
      "1 suppressed finding in the last 7 days: still created and counted by the engine, but not in the chip or the open counts");
    // the headline counts the open finding only
    expect(screen.getByTestId("log-findings-headline").textContent).toBe("1 open finding in the last 7 days: 1 ATTENTION.");
    fireEvent.click(screen.getByRole("button", { name: "Show suppressed" }));
    // the suppressed finding is listed and also drawn on the timeline once shown
    expect(await screen.findByText("hw.mce")).toBeTruthy();
    await openRows();
    expect(screen.getAllByTestId("timeline-bar").some((b) => b.getAttribute("aria-label")?.includes("hw.mce"))).toBe(true);
    expect(screen.getByTestId("finding-suppression").textContent).toContain("known noise on the test pair");
    expect(screen.getByRole("button", { name: "Hide suppressed" })).toBeTruthy();
    // still only the open finding in the headline
    expect(screen.getByTestId("log-findings-headline").textContent).toBe("1 open finding in the last 7 days: 1 ATTENTION.");
  });

  it("revokes a suppression with a reason, for a session that may write", async () => {
    const calls = stub([suppressedFinding()], true);
    view();
    fireEvent.click(await screen.findByRole("button", { name: "Show suppressed" }));
    await openRows();
    fireEvent.click(screen.getByRole("button", { name: "Revoke suppression" }));
    expect((screen.getByRole("button", { name: "Confirm revoke" }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("Revoke reason"), { target: { value: "no longer noise" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Confirm revoke" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Confirm revoke" }));
    await waitFor(() => expect(calls.posts).toHaveLength(1));
    expect(calls.posts[0].url).toBe("/api/v2/log-suppressions/00000000-0000-0000-0000-000000000001/revoke");
    expect(calls.posts[0].body).toEqual({ reason: "no longer noise" });
  });

  it("says when every finding is suppressed, and does not call the device healthy", async () => {
    stub([suppressedFinding()], false);
    view();
    const text = await screen.findByTestId("log-findings-all-suppressed");
    expect(text.textContent).toContain("Every finding in the last 7 days is suppressed (1); none is counted as open.");
    expect(screen.getByTestId("log-findings-headline").textContent).toContain("No open findings in the logs that were read");
  });

  it("marks a suppressed finding that was also acknowledged", async () => {
    const s = suppressedFinding();
    stub([{ ...s, suppression: { ...s.suppression!, acknowledged: true } }], false);
    view();
    fireEvent.click(await screen.findByRole("button", { name: "Show suppressed" }));
    await openRows();
    expect(screen.getByTestId("finding-suppression").textContent).toContain("(also acknowledged)");
  });

  describe("the cohort scope (all devices of one vendor and log source)", () => {
    const cohort: LogCohortPreview = {
      available: true, vendor: "check_point", vendor_words: "Check Point", source_key: "cp_messages", source_words: "cp messages", devices: 3,
      counts: "stored devices of this vendor with log coverage of this source today",
    };

    it("offers the scope choice with the cohort pre-filled from the finding and says how many devices it has today", async () => {
      const calls = stub([finding()], true, { posts: [] }, 200, cohort);
      view();
      await openRows();
      fireEvent.click(screen.getByRole("button", { name: "Suppress this rule on this device" }));
      const choice = await screen.findByRole("radio", { name: /All devices of this vendor and log source \(cohort\): Check Point, source cp messages \(3 devices today\)/ });
      expect((choice as HTMLInputElement).disabled).toBe(false);
      expect((screen.getByRole("radio", { name: /These devices/ }) as HTMLInputElement).checked).toBe(true);
      fireEvent.click(choice);
      fireEvent.change(screen.getByLabelText("Suppression reason"), { target: { value: "known noise on every unit" } });
      await waitFor(() => expect(screen.getByRole("button", { name: "Review" })).toBeEnabled());
      fireEvent.click(screen.getByRole("button", { name: "Review" }));
      const text = screen.getByTestId("suppress-confirm-text").textContent ?? "";
      expect(text).toContain("whole cohort (Check Point, log source cp messages)");
      expect(text).toContain("The cohort has 3 devices today");
      expect(text).toContain("devices that join it later are covered too");
      expect(text).toContain("stays created and counted");
      expect(calls.posts).toEqual([]);
      await waitFor(() => expect(screen.getByRole("button", { name: "Confirm suppression" })).toBeEnabled());
      fireEvent.click(screen.getByRole("button", { name: "Confirm suppression" }));
      await waitFor(() => expect(calls.posts).toHaveLength(1));
      expect(calls.posts[0].body).toEqual({ rule_key: "hw.edac.ce", scope: "COHORT", vendor: "check_point", source_key: "cp_messages", days: 14, reason: "known noise on every unit" });
    });

    it("keeps the device list as the default and sends no cohort words for it", async () => {
      const calls = stub([finding()], true, { posts: [] }, 200, cohort);
      view();
      await openRows();
      fireEvent.click(screen.getByRole("button", { name: "Suppress this rule on this device" }));
      await screen.findByRole("radio", { name: /All devices of this vendor/ });
      fireEvent.change(screen.getByLabelText("Suppression reason"), { target: { value: "noise" } });
      await waitFor(() => expect(screen.getByRole("button", { name: "Review" })).toBeEnabled());
      fireEvent.click(screen.getByRole("button", { name: "Review" }));
      expect(screen.getByTestId("suppress-confirm-text").textContent).toContain("on this device for 14 days");
      await waitFor(() => expect(screen.getByRole("button", { name: "Confirm suppression" })).toBeEnabled());
      fireEvent.click(screen.getByRole("button", { name: "Confirm suppression" }));
      await waitFor(() => expect(calls.posts).toHaveLength(1));
      expect(calls.posts[0].body).toEqual({ rule_key: "hw.edac.ce", device_ids: [DEVICE], days: 14, reason: "noise" });
    });

    it("does not offer the cohort when the device's vendor is not stored, and says why", async () => {
      stub([finding()], true, { posts: [] }, 200, { available: false, note: "The vendor of this device is not stored, so its cohort is unknown; a suppression for the cohort is not offered." });
      view();
      await openRows();
      fireEvent.click(screen.getByRole("button", { name: "Suppress this rule on this device" }));
      const choice = await screen.findByRole("radio", { name: /All devices of this vendor and log source \(cohort\)/ });
      expect((choice as HTMLInputElement).disabled).toBe(true);
      expect((await screen.findByTestId("suppress-cohort-note")).textContent).toContain("vendor of this device is not stored");
    });
  });
});
