import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { CoverageTab } from "../src/product-modules/policy/zonematrix/CoverageTab";
import { parseHours } from "../src/product-modules/policy/zonematrix/StalenessThresholdControl";
import type { ZoneMatrixSettings } from "../src/product-modules/policy/zonematrix/zoneMatrixSettingsApi";
import type { SummaryPolicy, ZoneMatrixCan, ZoneMatrixSummaryResponse } from "../src/product-modules/policy/zonematrix/zoneMatrixApi";
import type { ZoneSummaryHandle } from "../src/product-modules/policy/zonematrix/zoneMatrixSummaryUi";

/**
 * Zone matrix Coverage tab: the snapshot staleness threshold setting (contract 5.9, 6.2 item 9, Amendment 2026-11-23; PO rule
 * 2026-12-02) and the "Policies evaluated" note. Synthetic values only; no test here reads the clock.
 */
const HASH = "b".repeat(64);
const INTERIM = "interim value set by the Product Owner (2026-11-23) until the bank answers; not the bank's value";
const SET_LABEL = "source: set by an operator (security_admin) on 2026-12-04; not stated by the bank";
const CAN: ZoneMatrixCan = { view_blocks: false, edit: false, publish: false, confirm_reference: false, evaluate: false };

const settings = (over: Partial<ZoneMatrixSettings> = {}): ZoneMatrixSettings => ({
  staleness_hours: null,
  interim_hours: 24,
  min_hours: 1,
  max_hours: 720,
  interim: true,
  label: INTERIM,
  updated_at: null,
  can_set: true,
  ...over,
});

const policy = (id: string, vendor: string): SummaryPolicy => ({
  policy_id: id, policy_name: `POLICY-${id}`, vendor, source_id: "src-1", source_name: "FW-TANGO-04", container_id: null,
  container_name: null, collected_at: "2026-12-04T06:00:00Z", rule_count: 3,
  staleness: { verdict: "CURRENT", reasons: [], snapshot_age_seconds: 3600, snapshot_age_known: true },
  coverage: "COMPLETE", coverage_items: [], collection_failures: 0, has_complete_run: false, latest_complete_run: null, latest_run: null,
});

const summaryData = (over: Partial<ZoneMatrixSummaryResponse> = {}): ZoneMatrixSummaryResponse => ({
  can: CAN,
  evaluated_at: "2026-12-04T08:00:00Z",
  state: "READY",
  state_text: "findings of the latest complete run of each policy",
  masked: false,
  policy_names_masked: false,
  witnesses_included: false,
  staleness_threshold: { seconds: 86400, hours: 24, interim: true, source: "PO 2026-11-23", label: INTERIM },
  active_version: { version_id: "v-active", version_number: 3, content_sha256: HASH, published_at: "2026-11-12T08:00:00Z" },
  headline: null,
  headline_absent_reason: null,
  policies: [policy("cp", "CP")],
  not_evaluated: [],
  filters: { policy_id: null, outcome: null, limit: 200 },
  unfiltered_findings: 0,
  total_findings: 0,
  returned: 0,
  more: 0,
  capped: false,
  findings: [],
  resolved_by_version_change: { window_days: 7, total_last_7_days: 0, returned: 0, more: 0, capped: false, last_7_days: [], by_version: [] },
  ...over,
});

function handle(data: ZoneMatrixSummaryResponse): ZoneSummaryHandle & { readonly reloadMock: ReturnType<typeof vi.fn> } {
  const reloadMock = vi.fn();
  return { data, error: null, rawError: null, loading: false, params: {}, setParams: vi.fn(), ensure: vi.fn(), reload: reloadMock, reloadMock };
}

const jsonReply = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

/** A stub of the settings route: GET answers `stored`, PUT stores the body's hours and answers the new settings. */
function stubSettings(stored: ZoneMatrixSettings, puts: unknown[] = []) {
  let current = stored;
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (url === "/session/status") return jsonReply(200, { csrf_token: "synthetic-token" });
    if (url === "/api/v2/zone-matrix/settings" && (init?.method ?? "GET") === "GET") return jsonReply(200, current);
    if (url === "/api/v2/zone-matrix/settings" && init?.method === "PUT") {
      const body = JSON.parse(String(init.body)) as { staleness_hours: number | null };
      puts.push(body);
      const hours = body.staleness_hours;
      if (hours !== null && (hours < 1 || hours > 720)) {
        return jsonReply(400, { error: "INVALID_STALENESS_HOURS", reason: "staleness_hours must be a whole number of hours from 1 to 720, or null to use the interim 24 hours" });
      }
      current = { ...current, staleness_hours: hours, interim: hours === null, label: hours === null ? INTERIM : SET_LABEL, changed: true };
      return jsonReply(200, current);
    }
    return jsonReply(404, { error: "NOT_FOUND", reason: "unexpected route" });
  }));
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("Zone matrix Coverage tab: staleness threshold setting", () => {
  it("shows the interim value, its label and the one sentence when no value is stored", async () => {
    stubSettings(settings());
    render(<CoverageTab summary={handle(summaryData())} />);
    expect(await screen.findByTestId("staleness-setting-current")).toHaveTextContent("Staleness threshold: 24 h (INTERIM)");
    expect(screen.getByTestId("staleness-setting-label")).toHaveTextContent(INTERIM);
    expect(screen.getByTestId("staleness-setting")).toHaveTextContent(
      "A snapshot older than this is STALE; findings of a stale policy stay listed with their age.",
    );
    expect(screen.getByTestId("staleness-clear")).toBeDisabled();
  });

  it("shows a stored value with its operator source and never calls it the bank's value", async () => {
    stubSettings(settings({ staleness_hours: 6, interim: false, label: SET_LABEL }));
    render(<CoverageTab summary={handle(summaryData({
      staleness_threshold: { seconds: 21600, hours: 6, interim: false, source: "set by an operator", label: SET_LABEL },
    }))} />);
    expect(await screen.findByTestId("staleness-setting-current")).toHaveTextContent("Staleness threshold: 6 h");
    expect(screen.getByTestId("staleness-setting-current")).not.toHaveTextContent("INTERIM");
    expect(screen.getByTestId("staleness-setting-label")).toHaveTextContent("set by an operator (security_admin)");
    expect(screen.getByTestId("staleness-setting-label").textContent).toContain("not stated by the bank");
    expect(screen.getByTestId("staleness-hours-input")).toHaveValue(6);
    expect(screen.getByTestId("staleness-clear")).toBeEnabled();
  });

  it("saves a new value, sends the integer, and reads the summary again", async () => {
    const puts: unknown[] = [];
    stubSettings(settings(), puts);
    const h = handle(summaryData());
    render(<CoverageTab summary={h} />);
    const input = await screen.findByTestId("staleness-hours-input");
    fireEvent.change(input, { target: { value: "72" } });
    fireEvent.click(screen.getByTestId("staleness-save"));
    await waitFor(() => expect(puts).toEqual([{ staleness_hours: 72 }]));
    expect(await screen.findByTestId("staleness-setting-notice")).toHaveTextContent("Saved.");
    expect(h.reloadMock).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId("staleness-setting-current")).toHaveTextContent("Staleness threshold: 72 h");
  });

  it("clears back to the interim value with null and reads the summary again", async () => {
    const puts: unknown[] = [];
    stubSettings(settings({ staleness_hours: 6, interim: false, label: SET_LABEL }), puts);
    const h = handle(summaryData());
    render(<CoverageTab summary={h} />);
    const clear = await screen.findByTestId("staleness-clear");
    await waitFor(() => expect(clear).toBeEnabled());
    fireEvent.click(clear);
    await waitFor(() => expect(puts).toEqual([{ staleness_hours: null }]));
    await waitFor(() => expect(screen.getByTestId("staleness-setting-current")).toHaveTextContent("Staleness threshold: 24 h (INTERIM)"));
    expect(h.reloadMock).toHaveBeenCalledTimes(1);
  });

  it("keeps Save off for a value outside the range and sends nothing", async () => {
    const puts: unknown[] = [];
    stubSettings(settings(), puts);
    render(<CoverageTab summary={handle(summaryData())} />);
    const input = await screen.findByTestId("staleness-hours-input");
    for (const bad of ["0", "721", "-3", "1.5"]) {
      fireEvent.change(input, { target: { value: bad } });
      expect(screen.getByTestId("staleness-save")).toBeDisabled();
    }
    expect(screen.getByText(/Use a whole number of hours from 1 to 720\./)).toBeInTheDocument();
    expect(puts).toEqual([]);
  });

  it("says the server's refusal, with the range, when a write is refused", async () => {
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === "/session/status") return jsonReply(200, { csrf_token: "synthetic-token" });
      if (init?.method === "PUT") return jsonReply(400, { error: "INVALID_STALENESS_HOURS", reason: "staleness_hours must be a whole number of hours from 1 to 720, or null to use the interim 24 hours" });
      return jsonReply(200, settings());
    }));
    const h = handle(summaryData());
    render(<CoverageTab summary={h} />);
    const input = await screen.findByTestId("staleness-hours-input");
    fireEvent.change(input, { target: { value: "5" } });
    fireEvent.click(screen.getByTestId("staleness-save"));
    expect(await screen.findByTestId("staleness-setting-error")).toHaveTextContent("from 1 to 720");
    expect(h.reloadMock).not.toHaveBeenCalled();
  });

  it("is read-only text for a caller who may not set it", async () => {
    stubSettings(settings({ staleness_hours: 6, interim: false, label: SET_LABEL, can_set: false }));
    render(<CoverageTab summary={handle(summaryData())} />);
    expect(await screen.findByTestId("staleness-setting-current")).toHaveTextContent("Staleness threshold: 6 h");
    expect(screen.getByTestId("staleness-setting-readonly")).toHaveTextContent("Only a security_admin can change this value.");
    expect(screen.queryByTestId("staleness-hours-input")).toBeNull();
    expect(screen.queryByTestId("staleness-save")).toBeNull();
    expect(screen.queryByTestId("staleness-clear")).toBeNull();
  });

  it("says the setting could not be read when the read fails, and the rest of the tab still shows", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => jsonReply(500, { error: "SETTINGS_UNAVAILABLE", reason: "the zone matrix settings could not be read" })));
    render(<CoverageTab summary={handle(summaryData())} />);
    expect(await screen.findByTestId("staleness-setting-read-error")).toBeInTheDocument();
    expect(screen.getByTestId("staleness-threshold")).toBeInTheDocument();
  });

  it("parseHours accepts whole hours in range only", () => {
    expect(parseHours("1", 1, 720)).toBe(1);
    expect(parseHours(" 720 ", 1, 720)).toBe(720);
    for (const bad of ["", "0", "721", "-1", "1.5", "abc", "1e2", "0012345678"]) expect(parseHours(bad, 1, 720)).toBeNull();
  });
});

describe("Zone matrix Coverage tab: the Policies evaluated note", () => {
  it("names all four supported vendors and no longer says Check Point and Palo Alto only", async () => {
    stubSettings(settings());
    render(<CoverageTab summary={handle(summaryData({
      policies: [policy("cp", "CP"), policy("pan", "PAN"), policy("asa", "ASA"), policy("fgt", "FGT")],
    }))} />);
    const note = await screen.findByText(/^Every stored policy of the supported vendors/);
    expect(note.textContent).toContain("Check Point");
    expect(note.textContent).toContain("Palo Alto");
    expect(note.textContent).toContain("Cisco ASA");
    expect(note.textContent).toContain("FortiGate");
    expect(note.textContent).not.toMatch(/Check Point and Palo Alto policy/);
  });

  it("names all four vendors in the empty-list sentence too", async () => {
    stubSettings(settings());
    render(<CoverageTab summary={handle(summaryData({ policies: [] }))} />);
    expect(await screen.findByText(/No stored Check Point, Palo Alto, Cisco ASA or FortiGate policy is listed\./)).toBeInTheDocument();
  });
});
