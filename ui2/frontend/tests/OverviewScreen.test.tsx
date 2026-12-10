import { render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { OverviewScreen, estateDevicesLabel, relativeAge } from "../src/app-shell/Home/OverviewScreen";
import type { OverviewView } from "../src/auth/adminApi";
import { SessionContext, type SessionInfo } from "../src/auth/SessionContext";

afterEach(() => vi.unstubAllGlobals());

const NOW = new Date().toISOString();

function overview(partial: Partial<OverviewView> = {}): OverviewView {
  return {
    generated_at: NOW,
    masked: true,
    denominators: { active_devices: 105, gateways: 103, clusters: 39, backup_targets: 102 },
    evidence: {
      inventory: { at: NOW, state: "OK" }, configuration: { at: NOW, state: "OK" }, compliance: { at: null, state: "UNKNOWN" },
      backup: { at: NOW, state: "OK" }, jobs: { at: NOW, state: "OK" }, platform_facts: { at: NOW, state: "OK" },
    },
    attention: {
      failed_jobs_24h: { count: 7, terminal_24h: 212, state: "OK" },
      stale_inventory: { count: 0, of: 105, state: "OK" },
      cluster_diff: { count: 3, of: 31, unknown: 8, state: "OK" },
      config_changed: { count: 5, of: 103, state: "OK" },
      backup_missing: { count: 19, of: 102, state: "OK" },
    },
    exceptions: {
      failed_jobs: {
        total: 7,
        rows: Array.from({ length: 5 }, (_, i) => ({ job_id: `job-${i}`, job_type: "cp_inventory_collect", device_id: `dev-${i}`, label: `FW-TANGO-0${i}`, terminal_reason: "connect_failed", finished_at: NOW })),
        reasons: [
          { reason: "connect_failed: palo alto key generation did not return a usable key", count: 5, devices: 3, job_types: ["pan_inventory_collect"], last_at: NOW },
          { reason: "unhandled_exception: Java heap space", count: 2, devices: 2, job_types: ["cp_gateway_backup", "pan_configuration_collect"], last_at: NOW },
        ],
      },
      config_changes: { total: 0, rows: [] },
      cluster_diff: { total: 3, unknown: 8, all_refs: ["CLS-ROMEO-01"], rows: [{ cluster_ref: "CLS-ROMEO-01", diff_section_count: 2, diff_setting_count: 9, diff_sections: ["Interfaces", "AAA"], computed_at: NOW }] },
    },
    inventory_age: { lt24h: 98, h24_72: 3, gt72h: 1, never: 3, of: 105 },
    compliance: { state: "UNKNOWN", reason: "not_evaluated" },
    platform: { devices: 105, check_point: 65, palo_alto: 40, clusters: 39, hotfix_levels: [{ level: "R81.20 Jumbo Take 119", count: 30 }, { level: null, count: 9 }], evidence_at: NOW },
    nexus: { completed_24h: 205, running: 0, oldest_running_submitted_at: null, last_inventory: { check_point: NOW, palo_alto: NOW } },
    ...partial,
  };
}

/** A stored summary with no active zone matrix version: no row (contract 7.2). */
const NO_ACTIVE_VERSION = { state: "NO_ACTIVE_VERSION", state_text: "no active zone matrix version: nothing is evaluated yet", headline: null, staleness_threshold: null, policies: [] };

/** A stored fleet hygiene summary that claims the ended / ending split; `ended` rules have an ended schedule. */
const HYGIENE_WITH_SPLIT = (ended: number, asOf: string = NOW) => ({
  containers: [{ sourceId: "s1", state: "READY" }], totals: { expired: ended }, rules: 10, pending: 0, days: 90, localGateways: {},
  expiredDetailTotals: { ended, expiring: 0, asOf, expiringHorizonDays: 14 },
});

/** The chips answer while log detection is off: no row, no request beyond the one read (design note rule 20). */
const LOG_CHIPS_OFF = { enabled: false, shadow: false, shadow_until: null, phase: "OFF", layers: [], time_basis: "UTC", window_days: 7, counts: "", chips: [], truncated: false };
const logChips = (chips: unknown[], extra: Record<string, unknown> = {}) => ({ ...LOG_CHIPS_OFF, enabled: true, phase: "LIVE", counts: `${chips.length} devices`, chips, ...extra });
/** The pipeline answer while log detection is off: no row (design note rule 21). */
const LOG_PIPELINE_OFF = { pass_minutes: 5, enabled: false, shadow: false, state: "OFF", headline: "Log detection is off", chunks: null, newest_indexed_at: null, newest_indexed_age_minutes: null };
const PIPELINE_STATUSES = (counts: Record<string, number>) => ["MASKING_UNAVAILABLE", "UNREADABLE", "STORE_UNAVAILABLE", "LINE_TOO_LONG", "LINE_COUNT_MISMATCH", "UNSUPPORTED", "PRUNED", "NOT_APPLICABLE"]
  .map((status) => ({ status, chunks: counts[status] ?? 0, meaning: "synthetic" }));
const logPipeline = (counts: Record<string, number>) => ({ ...LOG_PIPELINE_OFF, enabled: true, state: "COMPLETE", newest_indexed_age_minutes: 3,
  chunks: { stored: 40, indexed: 38, pending: 0, not_indexed: 2, statuses: PIPELINE_STATUSES(counts) } });
/** The script list answer with nothing wrong (design note rule 22): the runner is there and no enabled script's latest run failed. */
const SCRIPTS_QUIET = { runner_available: true, scripts: [{ script_id: "s-quiet", name: "SCRIPT-ALPHA", enabled: true, schedule: null, last_run_outcome: "SUCCESS", last_run_at: "2026-12-09T08:00:00Z" }] };
/** The event trigger status with nothing wrong (design note rule 23): nothing configured and nothing enrolled, so the feature is not in use. */
const EVENT_FEED_QUIET = { masked: true, generatedAt: NOW, sourceStatusAvailable: true, eventSourceConfigured: false, sources: [], sourcesMore: 0,
  receiver: { configured: { transport: null, port: null }, effective: { transport: null, port: null }, listening: false, problem: "NOT_CONFIGURED", warnings: [], mayWrite: false } };
/** A configured receiver that is not listening, one enrolled source disconnected and one connected (synthetic). */
const EVENT_FEED_DEAD = { ...EVENT_FEED_QUIET, eventSourceConfigured: true,
  sources: [{ sourceRef: "SRC-1", vendor: "CHECK_POINT", transport: "UDP", livenessState: "DISCONNECTED", livenessHealthy: false },
    { sourceRef: "SRC-2", vendor: "CHECK_POINT", transport: "UDP", livenessState: "CONNECTED", livenessHealthy: true }],
  receiver: { configured: { transport: "UDP", port: 5514 }, effective: { transport: "UDP", port: 5514 }, listening: false, problem: "BIND_FAILED", warnings: [], mayWrite: false } };
const scriptList = (scripts: unknown[], runner = true) => ({ runner_available: runner, scripts });
const chip = (device_id: string, state: string, severity: string | null, count = 1) =>
  ({ device_id, state, severity, count, text: `${state} ${count}`, coverage: { windows_total: 7, windows_evaluated: 7, by_state: {}, counts: "7 of 7 windows evaluated" } });

function stub(body: OverviewView) {
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify(body), { status: 200 })));
}

function stubWithControls(body: OverviewView, controls: unknown[] = [], extra: { lifecycle?: unknown; changes?: unknown; devices?: unknown; failover?: unknown; zoneMatrix?: unknown; incidents?: unknown; hygiene?: unknown; logFindings?: unknown; logPipeline?: unknown; scripts?: unknown; eventFeed?: unknown } = {}) {
  vi.stubGlobal("fetch", vi.fn().mockImplementation((input: RequestInfo | URL) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : (input as Request).url;
    const payload = url.includes("/compliance/controls") ? { total_controls: controls.length, controls }
      : url === "/devices" ? (extra.devices ?? { devices: [] })
      : url.includes("/cp-failover/summary") ? (extra.failover ?? [])
      : url.startsWith("/api/v2/lifecycle") ? (extra.lifecycle ?? { as_of: NOW, devices: [], summary: {} })
      : url.startsWith("/api/v2/changes/feed") ? (extra.changes ?? { events: [] })
      : url.startsWith("/api/v2/zone-matrix/summary") ? (extra.zoneMatrix ?? NO_ACTIVE_VERSION)
      : url.startsWith("/api/v2/cp-failover/incidents") ? (extra.incidents ?? { canRelease: false, roleNote: null, incidents: [] })
      : url.startsWith("/api/v2/policy/hygiene-summary") ? (extra.hygiene ?? HYGIENE_WITH_SPLIT(0))
      : url.startsWith("/api/v2/log-findings/chips") ? (extra.logFindings ?? LOG_CHIPS_OFF)
      : url.startsWith("/api/v2/log-findings/pipeline") ? (extra.logPipeline ?? LOG_PIPELINE_OFF)
      : url.startsWith("/api/v2/scripts") ? (extra.scripts ?? SCRIPTS_QUIET)
      : url.startsWith("/api/v2/event-trigger/status") ? (extra.eventFeed ?? EVENT_FEED_QUIET)
      : body;
    return Promise.resolve(new Response(JSON.stringify(payload), { status: 200 }));
  }));
}

const ESTATE = {
  devices: [
    { device_id: "d1", hostname: "FW-TANGO-01", vendor: "check_point", model: "Check Point 28000", condition: "critical", no_archive: false, critical_fail: 3, last_read_at: NOW },
    { device_id: "d2", hostname: "FW-TANGO-02", vendor: "check_point", model: "Check Point 28000", condition: "clear", no_archive: true, critical_fail: 0, last_read_at: NOW },
    { device_id: "d3", hostname: "FW-ROMEO-01", vendor: "palo_alto", model: "PA-5440", condition: "ageing", no_archive: false, critical_fail: null, last_read_at: null },
  ],
  counts: { critical: 1, ageing: 1, partly_assessed: 0, not_assessed: 0, clear: 1 },
  no_archive: 1,
  compliance_state: "OK",
  facts: { critical: { k: 1, n: 2 }, backups: { a: 83, b: 102 }, evidence: { r: 98, d: 105, never: 3 } },
};

describe("Overview -- what to look at today (OVERVIEW_ATTENTION_LIST_DESIGN_2026_11_13.md)", () => {
  it("puts the attention list first, naming masked devices, with one link per row", async () => {
    stubWithControls(overview({ estate: ESTATE } as Partial<OverviewView>));
    render(<OverviewScreen />);
    const list = await screen.findByTestId("attention-list");
    const backup = await within(list).findByText("1 backup target has no stored backup");
    const row = backup.closest("[data-attention]") as HTMLElement;
    expect(row.getAttribute("data-attention")).toBe("backup-missing");
    expect(within(row).getByText("FW-TANGO-02")).toBeInTheDocument();
    expect(within(row).getByText("never backed up")).toBeInTheDocument();
    const links = within(row).getAllByRole("link");
    expect(links).toHaveLength(1);
    expect(links[0]).toHaveAttribute("href", "?screen=backups&artefact=none");
    // the header keeps the populated-data line the e2e suite reads (e2e/screens.spec.ts)
    expect(screen.getByText(/Estate assurance · [1-9]\d* (enrolled )?devices/)).toBeInTheDocument();
    // freshness chip dot is neutral for a fresh age (never green)
    const freshnessButton = screen.getByRole("button", { name: /Latest data/ });
    expect(freshnessButton.querySelector("[data-freshness-dot]")).toHaveAttribute("data-freshness-dot", "neutral");
    // the fleet strip leads, then the list, then the framework bars
    const fleet = screen.getByTestId("fleet-summary");
    expect(fleet.compareDocumentPosition(list) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it("orders rows by severity: Act now before Review before Watch", async () => {
    stubWithControls(overview({ estate: ESTATE } as Partial<OverviewView>));
    render(<OverviewScreen />);
    const list = await screen.findByTestId("attention-list");
    await within(list).findByText(/jobs failed in the last 24 h/);
    const order = [...list.querySelectorAll("[data-attention]")].map((e) => e.getAttribute("data-attention"));
    // FW-TANGO-01 fails a critical check, FW-TANGO-02 has no backup (Act now); 7 jobs failed, FW-ROMEO-01 never read (Review)
    expect(order).toEqual(["backup-missing", "compliance-critical", "failed-jobs", "not-read"]);
    expect(within(list).getByTestId("attention-counts").textContent).toBe("2 Act now2 Review");
  });

  it("removes the counters that lead to no action: no verdict word, pillars, change pulse or estate map", async () => {
    stubWithControls(overview({ estate: ESTATE } as Partial<OverviewView>));
    render(<OverviewScreen />);
    await screen.findByTestId("attention-list");
    for (const gone of ["Estate map", "Security posture", "Change pulse", "Software in service", "Most widespread critical failures"]) {
      expect(screen.queryByText(gone)).toBeNull();
    }
    expect(screen.queryByTestId("executive-verdict")).toBeNull();
  });

  it("states the fleet in four facts, each opening its list", async () => {
    stubWithControls(overview({ estate: ESTATE } as Partial<OverviewView>));
    render(<OverviewScreen />);
    const fleet = await screen.findByTestId("fleet-summary");
    expect(fleet.querySelector('[data-fact="devices"]')?.textContent).toBe("105enrolled devices");
    expect(fleet.querySelector('[data-fact="backups"]')?.textContent).toBe("83 of 102backup targets backed up");
    expect(fleet.querySelector('[data-fact="freshness"]')?.textContent).toBe("98 of 105devices read in 24 h");
    expect(fleet.querySelector('[data-fact="backups"]')).toHaveAttribute("href", "?screen=backups");
  });

  it("names the most widespread failing critical control on the compliance row", async () => {
    stubWithControls(overview({ estate: ESTATE, compliance: { state: "OK", reason: null, evaluated: 102, of_firewalls: 105, observed_pct: 34.7,
      assured_pct: 28.9, coverage_pct: 82.5, critical_deficiencies: 172, data_gaps: 428,
      frameworks: [{ name: "CIS Benchmark", pass: 708, fail: 1312, unavailable: 404, total: 2424, score_pct: 29.2 }] } } as Partial<OverviewView>), [
      { control_id: "cp1", title: "Account lockout", severity: "CRITICAL", fail_count: 62, target_device_count: 62, data_unavailable_count: 0, vendors: ["check_point"], status: "FAIL" },
      { control_id: "h1", title: "High only", severity: "HIGH", fail_count: 80, target_device_count: 80, data_unavailable_count: 0, vendors: ["check_point"], status: "FAIL" },
    ]);
    render(<OverviewScreen />);
    expect(await screen.findByText("most widespread: Account lockout (62 of 62 firewalls)")).toBeInTheDocument();
    expect(screen.queryByText(/High only/)).toBeNull();
    // B4: 708 / (708 + 1312) = 35.0 % of evidenced checks pass; the assured 29.2 % is not the headline
    expect(screen.getByText("35%")).toBeInTheDocument();
    expect(screen.queryByText("29.2%")).toBeNull();
    expect(screen.getByText("Technical checks. Not an audit certification.")).toBeInTheDocument();
  });

  it("says the read failed instead of rendering figures when the endpoint fails", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("{}", { status: 500 })));
    render(<OverviewScreen />);
    expect(await screen.findByText(/Overview unavailable/)).toBeInTheDocument();
  });

  it("ages evidence in plain words", () => {
    const now = new Date("2026-09-23T12:00:00Z");
    expect(relativeAge("2026-09-23T11:30:00Z", now)).toBe("30 min ago");
    expect(relativeAge("2026-09-22T12:00:00Z", now)).toBe("24 h ago");
    expect(relativeAge(null, now)).toBe("UNKNOWN");
  });
});

describe("display time zone", () => {
  it("shows Turkey time (GMT+3) and converts a UTC cron hour for the label", async () => {
    const { formatUtc, utcHourToLocal } = await import("../src/ui-kit/time");
    expect(formatUtc("2026-09-22T22:57:54Z")).toBe("2026-09-23 01:57:54");
    expect(utcHourToLocal(2)).toBe("05:00 GMT+3");
  });
});

describe("Overview counts reconcile (UI review 2026-10-17)", () => {
  it("counts the devices on the map in the header and names registered drafts apart", () => {
    expect(estateDevicesLabel({ active_devices: 133, enrolled_devices: 135 })).toBe("133 enrolled devices (2 more registered, not enrolled)");
    expect(estateDevicesLabel({ active_devices: 133, enrolled_devices: 133 })).toBe("133 enrolled devices");
    expect(estateDevicesLabel({ active_devices: 105 })).toBe("105 enrolled devices");
  });

  it("shows the same framework shares the Compliance card computes from the same parts (B4)", async () => {
    // 749 / (749 + 1266) = 37.17 % -> 37.2 of evidenced checks pass; 500 / 2515 = 19.88 % -> 19.9 have no evidence
    stubWithControls(overview({ estate: ESTATE, compliance: { state: "OK", reason: null, evaluated: 119, of_firewalls: 123, observed_pct: 37.2,
      assured_pct: 29.8, coverage_pct: 80.1, critical_deficiencies: 166, data_gaps: 500,
      frameworks: [{ name: "CIS Benchmark", pass: 749, fail: 1266, unavailable: 500, total: 2515, score_pct: 29.8 }] } } as Partial<OverviewView>));
    render(<OverviewScreen />);
    expect(await screen.findByText("Compliance by framework")).toBeInTheDocument();
    const line = screen.getByText(/of evidenced controls pass/).textContent ?? "";
    expect(line).toBe("37.2% of evidenced controls pass · 19.9% have no evidence");
    expect(document.body.textContent).not.toMatch(/demonstrated pass/);
  });

  it("lists CIS and NIST first, whatever order the service returns (PO 2026-11-05)", async () => {
    const fw = (name: string) => ({ name, pass: 10, fail: 10, unavailable: 0, total: 20, score_pct: 50 });
    stubWithControls(overview({ estate: ESTATE, compliance: { state: "OK", reason: null, evaluated: 2, of_firewalls: 2, observed_pct: 50, assured_pct: 50,
      coverage_pct: 100, critical_deficiencies: 0, data_gaps: 0,
      frameworks: [fw("Financial Baseline"), fw("PCI-DSS v4.0.1"), fw("NIST SP 800-53"), fw("CIS Benchmark")] } } as Partial<OverviewView>));
    render(<OverviewScreen />);
    await screen.findByText("Compliance by framework");
    const order = [...document.querySelectorAll("[data-framework]")].map((e) => e.getAttribute("data-framework"));
    expect(order).toEqual(["CIS Benchmark", "NIST SP 800-53", "Financial Baseline", "PCI-DSS v4.0.1"]);
  });
});


describe("Overview stale data and empty state", () => {
  const HOURS_AGO = (h: number) => new Date(Date.now() - h * 3_600_000).toISOString();
  const staleEstate = { ...ESTATE, facts: { critical: { k: 0, n: 2 }, backups: { a: 102, b: 102 }, evidence: { r: 1, d: 105, never: 0 } },
    devices: ESTATE.devices.map((x, i) => ({ ...x, last_read_at: HOURS_AGO(30 + i) })) };

  it("shows the stale-data banner when under 80 % of active devices were read in 24 h (B1), and the ageing reads as a Watch row", async () => {
    stubWithControls(overview({ estate: staleEstate } as Partial<OverviewView>));
    render(<OverviewScreen />);
    const banner = await screen.findByRole("status", { name: "Data freshness warning" });
    expect(banner.textContent).toContain("104 of 105 active devices were last read more than 24 h ago");
    expect(banner.querySelector("a")).toHaveAttribute("href", "?screen=inventory&inventory_age=stale");
    const row = (await screen.findByText("3 devices last read 24–72 h ago")).closest("[data-attention]") as HTMLElement;
    expect(within(row).getByText("Watch")).toBeInTheDocument();
    expect(within(row).getByText("oldest read 32 h ago")).toBeInTheDocument();
  });

  it("says nothing needs attention, and when it was evaluated, when no rule fires", async () => {
    const clean = { ...ESTATE, devices: ESTATE.devices.map((x) => ({ ...x, critical_fail: 0, no_archive: false, last_read_at: NOW })) };
    stubWithControls(overview({ estate: clean, exceptions: { ...overview().exceptions, failed_jobs: { total: 0, rows: [], reasons: [] } } } as Partial<OverviewView>));
    render(<OverviewScreen />);
    const empty = await screen.findByTestId("attention-empty");
    expect(empty.textContent).toMatch(/^Nothing needs attention\.Evaluated \d\d:\d\d GMT\+3 from 12 sources\.Log findings: log detection is off, so open log findings are not counted; Log detection pipeline: log detection is off, so the log detection indexer is not checked; Event feed: no event receiver is configured and no source is enrolled, so the event feed is not checked\.$/);
    expect(screen.queryByRole("status", { name: "Data freshness warning" })).toBeNull();
  });

  it("shows a source that could not be read as an UNKNOWN row, never as nothing", async () => {
    const clean = { ...ESTATE, devices: ESTATE.devices.map((x) => ({ ...x, critical_fail: 0, no_archive: false, last_read_at: NOW })) };
    stubWithControls(overview({ estate: clean, exceptions: { ...overview().exceptions, failed_jobs: { total: 0, rows: [], reasons: [] } } } as Partial<OverviewView>),
      [], { lifecycle: { broken: true } });
    render(<OverviewScreen />);
    const row = (await screen.findByText("Lifecycle facts could not be read")).closest("[data-attention]") as HTMLElement;
    expect(row.getAttribute("data-attention")).toBe("unknown-lifecycle");
    expect(within(row).getByText("UNKNOWN")).toBeInTheDocument();
    expect(screen.queryByTestId("attention-empty")).toBeNull();
  });

  describe("zone matrix row (ZONE_MATRIX_CONTRACT.md 7.2)", () => {
    const clean = { ...ESTATE, devices: ESTATE.devices.map((x) => ({ ...x, critical_fail: 0, no_archive: false, last_read_at: NOW })) };
    const quiet = () => overview({ estate: clean, exceptions: { ...overview().exceptions, failed_jobs: { total: 0, rows: [], reasons: [] } } } as Partial<OverviewView>);
    const as = (permissions: readonly string[]): SessionInfo => ({ displayName: "TEST-USER-01", roleTokens: [], permissions, onSignOut: () => {} });
    const summaryRequests = () => (fetch as unknown as ReturnType<typeof vi.fn>).mock.calls.filter(([u]) => String(u).includes("/zone-matrix/"));

    it("makes no summary request for a session without the Policy plane, and the list still renders", async () => {
      stubWithControls(quiet());
      render(<SessionContext.Provider value={as(["Devices", "Compliance"])}><OverviewScreen /></SessionContext.Provider>);
      const empty = await screen.findByTestId("attention-empty");
      expect(summaryRequests()).toHaveLength(0);
      expect(empty.textContent).toMatch(/Not shown for your role: .*Zone matrix/);
    });

    it("reads the summary once with limit=1 for a session with the Policy plane and shows the server's headline", async () => {
      stubWithControls(quiet(), [], { zoneMatrix: { state: "READY", state_text: "x", staleness_threshold: { seconds: 86400, hours: 24, interim: true }, policies: [],
        headline: { version_number: 4, distinct_violating_rules: 2, violated_zone_pairs: 2, critical_rules: 0, outside_headline_ordered_layer: 0, not_evaluable_findings: 0,
          unknown_findings: 0, became_undecided_findings: 0, stale_policies: 0, incomplete_policies: 0, older_version_policies: 0, not_evaluated_policies: 0,
          resolved_by_version_change_last_7_days: 0, exact: false, text: "at least 2 rules violate the zone matrix (v4) across 2 zone pairs", outside_headline_text: null } } });
      render(<SessionContext.Provider value={as(["Policy"])}><OverviewScreen /></SessionContext.Provider>);
      const row = (await screen.findByText(/^at least 2 rules violate the zone matrix/)).closest("[data-attention]") as HTMLElement;
      expect(row.getAttribute("data-attention")).toBe("zone-matrix-violations");
      expect(within(row).getByRole("link", { name: /Open Zone matrix/ })).toHaveAttribute("href", "?screen=zone_matrix");
      expect(summaryRequests().map(([u]) => String(u))).toEqual(["/api/v2/zone-matrix/summary?limit=1"]);
    });

    it("shows an UNKNOWN row, not a crash, for a summary body without its headline", async () => {
      stubWithControls(quiet(), [], { zoneMatrix: { state: "READY", policies: [] } });
      render(<SessionContext.Provider value={as(["Policy"])}><OverviewScreen /></SessionContext.Provider>);
      const row = (await screen.findByText("The zone matrix summary could not be read")).closest("[data-attention]") as HTMLElement;
      expect(row.getAttribute("data-attention")).toBe("unknown-zonematrix");
      expect(within(row).getByText("UNKNOWN")).toBeInTheDocument();
      expect(screen.queryByTestId("attention-empty")).toBeNull();
    });
  });

  describe("open failover incident and ended-schedule rows (design note rules 17 and 18)", () => {
    const clean = { ...ESTATE, devices: ESTATE.devices.map((x) => ({ ...x, critical_fail: 0, no_archive: false, last_read_at: NOW })) };
    const quiet = () => overview({ estate: clean, exceptions: { ...overview().exceptions, failed_jobs: { total: 0, rows: [], reasons: [] } } } as Partial<OverviewView>);
    const as = (permissions: readonly string[], entitledModules?: string[]): SessionInfo => ({ displayName: "TEST-USER-01", roleTokens: [], permissions, entitledModules, onSignOut: () => {} });
    const urls = () => (fetch as unknown as ReturnType<typeof vi.fn>).mock.calls.map(([u]) => String(u));
    const incident = { incidentRef: "INC-1", clusterId: "c1", unitId: "u1", cluster_member_ref: "CLS-ROMEO-01", maskedName: "FW-TANGO-04", vendor: "checkpoint", reason: "UNRESOLVED_SEND",
      openedAt: NOW, incidentActive: true, blocksEstate: true, unresolvedSends: 1, members: [] };

    it("lists a blocking incident as Act now and the ended schedules, each with its link, for an Operations and Policy session", async () => {
      vi.useFakeTimers({ toFake: ["Date"] });
      vi.setSystemTime(new Date(NOW));
      try {
        stubWithControls(quiet(), [], { incidents: { canRelease: false, roleNote: null, incidents: [incident] }, hygiene: HYGIENE_WITH_SPLIT(4, NOW) });
        render(<SessionContext.Provider value={as(["Operations", "Policy"])}><OverviewScreen /></SessionContext.Provider>);
        const inc = (await screen.findByText("1 failover incident open; 1 blocks every failover in the estate")).closest("[data-attention]") as HTMLElement;
        expect(inc.getAttribute("data-attention")).toBe("failover-incident-open");
        expect(within(inc).getByText("Act now")).toBeInTheDocument();
        expect(within(inc).getByText("FW-TANGO-04")).toBeInTheDocument();
        expect(within(inc).getByRole("link", { name: /Open failover incidents/ })).toHaveAttribute("href", "?screen=operations");
        const sched = (await screen.findByText(/^4 rules have a schedule that has ended \(as of /)).closest("[data-attention]") as HTMLElement;
        expect(sched.getAttribute("data-attention")).toBe("policy-schedule-ended");
        expect(within(sched).getByText("Review")).toBeInTheDocument();
        expect(within(sched).getByText(/Cisco ASA and FortiGate rules whose schedule is not evaluated are not in this count/)).toBeInTheDocument();
        expect(within(sched).getByRole("link", { name: /Open Policy insights/ })).toHaveAttribute("href", "?screen=policy&tab=insights");
        expect(urls().filter((u) => u.startsWith("/api/v2/cp-failover/incidents"))).toHaveLength(1);
        expect(urls().filter((u) => u.startsWith("/api/v2/policy/hygiene-summary"))).toHaveLength(1);
      } finally {
        vi.useRealTimers();
      }
    });

    it("shows nothing for no open incident and no ended schedule, and the status line says when the split is not available", async () => {
      stubWithControls(quiet(), [], { hygiene: { containers: [], totals: {}, rules: 0, pending: 0, days: 90 } });
      render(<SessionContext.Provider value={as(["Operations", "Policy"])}><OverviewScreen /></SessionContext.Provider>);
      const empty = await screen.findByTestId("attention-empty");
      expect(screen.queryByText(/failover incident/)).toBeNull();
      expect(screen.queryByText(/schedule that has ended/)).toBeNull();
      expect(screen.getByTestId("attention-source-notes").textContent).toContain("the schedule split is not available");
      expect(empty.textContent).not.toMatch(/ 0 /);
    });

    it("issues neither read for a session that is not entitled to Operations or Policy", async () => {
      stubWithControls(overview({ estate: ESTATE } as Partial<OverviewView>));
      render(<SessionContext.Provider value={as(["Admin"], ["recovery"])}><OverviewScreen /></SessionContext.Provider>);
      await screen.findByTestId("attention-list");
      await screen.findByText("1 backup target has no stored backup");
      expect(urls().some((u) => u.includes("/cp-failover/incidents"))).toBe(false);
      expect(urls().some((u) => u.includes("/policy/hygiene-summary"))).toBe(false);
    });

    it("reads only the module the session is entitled to", async () => {
      stubWithControls(quiet());
      render(<SessionContext.Provider value={as(["Policy"], ["policy"])}><OverviewScreen /></SessionContext.Provider>);
      await screen.findByTestId("attention-list");
      await screen.findByTestId("attention-empty");
      expect(urls().some((u) => u.includes("/cp-failover/incidents"))).toBe(false);
      expect(urls().filter((u) => u.includes("/policy/hygiene-summary"))).toHaveLength(1);
    });

    it("gives an UNKNOWN row for each source whose read failed, never a silent no row", async () => {
      vi.stubGlobal("fetch", vi.fn().mockImplementation((input: RequestInfo | URL) => {
        const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : (input as Request).url;
        if (url.startsWith("/api/v2/cp-failover/incidents") || url.startsWith("/api/v2/policy/hygiene-summary")) return Promise.resolve(new Response("{}", { status: 500 }));
        const payload = url.includes("/compliance/controls") ? { total_controls: 0, controls: [] } : url === "/devices" ? { devices: [] }
          : url.includes("/cp-failover/summary") ? [] : url.startsWith("/api/v2/lifecycle") ? { as_of: NOW, devices: [], summary: {} }
          : url.startsWith("/api/v2/changes/feed") ? { events: [] } : url.startsWith("/api/v2/zone-matrix/summary") ? NO_ACTIVE_VERSION : quiet();
        return Promise.resolve(new Response(JSON.stringify(payload), { status: 200 }));
      }));
      render(<SessionContext.Provider value={as(["Operations", "Policy"])}><OverviewScreen /></SessionContext.Provider>);
      const inc = (await screen.findByText("The failover incidents could not be read")).closest("[data-attention]") as HTMLElement;
      expect(inc.getAttribute("data-attention")).toBe("unknown-incidents");
      expect(within(inc).getByText("UNKNOWN")).toBeInTheDocument();
      const sched = (await screen.findByText("The policy hygiene summary could not be read")).closest("[data-attention]") as HTMLElement;
      expect(sched.getAttribute("data-attention")).toBe("unknown-schedules");
      expect(screen.queryByTestId("attention-empty")).toBeNull();
    });

    it("lists the gateway coverage row (rule 19) from the stored hygiene summary, as Watch, with its link and no name", async () => {
      vi.useFakeTimers({ toFake: ["Date"] });
      vi.setSystemTime(new Date(NOW));
      try {
        const localGateways = {
          cisco_asa: { enrolled: 4, listed: 2, noStoredConfiguration: 1, notReadable: 1 },
          fortinet: { enrolled: 3, listed: 2, noStoredConfiguration: 0, notReadable: 1 },
        };
        stubWithControls(quiet(), [], { hygiene: { ...HYGIENE_WITH_SPLIT(0, NOW), localGateways } });
        render(<SessionContext.Provider value={as(["Operations", "Policy"])}><OverviewScreen /></SessionContext.Provider>);
        const gw = (await screen.findByText(/^3 enrolled Cisco ASA \/ FortiGate gateways are not in the policy counts: 1 has no stored configuration yet, 2 have a stored configuration that could not be read\.$/)).closest("[data-attention]") as HTMLElement;
        expect(gw.getAttribute("data-attention")).toBe("policy-gateway-coverage");
        expect(within(gw).getByText("Watch")).toBeInTheDocument();
        expect(within(gw).getByText("Their policy is UNKNOWN, not 'no findings'.")).toBeInTheDocument();
        expect(within(gw).getByRole("link", { name: /Open Policy insights/ })).toHaveAttribute("href", "?screen=policy&tab=insights");
        expect(gw.querySelector("[data-where]")).toBeNull();
        expect(screen.queryByTestId("attention-empty")).toBeNull();
        expect(urls().filter((u) => u.startsWith("/api/v2/policy/hygiene-summary"))).toHaveLength(1);
      } finally {
        vi.useRealTimers();
      }
    });

    it("shows no gateway row and says so in the status line when the summary does not carry the coverage", async () => {
      vi.useFakeTimers({ toFake: ["Date"] });
      vi.setSystemTime(new Date(NOW));
      try {
        stubWithControls(quiet(), [], { hygiene: { ...HYGIENE_WITH_SPLIT(0, NOW), localGateways: undefined } });
        render(<SessionContext.Provider value={as(["Operations", "Policy"])}><OverviewScreen /></SessionContext.Provider>);
        await screen.findByTestId("attention-empty");
        expect(screen.queryByText(/not in the policy counts/)).toBeNull();
        expect(screen.getByTestId("attention-source-notes").textContent).toContain("the gateway coverage is not available, so gateways missing from the policy counts are not counted");
      } finally {
        vi.useRealTimers();
      }
    });

    it("reads no hygiene summary and shows no gateway row for a session without the policy module", async () => {
      stubWithControls(overview({ estate: ESTATE } as Partial<OverviewView>), [], { hygiene: { ...HYGIENE_WITH_SPLIT(0), localGateways: { cisco_asa: { enrolled: 2, listed: 0, noStoredConfiguration: 2, notReadable: 0 } } } });
      render(<SessionContext.Provider value={as(["Admin"], ["recovery"])}><OverviewScreen /></SessionContext.Provider>);
      await screen.findByText("1 backup target has no stored backup");
      expect(urls().some((u) => u.includes("/policy/hygiene-summary"))).toBe(false);
      expect(screen.queryByText(/not in the policy counts/)).toBeNull();
    });
  });

  describe("open log findings row (design note rule 20)", () => {
    const clean = { ...ESTATE, devices: ESTATE.devices.map((x) => ({ ...x, critical_fail: 0, no_archive: false, last_read_at: NOW })) };
    const quiet = () => overview({ estate: clean, exceptions: { ...overview().exceptions, failed_jobs: { total: 0, rows: [], reasons: [] } } } as Partial<OverviewView>);
    const as = (permissions: readonly string[], entitledModules?: string[]): SessionInfo => ({ displayName: "TEST-USER-01", roleTokens: [], permissions, entitledModules, onSignOut: () => {} });
    const urls = () => (fetch as unknown as ReturnType<typeof vi.fn>).mock.calls.map(([u]) => String(u));

    it("lists the devices with an open CRITICAL or ATTENTION log finding as Act now, with masked names and the Devices link", async () => {
      stubWithControls(quiet(), [], { logFindings: logChips([chip("d1", "FINDINGS", "CRITICAL"), chip("d2", "FINDINGS", "ATTENTION", 3), chip("d3", "NO_FINDINGS", null, 0)]) });
      render(<SessionContext.Provider value={as(["Devices", "PacketAnalysis"], ["operations", "inventory"])}><OverviewScreen /></SessionContext.Provider>);
      const r = (await screen.findByText("1 device has an open CRITICAL log finding, 1 an open ATTENTION finding (last 7 days)")).closest("[data-attention]") as HTMLElement;
      expect(r.getAttribute("data-attention")).toBe("log-findings-open");
      expect(within(r).getByText("Act now")).toBeInTheDocument();
      expect(within(r).getByText("FW-TANGO-01, FW-TANGO-02")).toBeInTheDocument();
      expect(within(r).getByRole("link", { name: /Open Devices/ })).toHaveAttribute("href", "?screen=inventory&log=critical");
      expect(urls().filter((u) => u.startsWith("/api/v2/log-findings/chips"))).toHaveLength(1);
    });

    it("gives no row for shadow, off or nothing open, and the status line says which", async () => {
      for (const [answer, note] of [
        [logChips([chip("d1", "FINDINGS", "CRITICAL")], { shadow: true, phase: "SHADOW" }), "log findings are in shadow"],
        [LOG_CHIPS_OFF, "log detection is off"],
      ] as const) {
        stubWithControls(quiet(), [], { logFindings: answer });
        const { unmount } = render(<SessionContext.Provider value={as(["Devices", "PacketAnalysis"], ["operations", "inventory"])}><OverviewScreen /></SessionContext.Provider>);
        await screen.findByTestId("attention-empty");
        expect(document.querySelector('[data-attention="log-findings-open"]')).toBeNull();
        expect(screen.getByTestId("attention-source-notes").textContent).toContain(note);
        unmount();
      }
    });

    it("gives an UNKNOWN row when the chips answer cannot be read", async () => {
      stubWithControls(quiet(), [], { logFindings: { enabled: true, shadow: false, chips: [{ device_id: "d1" }], truncated: false } });
      render(<SessionContext.Provider value={as(["Devices", "PacketAnalysis"], ["operations", "inventory"])}><OverviewScreen /></SessionContext.Provider>);
      const r = (await screen.findByText("The log findings could not be read")).closest("[data-attention]") as HTMLElement;
      expect(r.getAttribute("data-attention")).toBe("unknown-logfindings");
      expect(within(r).getByText("UNKNOWN")).toBeInTheDocument();
      expect(screen.queryByTestId("attention-empty")).toBeNull();
    });

    it("reads nothing for a session that lacks Operations or Inventory", async () => {
      stubWithControls(overview({ estate: ESTATE } as Partial<OverviewView>), [], { logFindings: logChips([chip("d1", "FINDINGS", "CRITICAL")]) });
      render(<SessionContext.Provider value={as(["Admin"], ["recovery", "inventory"])}><OverviewScreen /></SessionContext.Provider>);
      await screen.findByText("1 backup target has no stored backup");
      expect(urls().some((u) => u.includes("/log-findings/"))).toBe(false);
      expect(document.querySelector('[data-attention="log-findings-open"]')).toBeNull();
    });
  });

  describe("log detection pipeline row (design note rule 21)", () => {
    const clean = { ...ESTATE, devices: ESTATE.devices.map((x) => ({ ...x, critical_fail: 0, no_archive: false, last_read_at: NOW })) };
    const quiet = () => overview({ estate: clean, exceptions: { ...overview().exceptions, failed_jobs: { total: 0, rows: [], reasons: [] } } } as Partial<OverviewView>);
    const as = (permissions: readonly string[], entitledModules?: string[], canReadAdministration = false): SessionInfo =>
      ({ displayName: "TEST-USER-01", roleTokens: [], permissions, entitledModules, canReadAdministration, onSignOut: () => {} });
    const urls = () => (fetch as unknown as ReturnType<typeof vi.fn>).mock.calls.map(([u]) => String(u));
    const SENTENCE = "2 log chunks could not be read, so their device-days are not evaluated (statuses: LINE_TOO_LONG 2)";

    it("shows one Review row for refused chunks, linking to the Administration panel for an administrator, with one request", async () => {
      stubWithControls(quiet(), [], { logPipeline: logPipeline({ LINE_TOO_LONG: 2 }) });
      render(<SessionContext.Provider value={as(["Admin"], ["operations"], true)}><OverviewScreen /></SessionContext.Provider>);
      const r = (await screen.findByText(SENTENCE)).closest("[data-attention]") as HTMLElement;
      expect(r.getAttribute("data-attention")).toBe("log-pipeline-blind");
      expect(within(r).getByText("Review")).toBeInTheDocument();
      expect(within(r).getByRole("link", { name: /Open Log detection pipeline/ })).toHaveAttribute("href", "?screen=administration&tab=platform&section=log-detection-pipeline");
      expect(urls().filter((u) => u.startsWith("/api/v2/log-findings/pipeline"))).toHaveLength(1);
    });

    it("links a session that is not an administrator to the Devices list", async () => {
      stubWithControls(quiet(), [], { logPipeline: logPipeline({ LINE_TOO_LONG: 2 }) });
      render(<SessionContext.Provider value={as(["Devices"], ["operations", "inventory"])}><OverviewScreen /></SessionContext.Provider>);
      const r = (await screen.findByText(SENTENCE)).closest("[data-attention]") as HTMLElement;
      expect(within(r).getByRole("link", { name: /Open Devices/ })).toHaveAttribute("href", "?screen=inventory");
    });

    it("gives no row while detection is off or nothing is wrong, and an UNKNOWN row when the answer cannot be read", async () => {
      stubWithControls(quiet(), [], { logPipeline: LOG_PIPELINE_OFF });
      const first = render(<SessionContext.Provider value={as(["Admin"], ["operations"], true)}><OverviewScreen /></SessionContext.Provider>);
      await screen.findByTestId("attention-empty");
      expect(document.querySelector('[data-attention="log-pipeline-blind"]')).toBeNull();
      expect(screen.getByTestId("attention-source-notes").textContent).toContain("log detection is off");
      first.unmount();
      stubWithControls(quiet(), [], { logPipeline: { state: "UNKNOWN", enabled: null, shadow: null, chunks: null } });
      render(<SessionContext.Provider value={as(["Admin"], ["operations"], true)}><OverviewScreen /></SessionContext.Provider>);
      const r = (await screen.findByText("The log detection indexer state could not be read")).closest("[data-attention]") as HTMLElement;
      expect(r.getAttribute("data-attention")).toBe("unknown-logpipeline");
      expect(within(r).getByText("UNKNOWN")).toBeInTheDocument();
    });

    it("reads nothing for a session that lacks Operations, or has neither Administration nor Inventory", async () => {
      for (const session of [as(["Admin"], ["recovery", "inventory"], true), as(["Operations"], ["operations"], false)]) {
        stubWithControls(overview({ estate: ESTATE } as Partial<OverviewView>), [], { logPipeline: logPipeline({ LINE_TOO_LONG: 2 }) });
        const { unmount } = render(<SessionContext.Provider value={session}><OverviewScreen /></SessionContext.Provider>);
        await waitFor(() => expect(screen.queryByTestId("attention-list") ?? screen.queryByTestId("attention-empty")).not.toBeNull());
        expect(urls().some((u) => u.includes("/log-findings/pipeline"))).toBe(false);
        expect(document.querySelector('[data-attention="log-pipeline-blind"]')).toBeNull();
        unmount();
      }
    });
  });

  describe("script runs row (design note rule 22)", () => {
    const clean = { ...ESTATE, devices: ESTATE.devices.map((x) => ({ ...x, critical_fail: 0, no_archive: false, last_read_at: NOW })) };
    const quiet = () => overview({ estate: clean, exceptions: { ...overview().exceptions, failed_jobs: { total: 0, rows: [], reasons: [] } } } as Partial<OverviewView>);
    const as = (permissions: readonly string[], entitledModules?: string[]): SessionInfo =>
      ({ displayName: "TEST-USER-01", roleTokens: [], permissions, entitledModules, canReadAdministration: false, onSignOut: () => {} });
    const urls = () => (fetch as unknown as ReturnType<typeof vi.fn>).mock.calls.map(([u]) => String(u));
    const failing = scriptList([
      { script_id: "s1", name: "SCRIPT-ALPHA", enabled: true, schedule: "0 2 * * *", last_run_outcome: "FAILURE", last_run_at: "2026-12-08T02:00:00Z" },
      { script_id: "s2", name: "SCRIPT-BRAVO", enabled: true, schedule: null, last_run_outcome: "TIMED_OUT", last_run_at: "2026-12-09T01:00:00Z" },
    ]);

    it("shows one Review row for failed runs, linking to Script execution, with one request", async () => {
      stubWithControls(quiet(), [], { scripts: failing });
      render(<SessionContext.Provider value={as(["Operations"], ["operations"])}><OverviewScreen /></SessionContext.Provider>);
      const r = (await screen.findByText("2 enabled scripts failed their latest run")).closest("[data-attention]") as HTMLElement;
      expect(r.getAttribute("data-attention")).toBe("script-runs");
      expect(within(r).getByText("Review")).toBeInTheDocument();
      expect(r.textContent).toContain("SCRIPT-BRAVO (TIMED_OUT), SCRIPT-ALPHA (FAILURE)");
      expect(within(r).getByRole("link", { name: /Open Script execution/ })).toHaveAttribute("href", "?screen=operations&tab=script-execution");
      expect(urls().filter((u) => u.startsWith("/api/v2/scripts"))).toHaveLength(1);
    });

    it("gives no row when every enabled script succeeded, and an UNKNOWN row when the answer cannot be read", async () => {
      stubWithControls(quiet(), []);
      const first = render(<SessionContext.Provider value={as(["Operations"], ["operations"])}><OverviewScreen /></SessionContext.Provider>);
      await screen.findByTestId("attention-empty");
      expect(document.querySelector('[data-attention="script-runs"]')).toBeNull();
      first.unmount();
      stubWithControls(quiet(), [], { scripts: { runner_available: true } });
      render(<SessionContext.Provider value={as(["Operations"], ["operations"])}><OverviewScreen /></SessionContext.Provider>);
      const r = (await screen.findByText("The script run state could not be read")).closest("[data-attention]") as HTMLElement;
      expect(r.getAttribute("data-attention")).toBe("unknown-scriptruns");
      expect(within(r).getByText("UNKNOWN")).toBeInTheDocument();
    });

    it("shows one Review row for a dead event feed, linking to Event trigger, with one request", async () => {
      stubWithControls(quiet(), [], { eventFeed: EVENT_FEED_DEAD });
      render(<SessionContext.Provider value={as(["Operations"], ["operations"])}><OverviewScreen /></SessionContext.Provider>);
      const r = (await screen.findByText(/^Event feed: the receiver is not listening \(BIND_FAILED\); 1 of 2 enrolled event sources not delivering/)).closest("[data-attention]") as HTMLElement;
      expect(r.getAttribute("data-attention")).toBe("event-feed-dead");
      expect(within(r).getByText("Review")).toBeInTheDocument();
      expect(r.textContent).toContain("Policy collection continues on its schedule (6-hourly policy, daily configuration)");
      expect(r.textContent).not.toContain("SRC-");
      expect(within(r).getByRole("link", { name: /Open Event trigger/ })).toHaveAttribute("href", "?screen=operations&tab=event-trigger");
      expect(urls().filter((u) => u.startsWith("/api/v2/event-trigger/status"))).toHaveLength(1);
    });

    it("gives no event feed row for an unused feed, and an UNKNOWN row when the answer cannot be read", async () => {
      stubWithControls(quiet(), []);
      const first = render(<SessionContext.Provider value={as(["Operations"], ["operations"])}><OverviewScreen /></SessionContext.Provider>);
      await screen.findByTestId("attention-empty");
      expect(document.querySelector('[data-attention="event-feed-dead"]')).toBeNull();
      first.unmount();
      stubWithControls(quiet(), [], { eventFeed: { sources: [] } });
      render(<SessionContext.Provider value={as(["Operations"], ["operations"])}><OverviewScreen /></SessionContext.Provider>);
      const r = (await screen.findByText("The event feed state could not be read")).closest("[data-attention]") as HTMLElement;
      expect(r.getAttribute("data-attention")).toBe("unknown-eventfeed");
      expect(within(r).getByText("UNKNOWN")).toBeInTheDocument();
    });

    it("reads no event trigger status for a session without the Operations module", async () => {
      stubWithControls(overview({ estate: ESTATE } as Partial<OverviewView>), [], { eventFeed: EVENT_FEED_DEAD });
      render(<SessionContext.Provider value={as(["Admin"], ["recovery", "inventory"])}><OverviewScreen /></SessionContext.Provider>);
      await waitFor(() => expect(screen.queryByTestId("attention-list") ?? screen.queryByTestId("attention-empty")).not.toBeNull());
      expect(urls().some((u) => u.startsWith("/api/v2/event-trigger/status"))).toBe(false);
      expect(document.querySelector('[data-attention="event-feed-dead"]')).toBeNull();
    });

    it("reads nothing for a session without the Operations module", async () => {
      stubWithControls(overview({ estate: ESTATE } as Partial<OverviewView>), [], { scripts: failing });
      render(<SessionContext.Provider value={as(["Admin"], ["recovery", "inventory"])}><OverviewScreen /></SessionContext.Provider>);
      await waitFor(() => expect(screen.queryByTestId("attention-list") ?? screen.queryByTestId("attention-empty")).not.toBeNull());
      expect(urls().some((u) => u.startsWith("/api/v2/scripts"))).toBe(false);
      expect(document.querySelector('[data-attention="script-runs"]')).toBeNull();
    });
  });

  describe("Home cross-module attention filtering by entitled_modules (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md §3.1)", () => {
    it("renders the Home heading, tags attention items with their owning module, and omits unentitled module reads and links", async () => {
      stubWithControls(overview({ estate: ESTATE } as Partial<OverviewView>));
      const recoveryOnly: SessionInfo = {
        displayName: "TEST-USER-02",
        roleTokens: [],
        permissions: ["Operations", "Admin"],
        entitledModules: ["recovery"],
        canReadReports: true,
        canViewEngineeringSurfaces: false,
        onSignOut: () => {},
      };
      render(<SessionContext.Provider value={recoveryOnly}><OverviewScreen /></SessionContext.Provider>);
      expect(await screen.findByRole("heading", { name: "Home" })).toBeInTheDocument();
      const list = await screen.findByTestId("attention-list");
      const backupRow = (await within(list).findByText("1 backup target has no stored backup")).closest("[data-attention]") as HTMLElement;
      expect(backupRow.querySelector("[data-attention-module]")?.getAttribute("data-attention-module")).toBe("recovery");
      expect(within(backupRow).getByText("Recovery")).toBeInTheDocument();

      // Unentitled modules (inventory, operations, policy) are filtered out of attention rows and never fetched
      const shownKeys = [...list.querySelectorAll("[data-attention]")].map((el) => el.getAttribute("data-attention"));
      expect(shownKeys).toEqual(["backup-missing"]);
      const calledUrls = (fetch as unknown as ReturnType<typeof vi.fn>).mock.calls.map(([u]) => String(u));
      expect(calledUrls.some((u) => u.includes("/cp-failover/"))).toBe(false);
      expect(calledUrls.some((u) => u.includes("/api/v2/lifecycle"))).toBe(false);
      expect(calledUrls.some((u) => u.includes("/api/v2/changes/feed"))).toBe(false);
      expect(calledUrls.some((u) => u.includes("/api/v2/zone-matrix/"))).toBe(false);
      expect(calledUrls.some((u) => u.includes("/compliance/controls"))).toBe(false);

      // Fleet summary only links to entitled modules
      const fleet = screen.getByTestId("fleet-summary");
      expect(fleet.querySelector('[data-fact="backups"]')?.tagName).toBe("A");
      expect(fleet.querySelector('[data-fact="devices"]')?.tagName).not.toBe("A");
      expect(fleet.querySelector('[data-fact="ha"]')?.tagName).not.toBe("A");
      expect(screen.queryByTestId("framework-bars")).toBeNull();
    });
  });
});
