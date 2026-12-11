import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { SnapshotFreshnessChip, collectedLabel, snapshotFreshness, STALE_AFTER_HOURS, OLD_AFTER_DAYS } from "../src/product-modules/policy/PolicyRuleViewer";
import { PolicyHygieneFleet } from "../src/product-modules/policy/PolicyHygieneFleet";
import { PolicyContainerPrompt } from "../src/product-modules/policy/PolicyContainerPrompt";
import { PolicyScreen, snapshotDot, type ContainerSummary } from "../src/product-modules/policy/PolicyScreen";
import { DEFAULT_FRESHNESS_NOTE, DEFAULT_FRESHNESS_THRESHOLDS, SnapshotFreshnessContext, thresholdsFromAnswer, type FreshnessThresholds } from "../src/product-modules/policy/snapshotFreshnessSetting";
import { readFromAnswer } from "../src/product-modules/policy/policyScheduleSettingsRead";
import type { PolicyMetadata } from "../src/auth/adminApi";

/** The snapshot freshness setting (stale after N hours, old after N days) as every Policy screen follows it. Every date is relative to a fixed `now`; synthetic names only. */
const now = new Date("2026-12-09T12:00:00Z");
const hoursAgo = (hours: number) => new Date(now.getTime() - hours * 3_600_000).toISOString();
const at = (t: FreshnessThresholds) => ({ ...t });
const eight: FreshnessThresholds = { staleHours: 8, oldDays: 3 };
const SCHEDULE = "the scheduled refresh (every 6 h at 00, 06, 12 and 18 GMT+3; full collection daily at 00:00)";

describe("snapshotFreshness with explicit thresholds", () => {
  it("the shipped constants are the defaults", () => {
    expect(STALE_AFTER_HOURS).toBe(24);
    expect(OLD_AFTER_DAYS).toBe(7);
    expect(DEFAULT_FRESHNESS_THRESHOLDS).toEqual({ staleHours: 24, oldDays: 7 });
  });

  it("at the defaults the states change exactly at 24 h and 7 days (strictly older)", () => {
    expect(snapshotFreshness(hoursAgo(24), now).state).toBe("fresh");
    expect(snapshotFreshness(hoursAgo(24.01), now).state).toBe("stale");
    expect(snapshotFreshness(hoursAgo(168), now).state).toBe("stale");
    expect(snapshotFreshness(hoursAgo(168.01), now).state).toBe("old");
    expect(snapshotFreshness(hoursAgo(24), now, DEFAULT_FRESHNESS_THRESHOLDS)).toEqual(snapshotFreshness(hoursAgo(24), now));
  });

  it("at 8 hours and 3 days the states change exactly there", () => {
    expect(snapshotFreshness(hoursAgo(8), now, eight).state).toBe("fresh");
    expect(snapshotFreshness(hoursAgo(8.01), now, eight).state).toBe("stale");
    expect(snapshotFreshness(hoursAgo(10), now, eight).state).toBe("stale");   // stale at 8 h, fresh at the defaults
    expect(snapshotFreshness(hoursAgo(10), now).state).toBe("fresh");
    expect(snapshotFreshness(hoursAgo(72), now, eight).state).toBe("stale");
    expect(snapshotFreshness(hoursAgo(72.01), now, eight).state).toBe("old");
  });

  it("the reason sentences print the live numbers; at the defaults they are byte-identical to the shipped text", () => {
    expect(snapshotFreshness(hoursAgo(2), now).reason).toBe(`Collected within the last 24 h; ${SCHEDULE} keeps it current.`);
    expect(snapshotFreshness(hoursAgo(30), now).reason).toBe(`Snapshot is older than 24 h: ${SCHEDULE} has not updated it since. Everything shown describes the policy at collection time.`);
    expect(snapshotFreshness(hoursAgo(24 * 9), now).reason).toBe(`Snapshot is 9 days old: ${SCHEDULE} has not updated it. Rules, hit counts and hygiene describe the policy as it was then, not now.`);
    expect(snapshotFreshness(hoursAgo(2), now, { staleHours: 12, oldDays: 7 }).reason).toBe(`Collected within the last 12 h; ${SCHEDULE} keeps it current.`);
    expect(snapshotFreshness(hoursAgo(13), now, { staleHours: 12, oldDays: 7 }).reason).toContain("Snapshot is older than 12 h:");
    expect(snapshotFreshness(hoursAgo(24 * 4), now, eight).reason).toContain("Snapshot is 4 days old:");
    expect(snapshotFreshness(hoursAgo(30), now, { staleHours: 6, oldDays: 1 }).reason).toContain("Snapshot is 1 day old:");
  });

  it("the unknown state does not depend on the thresholds", () => {
    for (const t of [DEFAULT_FRESHNESS_THRESHOLDS, eight]) {
      for (const stamp of [undefined, null, "", "not a date"]) {
        expect(snapshotFreshness(stamp, now, t)).toEqual({ state: "unknown", label: "Collection time unknown", ageHours: null,
          reason: "The stored snapshot carries no collection time, so its age cannot be judged." });
      }
    }
  });

  it("a future collection time is fresh, never negative", () => {
    expect(snapshotFreshness(hoursAgo(-5), now, eight)).toMatchObject({ state: "fresh", ageHours: 0 });
  });
});

describe("the freshness chip", () => {
  const mountChip = (stamp: string, thresholds?: FreshnessThresholds) => render(<ThemeProvider theme={m3Theme}>{thresholds
    ? <SnapshotFreshnessContext.Provider value={{ thresholds, loaded: true, isDefault: false }}><SnapshotFreshnessChip at={stamp} now={now} /></SnapshotFreshnessContext.Provider>
    : <SnapshotFreshnessChip at={stamp} now={now} />}</ThemeProvider>);

  it("with no provider the chip text and tooltip are exactly what shipped: 30 h old is stale, 20 h old is fresh", () => {
    const stale = mountChip(hoursAgo(30));
    expect(document.querySelector("[data-freshness]")).toHaveAttribute("data-freshness", "stale");
    expect(screen.getByText(collectedLabel(hoursAgo(30), now))).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent(`Snapshot is older than 24 h: ${SCHEDULE} has not updated it since. Everything shown describes the policy at collection time.`);
    stale.unmount();
    mountChip(hoursAgo(20));
    expect(document.querySelector("[data-freshness]")).toHaveAttribute("data-freshness", "fresh");
    expect(screen.queryByRole("status")).toBeNull();
  });

  it("with the setting at 8 h a 10 h old snapshot is stale and the sentence says 8 h", () => {
    mountChip(hoursAgo(10), eight);
    expect(document.querySelector("[data-freshness]")).toHaveAttribute("data-freshness", "stale");
    expect(screen.getByRole("status")).toHaveTextContent("Snapshot is older than 8 h:");
    expect(screen.getByRole("status")).not.toHaveTextContent("24 h");
  });
});

describe("the snapshot dot and the fleet count", () => {
  it("the dot words follow the thresholds, and are unchanged at the defaults", () => {
    expect(snapshotDot(hoursAgo(30), now)).toMatchObject({ state: "stale", label: "Stored snapshot · older than a day" });
    expect(snapshotDot(hoursAgo(24 * 9), now)).toMatchObject({ state: "old", label: "Stored snapshot · older than a week" });
    expect(snapshotDot(hoursAgo(10), now, eight)).toMatchObject({ state: "stale", label: "Stored snapshot · older than 8 h" });
    expect(snapshotDot(hoursAgo(24 * 4), now, eight)).toMatchObject({ state: "old", label: "Stored snapshot · older than 3 days" });
  });

  // Two containers: collected 10 h and 30 h before `now`.
  const rows = [
    { key: "s1:c1", sourceId: "s1", sourceName: "MGR-BRAVO-01", vendor: "PAN", containerId: "c1", containerName: "DOM-TANGO-01", collectedAt: hoursAgo(10), policyIds: ["p1"], gateways: ["FW-TANGO-04"] },
    { key: "s1:c2", sourceId: "s1", sourceName: "MGR-BRAVO-01", vendor: "PAN", containerId: "c2", containerName: "DOM-TANGO-02", collectedAt: hoursAgo(30), policyIds: ["p2"], gateways: ["FW-TANGO-05"] },
  ] as unknown as ContainerSummary[];
  const mountFleet = (thresholds?: FreshnessThresholds) => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ containers: [], totals: { shadowed: 0, conflict: 0, disabled: 0, unused: 0, expired: 0, broad: 0, unknown: 0 }, rules: 0, pending: 0, days: 90 }), { status: 200 })));
    const fleet = <PolicyHygieneFleet rows={rows} now={now} />;
    return render(<ThemeProvider theme={m3Theme}>{thresholds
      ? <SnapshotFreshnessContext.Provider value={{ thresholds, loaded: true, isDefault: false }}>{fleet}</SnapshotFreshnessContext.Provider> : fleet}</ThemeProvider>);
  };
  const card = () => screen.getByText("Stale snapshots").closest("div")!.parentElement!;

  it("counts one stale container at 24 h and says 'older than 24 h'", async () => {
    mountFleet();
    await screen.findByText("Stale snapshots");
    expect(card()).toHaveTextContent("1");
    expect(card()).toHaveTextContent("of 2 containers older than 24 h");
  });

  it("counts both at 8 h and says 'older than 8 h'", async () => {
    mountFleet(eight);
    await screen.findByText("Stale snapshots");
    expect(card()).toHaveTextContent("2");
    expect(card()).toHaveTextContent("of 2 containers older than 8 h");
    expect(card()).not.toHaveTextContent("24 h");
  });

  it("the container prompt colours the Last collected cell by the thresholds", () => {
    const prompt = (t?: FreshnessThresholds) => <ThemeProvider theme={m3Theme}>{t
      ? <SnapshotFreshnessContext.Provider value={{ thresholds: t, loaded: true, isDefault: false }}><PolicyContainerPrompt tab="Hygiene" now={now} open={vi.fn()} rows={rows} /></SnapshotFreshnessContext.Provider>
      : <PolicyContainerPrompt tab="Hygiene" now={now} open={vi.fn()} rows={rows} />}</ThemeProvider>;
    const first = render(prompt());
    expect([...document.querySelectorAll("[data-freshness]")].map(cell => cell.getAttribute("data-freshness"))).toEqual(["fresh", "stale"]);
    first.unmount();
    render(prompt(eight));
    expect([...document.querySelectorAll("[data-freshness]")].map(cell => cell.getAttribute("data-freshness"))).toEqual(["stale", "stale"]);
  });
});

describe("reading the answer", () => {
  const answer = { unused_days: 90, snapshot_stale_hours: 12, snapshot_old_days: 5 };
  it("takes a plausible pair", () => {
    expect(thresholdsFromAnswer(answer)).toEqual({ staleHours: 12, oldDays: 5 });
    expect(readFromAnswer(answer).freshness).toEqual({ thresholds: { staleHours: 12, oldDays: 5 }, loaded: true, isDefault: false });
  });
  it.each([
    ["missing keys", { unused_days: 90 }],
    ["a flagged default", { ...answer, snapshot_freshness_is_default: true }],
    ["hours out of range", { ...answer, snapshot_stale_hours: 169 }],
    ["days out of range", { ...answer, snapshot_old_days: 0 }],
    ["a fraction", { ...answer, snapshot_stale_hours: 7.5 }],
    ["old not longer than stale", { ...answer, snapshot_stale_hours: 48, snapshot_old_days: 2 }],
    ["a string", { ...answer, snapshot_stale_hours: "12" }],
  ])("falls back to 24 h / 7 d, flagged, for %s", (_name, body) => {
    expect(readFromAnswer(body as never).freshness).toEqual({ thresholds: at(DEFAULT_FRESHNESS_THRESHOLDS), loaded: true, isDefault: true });
  });
  it("the two settings fall back independently", () => {
    expect(readFromAnswer({ ...answer, unused_days_is_default: true }).unused.isDefault).toBe(true);
    expect(readFromAnswer({ ...answer, unused_days_is_default: true }).freshness.isDefault).toBe(false);
    expect(readFromAnswer({ unused_days: 200 }).unused).toEqual({ days: 200, loaded: true, isDefault: false });
  });
});

describe("the Policy screen reads the setting once and follows it", () => {
  const metadata: PolicyMetadata = { id: "policy-CP", name: "POL-CP-01", sourceId: "source-CP", sourceName: "FW-TANGO-04", vendor: "CP", containerId: "container-CP",
    containerName: "DOM-TANGO-01", collectedAt: new Date(Date.now() - 10 * 3_600_000).toISOString(), artefactRef: "artifact-CP", ruleCount: 1, targets: [] };
  const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "X-Nexus-Masked": "true" } });
  const view = (stale: number, old: number) => ({ expiring_horizon_days: 14, default_days: 14, min_days: 1, max_days: 90, unused_days: 90, unused_default_days: 90, unused_min_days: 1, unused_max_days: 3650,
    snapshot_stale_hours: stale, snapshot_stale_default_hours: 24, snapshot_stale_min_hours: 1, snapshot_stale_max_hours: 168,
    snapshot_old_days: old, snapshot_old_default_days: 7, snapshot_old_min_days: 1, snapshot_old_max_days: 90, updated_at: null, can_write: false });
  function mockScreen(settings: { stale: number; old: number } | "fail") {
    const fetch = vi.fn(async (input: string) => {
      if (input === "/api/v2/policy/schedule-settings") return settings === "fail" ? json({ message: "unavailable" }, 500) : json(view(settings.stale, settings.old));
      if (input === "/api/v2/policy/devices") return json({ policies: [metadata], devices: [] });
      if (input === "/api/v2/policy/sources") return json({ sources: [{ sourceId: metadata.sourceId, sourceName: metadata.sourceName, vendor: metadata.vendor }], canCollect: false });
      if (input.startsWith("/api/v2/policy/tree")) return json({ sources: [{ sourceId: metadata.sourceId, sourceName: metadata.sourceName, vendor: metadata.vendor }] });
      return json({});
    });
    vi.stubGlobal("fetch", fetch);
    return fetch;
  }
  const mountScreen = () => render(<ThemeProvider theme={m3Theme}><PolicyScreen /></ThemeProvider>);
  const settingReads = (fetch: ReturnType<typeof vi.fn>) => fetch.mock.calls.filter(([url]) => String(url) === "/api/v2/policy/schedule-settings").length;
  afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); window.history.replaceState(null, "", "/"); });

  it("one request per mount, no note when it is readable", async () => {
    const fetch = mockScreen({ stale: 8, old: 3 });
    mountScreen();
    await waitFor(() => expect(settingReads(fetch)).toBe(1));
    await new Promise(resolve => setTimeout(resolve, 30));
    expect(settingReads(fetch)).toBe(1);
    expect(screen.queryByTestId("freshness-default-note")).toBeNull();
  });

  it("an unreadable setting uses 24 h / 7 d and says so once", async () => {
    const fetch = mockScreen("fail");
    mountScreen();
    await waitFor(() => expect(settingReads(fetch)).toBe(1));
    const note = await screen.findByTestId("freshness-default-note");
    expect(note).toHaveTextContent(DEFAULT_FRESHNESS_NOTE);
    expect(DEFAULT_FRESHNESS_NOTE).toMatch(/^Default freshness thresholds in use/);
    expect(screen.getAllByTestId("freshness-default-note")).toHaveLength(1);
    fireEvent.click(screen.getByRole("button", { name: "Refresh snapshots" }));
    await new Promise(resolve => setTimeout(resolve, 30));
    expect(screen.getAllByTestId("freshness-default-note")).toHaveLength(1);
  });
});
