import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { resetSharedApiCache } from "../src/auth/apiClient";
import { PolicyInsightsTab } from "../src/product-modules/policy/PolicyInsightsTab";
import { DEFAULT_THRESHOLD_NOTE, UnusedDaysContext, type UnusedDaysSetting } from "../src/product-modules/policy/unusedDaysSetting";
import type { PolicyInsightsPage } from "../src/auth/adminApi";

/**
 * Policy Insights S3 (PO D3, 2026-12-09): the Unused queue and All insights start from the installation "unused for N days"
 * setting (the Policy screen provides it), a pill or a typed number overrides it for one view, and the tab says which it is.
 * The settings context is provided explicitly; nothing here reads the clock. Synthetic names only.
 */
const SNAPSHOT_AT = "2026-12-07T10:00:00Z";
const emptyPage = (days: number): PolicyInsightsPage => ({
  vendor: "CP", supported: true, insights: [],
  counts: { rules: 12, decided: 12, upToWithLogs: 12, logResolvable: 0, collectionResolvable: 0, notResolvable: 0, notReadable: 0, waiting: 0, notDecidable: [], waitingRules: [],
    hitsCollected: 12, hitsMissing: 0, disabledRules: 0, outsideSecurityRules: 0 },
  total: 0, page: 0, pageSize: 200, days, complete: true, collectedAt: SNAPSHOT_AT,
  byType: {}, byGrade: { PROVEN: 0, SUPPORTED: 0, INDICATED: 0, NOT_ESTABLISHED: 0, NOT_EVALUABLE: 0 },
  unionCover: { evaluated: 12, covered: 0, notProven: 0, notEvaluable: [] },
  partialShadow: { evaluated: 12, partial: 0, differentAction: 0, notProven: 0, notEvaluable: [] },
  merge: { evaluated: 12, candidates: 0, alreadyShadowed: 0, differsInSeveralCells: 0, differentEffect: 0, differentInstallOn: 0, anchorBlocked: 0, notProven: 0, notEvaluable: [] },
  safeReorder: { evaluated: 12, safe: 0, safeInspectionChanges: 0, unsafeDifferentEffect: 0, anchorBlocked: 0, crossesSection: 0, notProven: 0, notEvaluable: [] },
  notEvaluable: [],
});

function stubFetch() {
  const fetchMock = vi.fn(async (rawUrl: string) => {
    const u = new URL(String(rawUrl), "http://localhost");
    if (u.pathname === "/session/status") return new Response(JSON.stringify({ csrf_token: "csrf-synth-s3" }), { status: 200 });
    return new Response(JSON.stringify(emptyPage(Number(u.searchParams.get("days") ?? 0))), { status: 200 });
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}
const insightUrls = (fetchMock: ReturnType<typeof stubFetch>) => fetchMock.mock.calls.map(c => String(c[0])).filter(url => url.includes("/insights?"));
const tree = (setting: UnusedDaysSetting) => <ThemeProvider theme={m3Theme}><UnusedDaysContext.Provider value={setting}>
  <PolicyInsightsTab policy="pol-1" policyName="PKG-ALPHA-01" openRule={vi.fn()} /></UnusedDaysContext.Provider></ThemeProvider>;
const pills = () => screen.getByRole("group", { name: "Unused threshold pills" });
const pill = (key: string) => pills().querySelector<HTMLElement>(`[data-unused-pill="${key}"]`);
const source = () => document.querySelector("[data-unused-source]");

afterEach(() => {
  cleanup();
  resetSharedApiCache();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  window.localStorage.clear();
});

describe("Policy Insights S3: the Unused number starts from the installation setting", () => {
  it("setting 120: the first fetch asks for 120, a fourth chip '120 d' is selected and the line names the setting", async () => {
    const fetchMock = stubFetch();
    render(tree({ days: 120, loaded: true, isDefault: false }));
    await waitFor(() => expect(insightUrls(fetchMock).length).toBeGreaterThan(0));
    expect(insightUrls(fetchMock).every(url => url.includes("days=120"))).toBe(true);
    expect(pill("current")).toHaveTextContent("120 d");
    expect(pill("current")).toHaveAttribute("aria-pressed", "true");
    for (const preset of ["90", "180", "365"]) expect(pill(preset)).toHaveAttribute("aria-pressed", "false");
    expect(source()).toHaveTextContent("Installation setting: 120 days");
    expect(document.querySelector("[data-unused-reset]")).toBeNull();
  });

  it("setting 180: the 180 pill is selected and there is no extra chip", async () => {
    const fetchMock = stubFetch();
    render(tree({ days: 180, loaded: true, isDefault: false }));
    await waitFor(() => expect(insightUrls(fetchMock).length).toBeGreaterThan(0));
    expect(insightUrls(fetchMock).every(url => url.includes("days=180"))).toBe(true);
    expect(pill("180")).toHaveAttribute("aria-pressed", "true");
    expect(pill("current")).toBeNull();
    expect(source()).toHaveTextContent("Installation setting: 180 days");
  });

  it("a pill overrides one view, the line shows both numbers and 'Use the installation setting' returns to the setting", async () => {
    const fetchMock = stubFetch();
    render(tree({ days: 120, loaded: true, isDefault: false }));
    await waitFor(() => expect(insightUrls(fetchMock).length).toBeGreaterThan(0));
    fireEvent.click(pill("90")!);
    await waitFor(() => expect(insightUrls(fetchMock).some(url => url.includes("days=90"))).toBe(true));
    expect(pill("90")).toHaveAttribute("aria-pressed", "true");
    expect(pill("current")).toBeNull();
    expect(source()).toHaveTextContent("This view: 90 days (installation setting: 120 days)");
    const before = insightUrls(fetchMock).length;
    fireEvent.click(screen.getByRole("button", { name: "Use the installation setting" }));
    await waitFor(() => expect(insightUrls(fetchMock).length).toBeGreaterThan(before));
    expect(insightUrls(fetchMock).at(-1)).toContain("days=120");
    expect(pill("current")).toHaveAttribute("aria-pressed", "true");
    expect(source()).toHaveTextContent("Installation setting: 120 days");
    expect(screen.queryByRole("button", { name: "Use the installation setting" })).toBeNull();
  });

  it("the Unused queue shows the same chip and line", async () => {
    const fetchMock = stubFetch();
    render(tree({ days: 120, loaded: true, isDefault: false }));
    await waitFor(() => expect(insightUrls(fetchMock).length).toBeGreaterThan(0));
    fireEvent.click(await screen.findByRole("region", { name: "Action queues" }).then(r => r.querySelector<HTMLElement>('[data-queue-card="unused"]')!));
    expect(pill("current")).toHaveAttribute("aria-pressed", "true");
    expect(source()).toHaveTextContent("Installation setting: 120 days");
  });

  it("while the setting is not read yet nothing is fetched, then the first fetch uses the stored number", async () => {
    const fetchMock = stubFetch();
    const view = render(tree({ days: 180, loaded: false, isDefault: false }));
    await new Promise(resolve => setTimeout(resolve, 20));
    expect(insightUrls(fetchMock)).toHaveLength(0);
    view.rerender(tree({ days: 120, loaded: true, isDefault: false }));
    await waitFor(() => expect(insightUrls(fetchMock).length).toBeGreaterThan(0));
    expect(insightUrls(fetchMock).every(url => url.includes("days=120"))).toBe(true);
  });

  it("an unreadable setting uses the 180-day fallback and says 'default threshold in use'", async () => {
    const fetchMock = stubFetch();
    render(tree({ days: 180, loaded: true, isDefault: true }));
    await waitFor(() => expect(insightUrls(fetchMock).length).toBeGreaterThan(0));
    expect(insightUrls(fetchMock).every(url => url.includes("days=180"))).toBe(true);
    expect(source()).toHaveTextContent(DEFAULT_THRESHOLD_NOTE);
    expect(pill("180")).toHaveAttribute("aria-pressed", "true");
  });
});
