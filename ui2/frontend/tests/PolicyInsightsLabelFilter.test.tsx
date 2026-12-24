import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { ThemeProvider } from "@mui/material/styles";
import { afterEach, describe, expect, it, vi } from "vitest";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyHygieneFleet } from "../src/product-modules/policy/PolicyHygieneFleet";
import { PolicyRiskyRules } from "../src/product-modules/policy/PolicyRiskyRules";
import { insightsLink } from "../src/product-modules/policy/policyInsightsDeepLink";
import { buildHygieneFleetCsv } from "../src/product-modules/policy/policyHygieneFleetCsv";
import { LABEL_RULE_WORDS } from "../src/product-modules/policy/InsightsLabelFilter";
import { getPolicyHygieneSummary, getPolicyInsightFleet } from "../src/modules/policy/api";
import { labelFilterWords } from "../src/shared-domain/labelModel";
import type { ContainerSummary } from "../src/product-modules/policy/PolicyScreen";

const DMZ = "20000000-0000-0000-0000-000000000001";
const groups = [{ id: "g-purpose", name: "Purpose", labels: [{ id: DMZ, name: "DMZ" }, { id: "l-db", name: "DB" }] },
  { id: "g-env", name: "Environment", labels: [{ id: "l-prod", name: "Production" }] }];
const approved = { groups, devices: {}, policies: { p1: [DMZ] } };

const rows: ContainerSummary[] = ["1", "2"].map(n => ({
  containerId: `c${n}`, sourceId: "s1", containerName: `DOM-TANGO-0${n}`, sourceName: "MGR-BRAVO-01", vendor: "PAN",
  policyIds: [`p${n}`], gateways: [], collectedAt: "2026-12-01T09:00:00Z",
}) as unknown as ContainerSummary);

const summaryOf = (ids: string[], filtered: boolean) => ({
  containers: ids.map(n => ({ containerId: `c${n}`, sourceId: "s1", containerName: `DOM-TANGO-0${n}`, sourceName: "MGR-BRAVO-01", vendor: "PAN", state: "PENDING" })),
  totals: {}, rules: 0, pending: 0, days: 180,
  ...(filtered ? { labelFilter: { values: [DMZ], policyIds: ids.map(n => `p${n}`) } } : {}),
});

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });

/** Every request by its path and query; `answer` decides the body of the policy reads. */
function stub(answer: (url: URL) => Response) {
  const urls: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const url = new URL(String(input), "http://localhost");
    urls.push(url.pathname + url.search);
    return url.pathname === "/api/v2/labels/assignments" ? json(approved) : answer(url);
  }));
  return urls;
}

const fleetAnswer = (filtered: boolean) => ({
  insightFleetNote: "n", findingQueue: "expired", page: 0, pageSize: 50, total: 0, listed: 0, moreCount: 0, packages: [], notCovered: [],
  ...(filtered ? { labelFilter: { values: [DMZ] } } : {}),
});

const mountFleet = () => render(<ThemeProvider theme={m3Theme}><PolicyHygieneFleet rows={rows} now={new Date("2026-12-01T12:00:00Z")} /></ThemeProvider>);
const at = (search: string) => window.history.replaceState(null, "", `/${search}`);

afterEach(() => { cleanup(); vi.unstubAllGlobals(); at(""); });

describe("Insights label filter", () => {
  it("leaves every request as it was when no label is chosen, and counts the policies without an approved one", async () => {
    at("");
    const urls = stub(url => json(url.pathname.endsWith("insight-fleet") ? fleetAnswer(false) : summaryOf(["1", "2"], false)));
    mountFleet();
    expect((await screen.findByTestId("label-filter-counts")).textContent).toContain("1 of 2 policies not labelled");
    expect(screen.getByText(LABEL_RULE_WORDS, { exact: false })).toBeTruthy();
    expect(screen.getByRole("link", { name: "Label policies" }).getAttribute("href")).toBe("/m/inventory/labels");
    await waitFor(() => expect(urls).toContain("/api/v2/policy/hygiene-summary"));
    expect(urls).toContain("/api/v2/policy/insight-fleet?queue=expired&page=0&pageSize=50");
    expect(urls.some(url => url.includes("labels="))).toBe(false);
  });

  it("takes the filter from the address, asks the server with it and counts only the matched containers", async () => {
    at(`?labels=${DMZ}`);
    const urls = stub(url => json(url.pathname.endsWith("insight-fleet") ? fleetAnswer(true) : summaryOf(["1"], true)));
    mountFleet();
    const card = await screen.findByText("1 package stored");
    expect(card).toBeTruthy();
    expect(urls).toContain(`/api/v2/policy/hygiene-summary?labels=${DMZ}`);
    expect(urls).toContain(`/api/v2/policy/insight-fleet?queue=expired&page=0&pageSize=50&labels=${DMZ}`);
    expect(await screen.findByText("No Check Point or Palo Alto package carries the chosen labels.")).toBeTruthy();
    expect(insightsLink("p1", { queue: "expired" })).toBe(`?screen=policy&tab=insights&policy_id=p1&queue=expired&labels=${DMZ}`);
  });

  it("shows the server's refusal of a removed label and no numbers", async () => {
    at("?labels=20000000-0000-0000-0000-000000000009");
    stub(() => json({ error: "UNKNOWN_LABEL", message: "A chosen label does not exist or was removed." }, 400));
    mountFleet();
    expect((await screen.findAllByText("A chosen label does not exist or was removed.")).length).toBe(2);
    expect(screen.queryByText(/package stored|packages stored/)).toBeNull();
    fireEvent.click(screen.getByText("Clear labels"));
    await waitFor(() => expect(window.location.search).toBe(""));
  });

  it("never shows an answer that does not say it was filtered", async () => {
    at(`?labels=${DMZ}`);
    stub(url => json(url.pathname.endsWith("insight-fleet") ? fleetAnswer(false) : summaryOf(["1", "2"], false)));
    mountFleet();
    expect(await screen.findByText(/The summary for the chosen labels could not be read/)).toBeTruthy();
    expect(screen.queryByText(/packages stored/)).toBeNull();
  });

  it("says that a package outside the filter is not listed, with no counts", async () => {
    at(`?labels=${DMZ}`);
    const urls = stub(() => json({ vendor: "PAN", supported: true, labelFilter: { values: [DMZ], policyMatches: false } }));
    render(<PolicyRiskyRules policy="p2" days={90} openRule={() => {}} />);
    expect(await screen.findByText(/does not carry the chosen labels/)).toBeTruthy();
    expect(urls.some(url => url.startsWith("/api/v2/policy/policies/p2/risky-rules?") && url.endsWith(`&labels=${DMZ}`))).toBe(true);
    const section = screen.getByRole("region", { name: "Risky rules" });
    expect(within(section).queryByRole("tab")).toBeNull();
    expect(within(section).queryByRole("table")).toBeNull();
  });

  it("builds the same API paths without a filter and names a chosen filter in the hygiene file", async () => {
    const urls = stub(() => json({}));
    await getPolicyHygieneSummary("");
    await getPolicyInsightFleet("broad", 1, 50, "");
    expect(urls).toEqual(["/api/v2/policy/hygiene-summary", "/api/v2/policy/insight-fleet?queue=broad&page=1&pageSize=50"]);
    expect(labelFilterWords([DMZ, "l-db", "none.g-env"], groups)).toBe("Purpose: DMZ or DB; Environment: not labelled");
    const summary = { containers: [], totals: {}, rules: 0, pending: 0, days: 180 };
    const plain = buildHygieneFleetCsv(summary as never, "2026-12-01T12:00:00Z");
    expect(buildHygieneFleetCsv(summary as never, "2026-12-01T12:00:00Z", "Purpose: DMZ"))
      .toBe(`Label filter (approved labels): Purpose: DMZ\r\n${plain}`);
    expect(plain.startsWith("Container,")).toBe(true);
  });
});
