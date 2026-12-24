import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { ThemeProvider } from "@mui/material/styles";
import { afterEach, describe, expect, it, vi } from "vitest";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyObjectSearch } from "../src/product-modules/policy/PolicyObjectSearch";
import { ReportsScreen } from "../src/app-shell/reports/ReportsScreen";
import type { ContainerSummary } from "../src/product-modules/policy/PolicyScreen";

// Synthetic names only.
const DMZ = "20000000-0000-0000-0000-000000000001";
const approved = { groups: [{ id: "g-purpose", name: "Purpose", labels: [{ id: DMZ, name: "DMZ" }] }], devices: {}, policies: { p1: [DMZ] } };

const rows = ["1", "2"].map(n => ({
  key: `s1:c${n}`, containerId: `c${n}`, sourceId: "s1", containerName: `DOM-TANGO-0${n}`, sourceName: "MGR-BRAVO-01", vendor: "PAN",
  policyIds: [`p${n}`], gateways: [],
}) as unknown as ContainerSummary);

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });

function stub(answer: (url: URL, init?: RequestInit) => Response) {
  const calls: { url: string; body?: Record<string, unknown> }[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input), "http://localhost");
    calls.push({ url: url.pathname + url.search, body: init?.body ? JSON.parse(String(init.body)) : undefined });
    return url.pathname === "/api/v2/labels/assignments" ? json(approved) : answer(url, init);
  }));
  return calls;
}

afterEach(() => { cleanup(); vi.unstubAllGlobals(); window.history.replaceState(null, "", "/"); });

describe("object search by label", () => {
  const search = (value: readonly string[]) => render(<ThemeProvider theme={m3Theme}>
    <PolicyObjectSearch containers={rows} open={() => {}} labelFilter={{ read: { labels: approved, unreadable: false }, value, onChange: () => {} }} />
  </ThemeProvider>);
  const type = () => fireEvent.change(screen.getByLabelText("Search all containers"), { target: { value: "host" } });

  it("asks with the chosen labels and says which containers were left out", async () => {
    const calls = stub(url => json({ objects: [], total: 0, page: 0, pageSize: 200,
      labelFilter: { values: [DMZ], containerMatches: url.pathname.includes("/c1/") } }));
    search([DMZ]);
    type();
    expect(await screen.findByText(/1 container left out: no policy with the chosen labels/, {}, { timeout: 3000 })).toBeTruthy();
    expect(calls.filter(c => c.url.includes("/objects?")).every(c => c.url.includes(`labels=${DMZ}`))).toBe(true);
  });

  it("sends no labels when none is chosen", async () => {
    const calls = stub(() => json({ objects: [], total: 0, page: 0, pageSize: 200 }));
    search([]);
    type();
    expect(await screen.findByText(/searched 2 of 2/, {}, { timeout: 3000 })).toBeTruthy();
    expect(calls.some(c => c.url.includes("labels="))).toBe(false);
  });

  it("shows the server's refusal of a removed label once", async () => {
    stub(() => json({ error: "UNKNOWN_LABEL", message: "A chosen label does not exist or was removed." }, 400));
    search([DMZ]);
    type();
    expect(await screen.findByText("A chosen label does not exist or was removed.", {}, { timeout: 3000 })).toBeTruthy();
    expect(screen.queryByText(/No object matches/)).toBeNull();
  });
});

describe("reports by label", () => {
  const card = (id: string, label: string) => ({ template_id: id, title: `Report ${id}`, audience: "Operations", question: "Which?",
    formats: ["CSV"], framework_parameter: false, zone_matrix_parameters: false, missing_reads: [], label_parameter: label });
  const server = () => stub(url => {
    if (url.pathname === "/session/status") return json({ csrf_token: "csrf" });
    if (url.pathname === "/api/v2/reports/catalogue") return json({ templates: [card("RPT-03", "DEVICE"), card("RPT-05", "NONE")],
      frameworks: [], permissions: { masked: true, raw_view: false }, retention_days: 30 });
    if (url.pathname === "/api/v2/reports/runs") return json({ runs: [], permissions: { masked: true, raw_view: false } });
    return json({}, 404);
  });

  it("takes the choice from the address and sends it as a report parameter", async () => {
    window.history.replaceState(null, "", `/?screen=reports&template=RPT-03&labels=${DMZ}`);
    const calls = server();
    render(<ReportsScreen />);
    await waitFor(() => expect(screen.getByRole("button", { name: "Preview" })).toBeEnabled());
    fireEvent.click(screen.getByRole("button", { name: "Preview" }));
    await waitFor(() => expect(calls.find(c => c.url === "/api/v2/reports/preview")?.body).toMatchObject({ template_id: "RPT-03", labels: DMZ }));
  });

  it("offers no filter and sends none for a report without the parameter", async () => {
    window.history.replaceState(null, "", `/?screen=reports&template=RPT-05&labels=${DMZ}`);
    const calls = server();
    render(<ReportsScreen />);
    await waitFor(() => expect(screen.getByRole("button", { name: "Preview" })).toBeEnabled());
    expect(screen.queryByRole("link", { name: "Label firewalls" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Preview" }));
    await waitFor(() => expect(calls.some(c => c.url === "/api/v2/reports/preview")).toBe(true));
    expect(calls.find(c => c.url === "/api/v2/reports/preview")!.body!.labels).toBeUndefined();
  });
});
