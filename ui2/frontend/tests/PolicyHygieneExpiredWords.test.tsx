import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { PolicyHygieneTab } from "../src/product-modules/policy/PolicyHygieneTab";
import { PolicyHygieneSummaryTable, type PolicyHygieneSummaryWithHa } from "../src/product-modules/policy/PolicyHygieneSummaryTable";
import { PolicyContainerPrompt } from "../src/product-modules/policy/PolicyContainerPrompt";
import type { PolicyHygienePage } from "../src/auth/adminApi";
import type { ContainerSummary } from "../src/product-modules/policy/PolicyScreen";

const LABEL = "expired or expiring (schedule ended or ends within 14 days)";
const TITLE = "Rules whose stored schedule has ended, and rules whose schedule ends within 14 days. A rule counted here may still be active.";
const counts = { shadowed: 0, conflict: 0, disabled: 0, unused: 0, expired: 12, broad: 0, unknown: 0 };
const summary: PolicyHygieneSummaryWithHa = { containers: [{ sourceId: "s1", sourceName: "MGR-BRAVO-01", vendor: "PAN", containerId: "c1", containerName: "FW-TANGO-04",
  snapshotAt: "2026-11-30T08:00:00Z", state: "READY", rules: 40, counts }], totals: counts, rules: 40, pending: 0, days: 90 };
const page: PolicyHygienePage = { rows: [], counts, total: 0, page: 0, pageSize: 200, budgetReached: false, days: 90 };
const themed = (node: React.ReactNode) => <ThemeProvider theme={m3Theme}>{node}</ThemeProvider>;
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

it("the summary table names the expired column 'Expired or expiring', with a hover title, and keeps the count of the expired key", () => {
  render(themed(<PolicyHygieneSummaryTable summary={summary} />));
  const header = screen.getByRole("columnheader", { name: "Expired or expiring" });
  expect(header).toHaveAttribute("title", TITLE);
  // The old bare word is no longer a column header.
  expect(screen.queryByRole("columnheader", { name: "Expired" })).toBeNull();
  const columnIndex = within(header.closest("tr") as HTMLElement).getAllByRole("columnheader").indexOf(header);
  const row = screen.getByText("FW-TANGO-04").closest("tr") as HTMLElement;
  expect(within(row).getAllByRole("cell")[columnIndex]).toHaveTextContent("12");
  const total = screen.getAllByRole("row").at(-1) as HTMLElement;
  expect(within(total).getAllByRole("cell")[columnIndex]).toHaveTextContent("12");
});

it("the Hygiene tab chip and class menu carry the new label, and the chip still requests class=expired", async () => {
  const fetcher = vi.fn(async () => new Response(JSON.stringify(page), { status: 200 }));
  vi.stubGlobal("fetch", fetcher);
  render(themed(<PolicyHygieneTab openObject={vi.fn()} policy="p1" openRule={vi.fn()} />));
  const chip = await screen.findByRole("button", { name: `${LABEL}: 12` });
  expect(screen.queryByRole("button", { name: "expired: 12" })).toBeNull();
  fireEvent.click(chip);
  await waitFor(() => expect(fetcher).toHaveBeenCalledWith(expect.stringContaining("findingClass=expired"), expect.anything()));
  fireEvent.mouseDown(screen.getByRole("combobox", { name: "Finding class" }));
  expect(within(screen.getByRole("listbox")).getByRole("option", { name: LABEL })).toBeInTheDocument();
  expect(within(screen.getByRole("listbox")).getByRole("option", { name: "not provable (UNKNOWN)" })).toBeInTheDocument();
});

it("the container prompt sentence says 'expired or expiring'", () => {
  const row: ContainerSummary = { key: "k1", sourceId: "s", sourceName: "MGR-ALPHA-01", vendor: "PAN", containerId: "c1", containerName: "FW-TANGO-04",
    policyIds: ["p"], rules: 12, gateways: ["FW-TANGO-04"], collectedAt: "2026-11-30T03:00:00Z" };
  render(themed(<PolicyContainerPrompt tab="Hygiene" now={new Date("2026-11-30T04:00:00Z")} rows={[row]} open={vi.fn()} />));
  expect(screen.getByText(/Open a container to check its rules for/)).toHaveTextContent("unused, expired or expiring, and broad rules");
});
