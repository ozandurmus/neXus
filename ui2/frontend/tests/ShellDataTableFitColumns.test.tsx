import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { DataTable, TableFooterBar, type DataColumn } from "../src/ui-kit/DataTable";
import { COMPACT_WIDTH, fitColumns } from "../src/ui-kit/fitColumns";

interface Row { readonly id: string; readonly name: string; readonly zone: string; readonly note: string }
const rows: Row[] = [{ id: "r1", name: "FW-TANGO-04", zone: "ZONE-A", note: "NOTE-ONE" }, { id: "r2", name: "FW-JULIET-06", zone: "ZONE-B", note: "NOTE-TWO" }];
const columns: DataColumn<Row>[] = [
  { key: "name", header: "Name", priority: 1, render: (r) => r.name },
  { key: "zone", header: "Zone", priority: 2, render: (r) => r.zone },
  { key: "note", header: "Note", priority: 3, render: (r) => r.note },
];
const mount = (fit?: boolean | { width?: number }, page?: Parameters<typeof DataTable<Row>>[0]["page"]) => render(
  <ThemeProvider theme={m3Theme}><DataTable ariaLabel="Test rows" columns={columns} rows={rows} rowKey={(r) => r.id} fitColumns={fit} page={page} /></ThemeProvider>);
const headers = () => screen.getAllByRole("columnheader").map((h) => h.textContent || h.getAttribute("aria-label"));

describe("fitColumns", () => {
  it("shows every column when the width is unknown", () => {
    expect(fitColumns(columns, 0).detail).toEqual([]);
  });
  it("hides priority 2 only when compact and keeps priority 3 in the detail", () => {
    expect(fitColumns(columns, COMPACT_WIDTH).shown.map((c) => c.key)).toEqual(["name", "zone"]);
    expect(fitColumns(columns, COMPACT_WIDTH - 1).shown.map((c) => c.key)).toEqual(["name"]);
    expect(fitColumns(columns, COMPACT_WIDTH - 1).detail.map((c) => c.key)).toEqual(["zone", "note"]);
  });
  it("never draws an empty row", () => {
    expect(fitColumns([{ key: "a", priority: 3 as const }, { key: "b", priority: 2 as const }], 900).shown.map((c) => c.key)).toEqual(["a"]);
  });
});

describe("DataTable fitColumns", () => {
  it("is unchanged without the opt-in", () => {
    mount();
    expect(headers()).toEqual(["Name", "Zone", "Note"]);
    expect(screen.queryByLabelText(/more columns/)).toBeNull();
  });
  it("wide: priority 3 is in the detail, priority 1 and 2 in the row", () => {
    mount({ width: 1440 });
    expect(headers()).toEqual(["Name", "Zone", "Details"]);
  });
  it("compact: priority 2 leaves the row and both are in the expandable detail", () => {
    mount({ width: 900 });
    expect(headers()).toEqual(["Name", "Details"]);
    expect(screen.queryByText("ZONE-A")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Show more columns for row r1" }));
    const detail = document.querySelector<HTMLElement>('[data-row-detail="r1"]')!;
    expect(within(detail).getByText("ZONE-A")).toBeTruthy();
    expect(within(detail).getByText("NOTE-ONE")).toBeTruthy();
    expect(screen.queryByText("NOTE-TWO")).toBeNull();
  });
});

describe("TableFooterBar", () => {
  it("is the footer DataTable draws and pages through the same buttons", async () => {
    const onPage = vi.fn();
    render(<ThemeProvider theme={m3Theme}><TableFooterBar page={{ offset: 0, size: 50, total: 131, noun: "rules", onPage }} footer={<span>Export</span>} /></ThemeProvider>);
    expect(screen.getByText("1–50 of 131 rules")).toBeTruthy();
    const next = screen.getByRole("button", { name: "Go to next page" });
    await waitFor(() => expect(next).toBeEnabled());
    fireEvent.click(next);
    expect(onPage).toHaveBeenCalledWith(50);
    expect(screen.getByText("Export")).toBeTruthy();
  });
  it("DataTable renders it under its rows", () => {
    mount(undefined, { offset: 0, size: 50, total: 2, onPage: () => {} });
    expect(screen.getByTestId("table-footer")).toBeTruthy();
  });
});
