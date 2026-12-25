import { fireEvent, render, screen } from "@testing-library/react";
import { ThemeProvider } from "@mui/material/styles";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AciContractsSection, CONTRACTS_SENTENCE } from "../src/product-modules/operations/AciContractsSection";
import { m3Theme } from "../src/theme/m3Theme";

const AT = new Date(Date.now() - 2 * 3_600_000).toISOString();

const answer = (columns: ReadonlyArray<readonly [string, string]>, row: Record<string, string>, over = {}) => ({
  limit: 50, found_groups: [], found_more: 0, address_note: null,
  table: {
    key: "aci", title: "Contracts", state: "READ", read_at: AT, skipped: 0, note: null,
    columns: columns.map(([key, label]) => ({ key, label })), child_columns: [], total: 1, matched: 1, offset: 0, rows: [row],
  },
  ...over,
});

afterEach(() => vi.unstubAllGlobals());

describe("ACI contracts section", () => {
  it("says what it does not decide, searches by address and lists the groups with no contract read", async () => {
    const calls: string[] = [];
    vi.stubGlobal("fetch", vi.fn((url: string) => {
      calls.push(url);
      const body = url.includes("no_contract")
        ? answer([["group", "Group"], ["relation", "Contract"]], { group: "EPG-0C0D", relation: "no contract read" })
        : answer([["consumer", "Consumer"], ["provider", "Provider"]], { consumer: "EPG-0A0B", provider: "EPG-0E0F" },
          url.includes("address") ? { found_groups: ["EPG-0A0B"], found_more: 2 } : {});
      return Promise.resolve(new Response(JSON.stringify(body), { status: 200 }));
    }));
    render(<ThemeProvider theme={m3Theme}><AciContractsSection deviceId="dev-1" /></ThemeProvider>);

    expect(screen.getByText(CONTRACTS_SENTENCE)).toBeInTheDocument();
    expect(await screen.findByText("EPG-0A0B")).toBeInTheDocument();
    expect(screen.getByTestId("aci-contracts")).toHaveTextContent("1 consumer–provider–contract row");

    fireEvent.change(screen.getByLabelText("Search by address"), { target: { value: "192.0.2.10" } });
    expect(await screen.findByText("Address found in: EPG-0A0B +2 more")).toBeInTheDocument();
    expect(calls.at(-1)).toBe("/api/v2/generic-devices/dev-1/contracts?address=192.0.2.10");

    fireEvent.click(screen.getByLabelText("No contract"));
    expect(await screen.findByText("EPG-0C0D")).toBeInTheDocument();
    expect(screen.getByTestId("aci-contracts")).toHaveTextContent("1 group with no contract read");
    expect(calls.at(-1)).toBe("/api/v2/generic-devices/dev-1/contracts?no_contract=true&address=192.0.2.10");
  });
});
