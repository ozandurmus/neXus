import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ZoneMatrixScreen } from "../src/product-modules/policy/zonematrix/ZoneMatrixScreen";
import type {
  MatrixCellView, ZoneMatrixCan, ZoneVersionDetail, ZoneVersionSummary, ZoneView,
} from "../src/product-modules/policy/zonematrix/zoneMatrixApi";

/**
 * Contract 3.1 / 3.4 / 6.1 (reading sheet row Z-01): deleting a zone warns before the edit with the count of explicit
 * cells and confirmed cells that will be dropped (counting a self-cell once), shows UNKNOWN when counts are
 * unavailable, and repeats the counts from the server answer in the success notice. Synthetic names and RFC 5737
 * documentation ranges only.
 */
const HASH_DRAFT = "b".repeat(64);
const EDIT_CAN: ZoneMatrixCan = { view_blocks: true, edit: true, publish: true, confirm_reference: true };

const draftSummary: ZoneVersionSummary = {
  version_id: "v-draft", number: null, state: "DRAFT", revision: 5, content_sha256: HASH_DRAFT,
  created_at: "2026-11-13T08:00:00Z", updated_at: "2026-11-13T09:00:00Z", published_by: null, published_at: null,
};

const zones: readonly ZoneView[] = [
  {
    zone_id: "z-app", name: "ZONE-APP", description: "Synthetic application tier", role: "APPLICATION",
    block_count: 1, effective_addresses: { IPV4: "256", IPV6: "0" }, blocks: null,
  },
  {
    zone_id: "z-db", name: "ZONE-DB", description: "Synthetic database tier", role: "DATABASE",
    block_count: 1, effective_addresses: { IPV4: "128", IPV6: "0" }, blocks: null,
  },
  {
    zone_id: "z-mgmt", name: "ZONE-MGMT", description: null, role: "MANAGEMENT",
    block_count: 1, effective_addresses: { IPV4: "64", IPV6: "0" }, blocks: null,
  },
];

function makeCell(source: string, destination: string, status: "EMPTY" | "PROPOSED" | "CONFIRMED"): MatrixCellView {
  return {
    source,
    destination,
    source_name: source,
    destination_name: destination,
    statement: "DENY_ALL",
    services: [],
    severity: "HIGH",
    rationale: null,
    regulation_reference: status === "EMPTY" ? "" : "REF-SYN-1",
    reference_status: status,
    confirmed_by: status === "CONFIRMED" ? "USER-1" : null,
    confirmed_at: status === "CONFIRMED" ? "2026-11-13T09:00:00Z" : null,
    cell_sha256: "c".repeat(64),
  };
}

function serveDraft(draftDetail: ZoneVersionDetail, deleteAnswer: Record<string, unknown>) {
  const reply = (status: number, body: unknown) =>
    new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = (init?.method ?? "GET").toUpperCase();
    if (url === "/session/status") return reply(200, { csrf_token: "synthetic-token" });
    const [path] = url.split("?");

    if (method === "GET" && path === "/api/v2/zone-matrix/draft") {
      return reply(200, {
        active: null,
        draft: draftDetail,
        diff: null,
        publish_check: { eligible: true, reason: null },
        can: EDIT_CAN,
      });
    }
    if (method === "GET" && path === "/api/v2/zone-matrix/versions") {
      return reply(200, { versions: [draftSummary], can: EDIT_CAN });
    }
    if (method === "GET" && path === "/api/v2/zone-matrix/summary") {
      return reply(200, {
        evaluated_at: "2026-11-25T08:00:00Z", state: "NO_COMPLETE_RUN", state_text: "no complete run",
        masked: false, policy_names_masked: false, witnesses_included: false,
        staleness_threshold: { seconds: 86400, hours: 24, interim: true, source: "PO 2026-11-23", label: "interim" },
        active_version: null, headline: null, headline_absent_reason: "no complete run", policies: [], not_evaluated: [],
        filters: { policy_id: null, outcome: null, limit: 200 }, unfiltered_findings: 0, total_findings: 0, returned: 0, more: 0, capped: false,
        findings: [], resolved_by_version_change: { window_days: 7, total_last_7_days: 0, returned: 0, more: 0, capped: false, last_7_days: [], by_version: [] },
      });
    }
    if (method === "POST" && path === "/api/v2/zone-matrix/draft/zones/z-app/delete") {
      return reply(200, deleteAnswer);
    }
    throw new Error(`unexpected ${method} ${url}`);
  }));
}

async function openZonesTab() {
  const tab = await screen.findByRole("tab", { name: "Zones" });
  fireEvent.click(tab);
  await screen.findByRole("table", { name: "Zones" });
}

afterEach(() => { vi.unstubAllGlobals(); });

describe("ZonesTab delete zone confirmed cell count (contract 3.1 / Z-01)", () => {
  it("shows total and confirmed cell counts in the dialog (self-cell once) and repeats answer counts in the notice", async () => {
    const draft: ZoneVersionDetail = {
      ...draftSummary,
      zones,
      matrix: {
        default_statement: "DENY_ALL",
        default_severity: "MEDIUM",
        unassigned_to_unassigned: "DENY_ALL unless an explicit cell says otherwise",
        template_origin: null,
        service_sets: [],
        cells: [
          makeCell("z-app", "z-db", "CONFIRMED"),
          makeCell("z-app", "z-app", "CONFIRMED"), // self-cell: must be counted once
          makeCell("z-db", "z-app", "PROPOSED"),
          makeCell("z-db", "z-mgmt", "CONFIRMED"), // unrelated to z-app
        ],
        cells_total: 4,
        cells_with_reference: 4,
        cells_confirmed: 3,
      },
      unassigned_addresses: { IPV4: "4294966848", IPV6: "340282287692774301204839013793224261632" },
      redundant_blocks: 0,
      revisions: [],
    };
    serveDraft(draft, {
      version_id: "v-draft",
      revision: 6,
      content_sha256: "d".repeat(64),
      zone_id: "z-app",
      dropped_cells: 3,
      dropped_confirmed_cells: 2,
    });

    render(<ZoneMatrixScreen />);
    await openZonesTab();

    const row = (await screen.findByText("ZONE-APP")).closest("tr")!;
    fireEvent.click(within(row).getByRole("button", { name: "Delete" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByTestId("delete-zone-cell-counts")).toHaveTextContent(
      "This zone has 3 cells; 2 of them are confirmed and will be dropped with it. The draft revision history keeps them.",
    );

    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Confirm delete" })).toBeEnabled());
    fireEvent.click(within(dialog).getByRole("button", { name: "Confirm delete" }));

    expect(await screen.findByText("Zone ZONE-APP was removed from the draft. The draft is not published.")).toBeInTheDocument();
    expect(screen.getByText("Dropped 3 cells (2 confirmed). The draft revision history keeps them.")).toBeInTheDocument();
  });

  it("shows 'number of confirmed cells not available' (never zero) when matrix cells or answer counts are unavailable", async () => {
    const draftWithoutMatrix: ZoneVersionDetail = {
      ...draftSummary,
      zones,
      unassigned_addresses: { IPV4: "4294966848", IPV6: "340282287692774301204839013793224261632" },
      redundant_blocks: 0,
      revisions: [],
    };
    serveDraft(draftWithoutMatrix, {
      version_id: "v-draft",
      revision: 6,
      content_sha256: "d".repeat(64),
      zone_id: "z-app",
    });

    render(<ZoneMatrixScreen />);
    await openZonesTab();

    const row = (await screen.findByText("ZONE-APP")).closest("tr")!;
    fireEvent.click(within(row).getByRole("button", { name: "Delete" }));
    const dialog = await screen.findByRole("dialog");
    const countsText = within(dialog).getByTestId("delete-zone-cell-counts").textContent ?? "";
    expect(countsText).toContain("number of confirmed cells not available");
    expect(countsText).not.toMatch(/\b0\b/);

    await waitFor(() => expect(within(dialog).getByRole("button", { name: "Confirm delete" })).toBeEnabled());
    fireEvent.click(within(dialog).getByRole("button", { name: "Confirm delete" }));

    expect(await screen.findByText("Zone ZONE-APP was removed from the draft. The draft is not published.")).toBeInTheDocument();
    expect(screen.getByText(/number of confirmed cells not available/)).toBeInTheDocument();
  });
});
