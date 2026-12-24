import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { IpamZoneProposal, NO_CELL_LINE } from "../src/product-modules/policy/zonematrix/IpamZoneProposal";
import type { IpamZoneProposalResponse } from "../src/product-modules/policy/zonematrix/zoneMatrixApi";

/**
 * Draft zones proposed from the stored IPAM networks (PO 2026-12-23): a preview, then one ordinary zone create per new
 * zone a person keeps ticked. Invented zone values and RFC 5737 documentation ranges only.
 */
const COUNTS = {
  total: 12, used: 5, unzoned: 2, link_only: 3, disabled: 0, missing: 0, conflicted: 2, unreadable: 0, person_zone: 1,
};

const PROPOSAL: IpamZoneProposalResponse = {
  masked: false, last_import_at: "2026-12-23T08:00:00Z", import_sources: ["CSV"], compared_with: "DRAFT", draft_revision: 4,
  counts: COUNTS,
  zones: [
    { value: "Dmz", status: "NEW", networks: 2, person_zone_networks: 0, block_count: 1, addresses: "256",
      blocks: ["192.0.2.0/24"], ipam_only: [], ipam_only_count: 0, zone_only: [], zone_only_count: 0,
      held_elsewhere: [], held_elsewhere_count: 0 },
    { value: "Intranet", status: "DIFFERS", networks: 1, person_zone_networks: 0, block_count: 1, addresses: "256",
      blocks: null, ipam_only: ["198.51.100.128/25"], ipam_only_count: 1, zone_only: ["203.0.113.64/26"],
      zone_only_count: 1, held_elsewhere: [], held_elsewhere_count: 0 },
    { value: "Extranet", status: "NEW", networks: 2, person_zone_networks: 1, block_count: 1, addresses: "128",
      blocks: ["203.0.113.128/25"], ipam_only: [], ipam_only_count: 0, zone_only: [], zone_only_count: 0,
      held_elsewhere: ["203.0.113.0/25"], held_elsewhere_count: 1 },
  ],
  conflict_count: 1,
  conflicts: [{ block: "192.0.2.0/28", values: ["Dmz", "Intranet"] }],
  unzoned: ["198.51.100.0/28", "198.51.100.16/28"], unzoned_count: 2,
};

const reply = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

function serve(proposal: IpamZoneProposalResponse, create: (body: Record<string, unknown>) => Response) {
  const sent: Record<string, unknown>[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = (init?.method ?? "GET").toUpperCase();
    if (url === "/session/status") return reply(200, { csrf_token: "synthetic-token" });
    if (method === "GET" && url === "/api/v2/zone-matrix/ipam-proposal") return reply(200, proposal);
    if (method === "POST" && url === "/api/v2/zone-matrix/draft/zones") {
      const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
      sent.push(body);
      return create(body);
    }
    return reply(404, { error: "NOT_FOUND" });
  }));
  return sent;
}

const edited = (revision: number) => reply(200, { version_id: "v-draft", revision, content_sha256: "a".repeat(64), zone_id: "z" });

describe("zone proposal from IPAM", () => {
  afterEach(() => { vi.unstubAllGlobals(); });

  it("previews counts, differences and conflicts, and adds only the new zones through the zone route", async () => {
    const sent = serve(PROPOSAL, (body) => edited((body.revision as number) + 1));
    const finished = vi.fn();
    render(<IpamZoneProposal canAdd onClose={() => undefined} onFinished={finished} />);
    const table = await screen.findByRole("table", { name: "Proposed zones" });
    expect(screen.getByText(NO_CELL_LINE)).toBeInTheDocument();
    expect(screen.getByTestId("proposal-counts").textContent).toContain("2 without a zone value (not guessed)");
    expect(screen.getByTestId("proposal-counts").textContent).toContain("3 that only link devices");
    expect(screen.getByTestId("proposal-source").textContent).toContain("Last IPAM import (CSV)");
    expect(within(table).getByText("Differs, not changed")).toBeInTheDocument();
    expect(within(table).getByText("198.51.100.128/25")).toBeInTheDocument();
    expect(within(table).getByText("203.0.113.64/26")).toBeInTheDocument();
    expect(within(screen.getByRole("list", { name: "Conflicting blocks" })).getByRole("listitem").textContent)
      .toContain("Dmz and Intranet");
    expect(screen.queryByRole("checkbox", { name: "Add zone Intranet" })).not.toBeInTheDocument();
    expect(sent).toHaveLength(0);

    fireEvent.click(screen.getByRole("button", { name: "Add 2 zones to the draft" }));
    await waitFor(() => expect(finished).toHaveBeenCalled());
    expect(sent).toEqual([
      { revision: 4, name: "Dmz", description: "Proposed from the IPAM import of 2026-12-23.", role: null, blocks: ["192.0.2.0/24"] },
      { revision: 5, name: "Extranet", description: "Proposed from the IPAM import of 2026-12-23.", role: null, blocks: ["203.0.113.128/25"] },
    ]);
    expect(finished.mock.calls[0][0].kind).toBe("done");
  });

  it("leaves an unticked zone out and reports a refusal with what was already added", async () => {
    const sent = serve(PROPOSAL, () => reply(409, { error: "REQUEST_CHANGED", reason: "the draft changed since you loaded it" }));
    const finished = vi.fn();
    render(<IpamZoneProposal canAdd onClose={() => undefined} onFinished={finished} />);
    fireEvent.click(await screen.findByRole("checkbox", { name: "Add zone Dmz" }));
    fireEvent.click(screen.getByRole("button", { name: "Add 1 zone to the draft" }));
    await waitFor(() => expect(finished).toHaveBeenCalled());
    expect(sent.map((s) => s.name)).toEqual(["Extranet"]);
    const notice = finished.mock.calls[0][0];
    expect(notice.kind).toBe("refused");
    expect(notice.lines[0]).toBe("Zone Extranet was not added.");
    expect(notice.lines).toContain("Nothing was added.");
  });

  it("shows the masked view counts without blocks and without an add action", async () => {
    serve({
      masked: true, last_import_at: "2026-12-23T08:00:00Z", import_sources: ["CSV"], compared_with: null, draft_revision: null,
      counts: COUNTS, conflict_count: 1,
      zones: [{ value: "Other", status: "NOT_COMPARED", networks: 2, person_zone_networks: 0, block_count: 1, addresses: "256" }],
    }, () => edited(2));
    render(<IpamZoneProposal canAdd={false} onClose={() => undefined} onFinished={() => undefined} />);
    expect(await screen.findByText("Not compared in this view")).toBeInTheDocument();
    expect(screen.queryByRole("checkbox")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /to the draft/ })).not.toBeInTheDocument();
  });
});
