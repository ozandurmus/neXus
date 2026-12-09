import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ZoneMatrixScreen } from "../src/product-modules/policy/zonematrix/ZoneMatrixScreen";
import { referencesResetLine, type ZoneMatrixCan } from "../src/product-modules/policy/zonematrix/zoneMatrixApi";

/** Contract 3.4 "References" (reading sheet Z-02): a zone role change resets that zone's confirmed references; the operator is told how many. */
const HASH_ACTIVE = "a".repeat(64);
const HASH_DRAFT = "b".repeat(64);

const EDITOR_CAN: ZoneMatrixCan = { view_blocks: true, edit: true, publish: true, confirm_reference: true };

function serveZones(can: ZoneMatrixCan, putAnswer: Record<string, unknown>) {
  const sent: { readonly method: string; readonly path: string; readonly body: unknown }[] = [];
  const reply = (status: number, body: unknown) =>
    new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

  const activeSummary = {
    version_id: "v-active",
    number: 3,
    state: "ACTIVE",
    revision: 4,
    content_sha256: HASH_ACTIVE,
    created_at: "2026-11-10T08:00:00Z",
    updated_at: "2026-11-12T08:00:00Z",
    published_by: "USER-2",
    published_at: "2026-11-12T08:00:00Z",
  };
  const draftDetail = {
    version_id: "v-draft",
    number: null,
    state: "DRAFT",
    revision: 5,
    content_sha256: HASH_DRAFT,
    created_at: "2026-11-13T08:00:00Z",
    updated_at: "2026-11-13T09:00:00Z",
    published_by: null,
    published_at: null,
    zones: [
      {
        zone_id: "z-app",
        name: "Z-APP",
        description: "Application tier",
        role: "APPLICATION",
        block_count: 1,
        effective_addresses: { IPV4: "256", IPV6: "0" },
        blocks: ["198.51.100.0/28"],
      },
    ],
    unassigned_addresses: { IPV4: "4294967040", IPV6: "340282366920938463463374607431768211456" },
    redundant_blocks: 0,
    revisions: [],
  };

  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = (init?.method ?? "GET").toUpperCase();
    if (url === "/session/status") return reply(200, { csrf_token: "synthetic-token" });
    const [path] = url.split("?");
    const body = typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
    sent.push({ method, path, body });

    if (method === "PUT" && path === "/api/v2/zone-matrix/draft/zones/z-app") {
      return reply(200, { version_id: "v-draft", revision: 6, content_sha256: HASH_DRAFT, zone_id: "z-app", ...putAnswer });
    }
    if (method === "GET" && path === "/api/v2/zone-matrix/draft") {
      return reply(200, {
        active: activeSummary,
        draft: can.edit ? draftDetail : null,
        diff: null,
        publish_check: can.edit ? { eligible: true, reason: null } : null,
        can,
      });
    }
    if (method === "GET" && path === "/api/v2/zone-matrix/versions/v-active") {
      return reply(200, {
        ...activeSummary,
        zones: draftDetail.zones,
        unassigned_addresses: draftDetail.unassigned_addresses,
        redundant_blocks: 0,
        revisions: [],
        can,
      });
    }
    if (method === "GET" && path === "/api/v2/zone-matrix/versions") {
      return reply(200, { versions: [activeSummary], can });
    }
    if (method === "GET" && path === "/api/v2/zone-matrix/summary") {
      return reply(200, {
        evaluated_at: "2026-11-25T08:00:00Z",
        state: "NO_COMPLETE_RUN",
        state_text: "no policy has a complete evaluation run yet",
        masked: !can.view_blocks,
        policy_names_masked: !can.view_blocks,
        witnesses_included: false,
        staleness_threshold: { seconds: 86400, hours: 24, interim: true, source: "PO 2026-11-23", label: "interim" },
        active_version: { version_id: "v-active", version_number: 3, content_sha256: HASH_ACTIVE, published_at: "2026-11-12T08:00:00Z" },
        headline: null,
        headline_absent_reason: "no complete run",
        policies: [],
        not_evaluated: [],
        filters: { policy_id: null, outcome: null, limit: 200 },
        unfiltered_findings: 0,
        total_findings: 0,
        returned: 0,
        more: 0,
        capped: false,
        findings: [],
        resolved_by_version_change: { window_days: 7, total_last_7_days: 0, returned: 0, more: 0, capped: false, last_7_days: [], by_version: [] },
      });
    }
    return reply(404, { error: "NOT_FOUND", reason: "no such route in this test" });
  }));

  return sent;
}


async function saveEditedZone() {
  render(<ZoneMatrixScreen />);
  fireEvent.click(await screen.findByRole("tab", { name: "Zones" }));
  const edit = await screen.findByRole("button", { name: "Edit" });
  await waitFor(() => expect(edit).toBeEnabled());
  fireEvent.click(edit);
  const dialog = await screen.findByRole("dialog");
  const save = within(dialog).getByRole("button", { name: "Save to draft" });
  await waitFor(() => expect(save).toBeEnabled());
  fireEvent.click(save);
  await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  window.history.replaceState(null, "", "/");
});

describe("referencesResetLine", () => {
  it("says how many confirmed references were set back, singular and plural, and nothing for zero or absent", () => {
    expect(referencesResetLine({ references_reset: 2 })).toBe(
      "2 confirmed references were set back to PROPOSED; a compliance administrator confirms them again.");
    expect(referencesResetLine({ references_reset: 1 })).toBe(
      "1 confirmed reference was set back to PROPOSED; a compliance administrator confirms it again.");
    expect(referencesResetLine({ references_reset: 0 })).toBeNull();
    expect(referencesResetLine({})).toBeNull();
    expect(referencesResetLine(null)).toBeNull();
    expect(referencesResetLine({ references_reset: -1 })).toBeNull();
  });
});

describe("ZonesTab zone edit notice", () => {
  it("shows the reset sentence when the update answer carries references_reset above zero", async () => {
    serveZones(EDITOR_CAN, { references_reset: 3 });
    await saveEditedZone();
    expect(await screen.findByText(/Zone Z-APP was saved to the draft/)).toBeInTheDocument();
    expect(screen.getByText("3 confirmed references were set back to PROPOSED; a compliance administrator confirms them again.")).toBeInTheDocument();
  });

  it("shows no such sentence when references_reset is 0 or absent", async () => {
    for (const answer of [{ references_reset: 0 }, {}]) {
      serveZones(EDITOR_CAN, answer);
      await saveEditedZone();
      expect(await screen.findByText(/Zone Z-APP was saved to the draft/)).toBeInTheDocument();
      expect(screen.queryByText(/set back to PROPOSED/)).not.toBeInTheDocument();
      cleanup();
      vi.unstubAllGlobals();
    }
  });
});
