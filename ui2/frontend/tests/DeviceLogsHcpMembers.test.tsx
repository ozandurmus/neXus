import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { DeviceLogsPanel, hcpListingReason } from "../src/product-modules/inventory/DeviceLogsPanel";
import type { SystemLogHcpFile } from "../src/auth/adminApi";

// Synthetic data only. No fixture carries a date that code compares with the clock.
const DEVICE = "dev-1";
const BASE = "/api/v2/system-logs";

const hcpFile = (id: string, over: Partial<SystemLogHcpFile> = {}): SystemLogHcpFile => ({
  file_id: id, name_time: "2026-10-17 03:00:12", size: 4_956_000, mtime_epoch: 1790000000, status: "STORED", flags: [],
  collected_at: null, expires_at: null, pruned: false, stored_bytes: 4_900_000, ...over,
});

const listed = (id: string, over: Partial<SystemLogHcpFile> = {}) => hcpFile(id, {
  member_listing_state: "LISTED", member_listing_code: null, member_count: 3, members_truncated: 0, members_dropped: 0,
  members: [
    { name: "HCP-REPORT-1/summary.txt", type: "file", size: 2048 },
    { name: "HCP-REPORT-1/checks.json", type: "file", size: 512 },
    { name: "HCP-REPORT-1/logs", type: "dir", size: 0 },
  ], ...over,
});

interface HcpAnswer { member_listing: string; files: SystemLogHcpFile[] }

function stub(hcp: HcpAnswer) {
  const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
  vi.stubGlobal("fetch", vi.fn((input: string) => {
    const url = String(input);
    if (url === `${BASE}/${DEVICE}/sources`) {
      return Promise.resolve(json({ device_id: DEVICE, collection_state: "COLLECTED", can_view_unmasked: false, default_page_bytes: 65536, max_page_bytes: 262144,
        last_job: null, sources: [] }));
    }
    if (url.startsWith(`${BASE}/${DEVICE}/hcp`)) return Promise.resolve(json({ device_id: DEVICE, ...hcp }));
    if (url.startsWith(`${BASE}/${DEVICE}/gaps`)) return Promise.resolve(json({ device_id: DEVICE, truncated: false, gaps: [] }));
    if (url.startsWith(`${BASE}/${DEVICE}/crash-files`)) return Promise.resolve(json({ device_id: DEVICE, new_window_days: 7, counts: {}, truncated: false, files: [], alerts: [] }));
    if (url.startsWith(`${BASE}/${DEVICE}/chunks`)) return Promise.resolve(json({ device_id: DEVICE, source: "cp_messages", day: null, truncated: false, chunks: [] }));
    if (url.startsWith("/api/v2/jobs")) return Promise.resolve(json({ items: [], total: 0, page: 1, page_size: 1 }));
    return Promise.resolve(json({}, 404));
  }));
}

async function openHcp(hcp: HcpAnswer) {
  stub(hcp);
  render(<DeviceLogsPanel deviceId={DEVICE} />);
  fireEvent.click(await screen.findByRole("tab", { name: "Collection health" }));
  await screen.findAllByText("Stored");
}

const toggle = () => screen.getByRole("button", { name: /Members/ });

afterEach(() => vi.unstubAllGlobals());

describe("HCP archive member listing", () => {
  it("is collapsed by default, expands with aria-expanded and lists masked names, types and sizes", async () => {
    await openHcp({ member_listing: "LISTED", files: [listed("f-1")] });
    expect(toggle()).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByText("HCP-REPORT-1/summary.txt")).toBeNull();
    fireEvent.click(toggle());
    expect(toggle()).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByText("3 members")).toBeInTheDocument();
    expect(screen.getByText("HCP-REPORT-1/summary.txt")).toBeInTheDocument();
    expect(screen.getByText("HCP-REPORT-1/checks.json")).toBeInTheDocument();
    expect(screen.getByText("file · 2.0 KiB")).toBeInTheDocument();
    expect(screen.getByText("file · 512 B")).toBeInTheDocument();
    expect(screen.getByText("dir · 0 B")).toBeInTheDocument();
    expect(screen.queryByText(/Some archives could not be listed/)).toBeNull();
    expect(screen.getByText(/Member names are masked and no member content is shown\./)).toBeInTheDocument();
    expect(screen.queryByText(/not available yet/)).toBeNull();
  });

  it("says how many members are not shown and how many were hidden, and 'No members' only for an empty LISTED archive", async () => {
    await openHcp({ member_listing: "LISTED", files: [
      listed("f-1", { member_count: 210, members_truncated: 7, members_dropped: 2 }),
      listed("f-2", { member_count: 0, members: [] }),
    ] });
    const toggles = screen.getAllByRole("button", { name: /Members/ });
    fireEvent.click(toggles[0]);
    expect(screen.getByText("210 members")).toBeInTheDocument();
    expect(screen.getByText("+7 more members not shown")).toBeInTheDocument();
    expect(screen.getByText("2 members hidden: their names could not be masked")).toBeInTheDocument();
    fireEvent.click(toggles[1]);
    expect(screen.getByText("No members")).toBeInTheDocument();
  });

  const WORDS: [string, string | null, string][] = [
    ["PRUNED", null, "Removed by retention; there is no listing"],
    ["CORRUPT", null, "Unreadable archive; not opened"],
    ["NOT_LISTED_BOUND", null, "Not listed: only the newest 10 archives are opened per read"],
    ["UNREADABLE", "STORE_UNAVAILABLE", "The artefact store is not available"],
    ["UNREADABLE", "ARTEFACT_MISSING", "The stored archive is missing"],
    ["UNREADABLE", "ARTEFACT_UNREADABLE", "The stored archive could not be opened"],
    ["UNREADABLE", "ARCHIVE_UNREADABLE", "The archive is not a readable tar.gz or failed its integrity check"],
    ["UNREADABLE", "MASKING_UNAVAILABLE", "Masking is not available, so nothing is listed"],
    ["UNREADABLE", "SOMETHING_NEW", "Not listed (UNKNOWN)"],
  ];
  it.each(WORDS)("words the %s state (%s) and shows no member rows and no count", async (state, code, words) => {
    await openHcp({ member_listing: "PARTIAL", files: [hcpFile("f-1", { member_listing_state: state, member_listing_code: code, member_count: null, members: [] })] });
    fireEvent.click(toggle());
    expect(screen.getByText(words)).toBeInTheDocument();
    expect(screen.queryByText(/0 members/)).toBeNull();
    expect(screen.queryByText("No members")).toBeNull();
    expect(hcpListingReason(state, code)).toBe(words);
  });

  it("prints the partial line above the files", async () => {
    await openHcp({ member_listing: "PARTIAL", files: [listed("f-1"), hcpFile("f-2", { member_listing_state: "NOT_LISTED_BOUND", members: [] })] });
    expect(screen.getByText("Some archives could not be listed; see each file.")).toBeInTheDocument();
  });

  it("keeps the honest 'not available' sentence for NOT_AVAILABLE, and a file without listing fields has no toggle", async () => {
    await openHcp({ member_listing: "NOT_AVAILABLE", files: [hcpFile("f-1")] });
    expect(screen.getByText("The member listing is not available for this device.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Members/ })).toBeNull();
    expect(screen.queryByText(/Member names are masked/)).toBeNull();
  });

  it("renders the server's name verbatim and never post-processes it", async () => {
    const odd = "HCP-REPORT-1/X_masked_NNN  name.txt";
    await openHcp({ member_listing: "LISTED", files: [listed("f-1", { member_count: 1, members: [{ name: odd, type: "other", size: 1 }] })] });
    fireEvent.click(toggle());
    const row = screen.getByText(odd, { normalizer: (s) => s });
    expect(row.textContent).toBe(odd);
    expect(within(row.parentElement as HTMLElement).getByText("other · 1 B")).toBeInTheDocument();
  });
});
