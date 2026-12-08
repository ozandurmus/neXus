import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { NotificationFeed } from "../src/app-shell/NotificationFeed";
import { listNotifications, markNotificationsRead, resetSharedApiCache } from "../src/auth/adminApi";
import type { ConfigurationNotificationView } from "../src/modules/platform-shared/api";

const NOW = "2026-12-05T12:00:00Z";

function row(n: number, over: Partial<ConfigurationNotificationView> = {}): ConfigurationNotificationView {
  return {
    notification_id: `ntf-${n}`, device_id: `dev-${n}`, run_id: `run-${n}`, kind: "configuration_override_detected",
    summary: `FW-TANGO-04: ${n} local override(s) found`, override_paths: ["zone/zone/zn-1"],
    created_at: "2026-12-05T10:00:00Z", read_at: null, ...over,
  };
}

interface Server {
  rows: ConfigurationNotificationView[];
  masked: boolean;
  getStatus: number;
  postStatus: number;
  posts: Array<{ url: string; body: unknown }>;
  gets: number;
}

function serve(server: Server) {
  vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
    const headers = server.masked ? { "X-Nexus-Masked": "true" } : undefined;
    if (url === "/session/status") return new Response(JSON.stringify({ csrf_token: "csrf-1" }), { status: 200 });
    if (url === "/notifications" && (init?.method ?? "GET") === "GET") {
      server.gets += 1;
      if (server.getStatus !== 200) return new Response(JSON.stringify({ error: "BROKEN" }), { status: server.getStatus, headers });
      return new Response(JSON.stringify({ notifications: server.rows }), { status: 200, headers });
    }
    if (url === "/notifications/read" && init?.method === "POST") {
      const body = JSON.parse(String(init.body)) as { notification_ids?: string[]; all?: boolean };
      server.posts.push({ url, body });
      if (server.postStatus !== 200) return new Response(JSON.stringify({ error: "ACTION_REFUSED" }), { status: server.postStatus });
      const targets = body.all ? server.rows.filter((r) => r.read_at === null) : server.rows.filter((r) => body.notification_ids?.includes(r.notification_id) && r.read_at === null);
      server.rows = server.rows.map((r) => (targets.includes(r) ? { ...r, read_at: NOW } : r));
      return new Response(JSON.stringify({ marked: targets.length, already_read: 0, unknown: 0 }), { status: 200 });
    }
    return new Response("{}", { status: 404 });
  }));
}

function newServer(rows: ConfigurationNotificationView[]): Server {
  const server: Server = { rows, masked: false, getStatus: 200, postStatus: 200, posts: [], gets: 0 };
  serve(server);
  return server;
}

function mount() {
  return render(<ThemeProvider theme={m3Theme}><NotificationFeed /></ThemeProvider>);
}

/** While the popover is open the page behind it is aria-hidden, so the bell is found with hidden: true. */
function bell(): HTMLElement {
  return screen.getByRole("button", { name: "Notifications", hidden: true });
}

async function openFeed() {
  const bell = await screen.findByRole("button", { name: "Notifications" });
  fireEvent.click(bell);
  return screen.findByRole("dialog", { name: "Notifications" });
}

beforeEach(() => {
  resetSharedApiCache();
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date(NOW));
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
  resetSharedApiCache();
});

describe("the notification feed in the rail footer", () => {
  it("lists newest first with the kind in words, the summary as served, the path count, the age and an unread dot", async () => {
    newServer([
      row(1, { override_paths: ["a/a/p1", "b/b/p2", "c/c/p3", "d/d/p4", "e/e/p5"] }),
      row(2, { created_at: "2026-12-05T09:00:00Z", read_at: "2026-12-05T11:00:00Z", override_paths: [] }),
    ]);
    mount();
    const dialog = await openFeed();
    const items = await within(dialog).findAllByRole("listitem");
    expect(items).toHaveLength(2);
    expect(within(items[0]).getByText("Configuration override detected")).toBeInTheDocument();
    expect(within(items[0]).getByText("FW-TANGO-04: 1 local override(s) found")).toBeInTheDocument();
    expect(items[0]).toHaveTextContent("5 override paths: a/a/p1, b/b/p2, c/c/p3 +2 more");
    expect(items[0]).not.toHaveTextContent("d/d/p4");
    expect(within(items[0]).getByText("2h ago")).toBeInTheDocument();
    expect(within(items[0]).getByRole("img", { name: "Unread" })).toBeInTheDocument();
    expect(items[1]).toHaveTextContent("0 override paths");
    expect(items[1]).toHaveTextContent("3h ago");
    expect(items[1]).toHaveTextContent("Read 1h ago");
    expect(within(items[1]).queryByRole("img", { name: "Unread" })).toBeNull();
    expect(within(items[1]).queryByRole("button", { name: "Mark read" })).toBeNull();
  });

  it("badges the unread count of the loaded rows and hides the chip at zero", async () => {
    newServer([row(1), row(2), row(3, { read_at: "2026-12-05T11:00:00Z" })]);
    const first = mount();
    const bell = await screen.findByRole("button", { name: "Notifications" });
    await waitFor(() => expect(bell).toHaveTextContent("2"));
    first.unmount();
    resetSharedApiCache();
    newServer([row(1, { read_at: "2026-12-05T11:00:00Z" })]);
    mount();
    const quiet = await screen.findByRole("button", { name: "Notifications" });
    await waitFor(() => expect(vi.mocked(fetch)).toHaveBeenCalled());
    expect(quiet).toHaveTextContent("");
  });

  it("prints 50+ when all 50 loaded rows are unread, the count when some are read, and says it shows the newest 50", async () => {
    const all = Array.from({ length: 50 }, (_, i) => row(i + 1));
    newServer(all);
    const first = mount();
    const bell = await screen.findByRole("button", { name: "Notifications" });
    await waitFor(() => expect(bell).toHaveTextContent("50+"));
    const dialog = await openFeed();
    expect(await within(dialog).findByText(/Showing the newest 50/)).toBeInTheDocument();
    expect(dialog).toHaveTextContent(/not of every stored one/);
    first.unmount();
    resetSharedApiCache();
    newServer(all.map((r, i) => (i === 0 ? { ...r, read_at: "2026-12-05T11:00:00Z" } : r)));
    mount();
    const second = await screen.findByRole("button", { name: "Notifications" });
    await waitFor(() => expect(second).toHaveTextContent("49"));
    expect(second).not.toHaveTextContent("50+");
  });

  it("does not say it shows the newest 50 when fewer rows came back", async () => {
    newServer([row(1)]);
    mount();
    const dialog = await openFeed();
    await within(dialog).findAllByRole("listitem");
    expect(dialog).not.toHaveTextContent("Showing the newest 50");
  });

  it("marks one row read: one POST with its id, a fresh list, a lower badge", async () => {
    const server = newServer([row(1), row(2)]);
    mount();
    const dialog = await openFeed();
    const items = await within(dialog).findAllByRole("listitem");
    const getsBefore = server.gets;
    const markOne = within(items[0]).getByRole("button", { name: "Mark read" });
    await waitFor(() => expect(markOne).toBeEnabled());
    fireEvent.click(markOne);
    await waitFor(() => expect(server.posts).toEqual([{ url: "/notifications/read", body: { notification_ids: ["ntf-1"] } }]));
    expect(await within(dialog).findByText("Marked 1 read.")).toBeInTheDocument();
    await waitFor(() => expect(server.gets).toBeGreaterThan(getsBefore));
    await waitFor(() => expect(bell()).toHaveTextContent("1"));
    const after = within(dialog).getAllByRole("listitem");
    expect(within(after[0]).queryByRole("button", { name: "Mark read" })).toBeNull();
    expect(within(after[1]).getByRole("button", { name: "Mark read" })).toBeInTheDocument();
  });

  it("marks all read: one POST with all true and the badge falls to zero", async () => {
    const server = newServer([row(1), row(2)]);
    mount();
    const dialog = await openFeed();
    await within(dialog).findAllByRole("listitem");
    expect(dialog).toHaveTextContent("Marking read applies to everyone who uses this installation.");
    const markAll = within(dialog).getByRole("button", { name: "Mark all read" });
    await waitFor(() => expect(markAll).toBeEnabled());
    fireEvent.click(markAll);
    await waitFor(() => expect(server.posts).toEqual([{ url: "/notifications/read", body: { all: true } }]));
    await waitFor(() => expect(bell()).toHaveTextContent(""));
    await waitFor(() => expect(within(dialog).queryByRole("button", { name: "Mark all read" })).toBeNull());
    expect(await within(dialog).findByText("Marked 2 read.")).toBeInTheDocument();
  });

  it("prints a refusal in words and leaves the list and the badge as they were", async () => {
    const server = newServer([row(1)]);
    server.postStatus = 403;
    mount();
    const dialog = await openFeed();
    const items = await within(dialog).findAllByRole("listitem");
    const markRefused = within(items[0]).getByRole("button", { name: "Mark read" });
    await waitFor(() => expect(markRefused).toBeEnabled());
    fireEvent.click(markRefused);
    const alert = await within(dialog).findByRole("alert");
    expect(alert).toHaveTextContent("Only an Operation Administrator or a Security Administrator can mark notifications read; nothing was marked.");
    expect(bell()).toHaveTextContent("1");
    expect(within(dialog).getAllByRole("listitem")[0]).toHaveAttribute("data-unread", "true");
  });

  it("offers nothing to write in a masked session, but still lists", async () => {
    const server = newServer([row(1), row(2)]);
    server.masked = true;
    mount();
    const dialog = await openFeed();
    expect(await within(dialog).findAllByRole("listitem")).toHaveLength(2);
    expect(within(dialog).queryByRole("button", { name: "Mark read" })).toBeNull();
    expect(within(dialog).queryByRole("button", { name: "Mark all read" })).toBeNull();
    expect(dialog).not.toHaveTextContent("Marking read applies to everyone");
    expect(server.posts).toEqual([]);
  });

  it("says UNKNOWN when the feed cannot be read, never No notifications", async () => {
    const server = newServer([]);
    server.getStatus = 500;
    mount();
    const dialog = await openFeed();
    expect(await within(dialog).findByText("UNKNOWN: notifications could not be read.")).toBeInTheDocument();
    expect(dialog).not.toHaveTextContent("No notifications");
    expect(bell()).toHaveTextContent("?");
  });

  it("says No notifications for an empty list", async () => {
    newServer([]);
    mount();
    const dialog = await openFeed();
    expect(await within(dialog).findByText("No notifications")).toBeInTheDocument();
    expect(bell()).toHaveTextContent("");
  });
});

describe("markNotificationsRead", () => {
  it("drops the shared notifications cache so the next read is the server's", async () => {
    const server = newServer([row(1)]);
    await listNotifications();
    await listNotifications();
    expect(server.gets).toBe(1);
    await act(async () => { await markNotificationsRead({ notification_ids: ["ntf-1"] }); });
    const after = await listNotifications();
    expect(server.gets).toBe(2);
    expect(after.notifications[0].read_at).toBe(NOW);
  });

  it("drops the cache even when the write is refused", async () => {
    const server = newServer([row(1)]);
    server.postStatus = 403;
    await listNotifications();
    await expect(markNotificationsRead({ all: true })).rejects.toMatchObject({ status: 403 });
    await listNotifications();
    expect(server.gets).toBe(2);
  });
});
