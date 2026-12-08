import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { RailFooter } from "../src/app-shell/RailFooter";
import { SessionContext } from "../src/auth/SessionContext";

afterEach(() => vi.unstubAllGlobals());

function mountBar(displayName = "aiview", permissions: readonly string[] = ["Engineering"]) {
  vi.stubGlobal("fetch", vi.fn(async (url: string) => new Response(JSON.stringify(url === "/project-plan"
    ? { deployed_commit: "0123456789abcdef", deployed_at: new Date().toISOString() } : url === "/notifications" ? { notifications: [] } : {}), { status: 200 })));
  return render(<ThemeProvider theme={m3Theme}><SessionContext.Provider value={{ displayName, roleTokens: ["role:compliance_admin", "role:replay_viewer"],
    permissions, onSignOut: vi.fn() }}><RailFooter compact={false} /></SessionContext.Provider></ThemeProvider>);
}

it("shows the aiview persona by its own word, not as Compliance Admin (B7)", () => {
  mountBar();
  expect(screen.getByText("aiview · read-only")).toBeInTheDocument();
  expect(screen.queryByText("Compliance Admin")).toBeNull();
});

it("keeps the time-zone note and the build stamp out of the footer row and in the account menu (B7)", async () => {
  mountBar();
  expect(screen.queryByText(/Times in GMT\+3/)).toBeNull();
  expect(screen.queryByText(/^Build /)).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Account menu" }));
  const menu = await screen.findByRole("menu", { name: "Account" });
  expect(within(menu).getByText("Times in GMT+3")).toBeInTheDocument();
  expect(await within(menu).findByText(/^Build 0123456/)).toBeInTheDocument();
  expect(within(menu).getByText(/aiview · read-only/)).toBeInTheDocument();
  expect(within(menu).getByRole("button", { name: "Sign out" })).toBeInTheDocument();
});

it("shows no build stamp, and never reads the project plan, for a customer session (PO 2026-12-07)", async () => {
  const view = mountBar("operator", ["Devices", "Admin"]);
  fireEvent.click(screen.getByRole("button", { name: "Account menu" }));
  const menu = await screen.findByRole("menu", { name: "Account" });
  expect(within(menu).getByText("Times in GMT+3")).toBeInTheDocument();
  expect(within(menu).queryByText(/^Build /)).toBeNull();
  expect((fetch as unknown as { mock: { calls: unknown[][] } }).mock.calls.map(([url]) => String(url))).not.toContain("/project-plan");
  view.unmount();
});

it("holds the colour mode and the wall display in the account menu (shell redesign 2026-12-05)", async () => {
  mountBar();
  fireEvent.click(screen.getByRole("button", { name: "Account menu" }));
  const menu = await screen.findByRole("menu", { name: "Account" });
  expect(within(menu).getByRole("menuitem", { name: /Switch to (dark|light) mode/ })).toBeInTheDocument();
  expect(within(menu).getByRole("menuitem", { name: "Open the wall display" })).toHaveAttribute("href", expect.stringContaining("wall=1"));
});

it("the footer holds no logo and no SX badge (brand area 2026-11-13)", () => {
  const { container } = mountBar();
  expect(screen.queryByRole("img", { name: "Overwatch" })).toBeNull();
  expect(container.querySelector("[data-brand]")).toBeNull();
  expect(screen.queryByText("SX")).toBeNull();
  expect(screen.getByRole("button", { name: "Account menu" })).toBeInTheDocument();
});

it("shows a directory user by the account name alone, with initials from that name (never the bind DN)", () => {
  mountBar("jdoe");
  expect(screen.getByRole("button", { name: "Account menu" })).toHaveTextContent(/^JDjdoe/);
  expect(screen.getByText("jdoe")).toBeInTheDocument();
  expect(screen.queryByText(/CN=|OU=|DC=/)).toBeNull();
  expect(screen.queryByText("CN")).toBeNull();
});

it("holds the notification bell as a button beside the account row, with no badge when nothing is unread", async () => {
  mountBar();
  const bell = await screen.findByRole("button", { name: "Notifications" });
  expect(bell).toHaveAttribute("aria-haspopup", "dialog");
  expect(bell).toHaveTextContent("");
  fireEvent.click(bell);
  const dialog = await screen.findByRole("dialog", { name: "Notifications" });
  expect(await within(dialog).findByText("No notifications")).toBeInTheDocument();
});
