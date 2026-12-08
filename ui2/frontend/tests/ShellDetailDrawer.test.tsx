import { act, fireEvent, render, renderHook, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { useState } from "react";
import { m3Theme } from "../src/theme/m3Theme";
import { DRAWER_WIDTHS, DetailDrawer, useDrawerItem } from "../src/ui-kit/DetailDrawer";

afterEach(() => { window.history.replaceState(null, "", "/"); });

function Host({ width }: { readonly width?: "summary" | "triage" | "full" }) {
  const [open, setOpen] = useState(false);
  return <ThemeProvider theme={m3Theme}>
    <button type="button" onClick={() => setOpen(true)}>Open item</button>
    <DetailDrawer open={open} onClose={() => setOpen(false)} title="Item 7" width={width} actions={<button type="button">Open elsewhere</button>}>
      <button type="button">First inside</button><p>Body text</p>
    </DetailDrawer>
  </ThemeProvider>;
}

describe("DetailDrawer", () => {
  it("has the three widths of the design language", () => {
    expect(DRAWER_WIDTHS).toEqual({ summary: 480, triage: 720, full: 960 });
  });

  it.each([["summary", "480"], ["triage", "720"], ["full", "960"]] as const)("renders the %s width", (width, px) => {
    render(<Host width={width} />);
    fireEvent.click(screen.getByRole("button", { name: "Open item" }));
    expect(screen.getByRole("dialog", { name: "Item 7" })).toHaveAttribute("data-drawer-width", px);
  });

  it("is a named modal dialog, keeps focus inside, closes on Esc and gives focus back", async () => {
    render(<Host />);
    const opener = screen.getByRole("button", { name: "Open item" });
    opener.focus();
    fireEvent.click(opener);
    const dialog = await screen.findByRole("dialog", { name: "Item 7" });
    expect(dialog).toHaveAttribute("aria-modal", "true");
    await waitFor(() => expect(dialog.contains(document.activeElement)).toBe(true));
    // focus that leaves the drawer is pulled back into it
    act(() => { opener.focus(); });
    await waitFor(() => expect(dialog.contains(document.activeElement)).toBe(true));
    fireEvent.keyDown(dialog, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Item 7" })).toBeNull());
    await waitFor(() => expect(document.activeElement).toBe(opener));
  });

  it("closes with its Close button and shows the actions beside it", async () => {
    render(<Host />);
    fireEvent.click(screen.getByRole("button", { name: "Open item" }));
    const dialog = await screen.findByRole("dialog", { name: "Item 7" });
    expect(dialog).toHaveTextContent("Open elsewhere");
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Item 7" })).toBeNull());
  });
});

describe("useDrawerItem", () => {
  it("reads the open item from the address, opens with a history entry and closes by replacing it", () => {
    window.history.replaceState(null, "", "/?screen=x&drawer_item=r5");
    const { result } = renderHook(() => useDrawerItem("drawer_item"));
    expect(result.current.id).toBe("r5");
    const before = window.history.length;
    act(() => result.current.open("r9"));
    expect(result.current.id).toBe("r9");
    expect(window.location.search).toContain("drawer_item=r9");
    expect(window.history.length).toBe(before + 1);
    act(() => result.current.close());
    expect(result.current.id).toBeNull();
    expect(window.location.search).toBe("?screen=x");
    expect(window.history.length).toBe(before + 1);
  });

  it("reports no item when the address names none", () => {
    const { result } = renderHook(() => useDrawerItem("drawer_item"));
    expect(result.current.id).toBeNull();
  });
});
