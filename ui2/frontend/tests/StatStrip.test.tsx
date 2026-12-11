import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { StatStrip, type StatCell } from "../src/ui-kit/StatStrip";

function withTheme(node: React.ReactElement) {
  return <ThemeProvider theme={m3Theme}>{node}</ThemeProvider>;
}

const CELLS: StatCell[] = [
  { label: "Finished (24 h)", value: 12, title: "9 completed · 3 failed" },
  { label: "Failed (24 h)", value: 3, linkLabel: "Open failed jobs", onLinkClick: () => {} },
  { label: "In flight", value: 0 },
];

describe("StatStrip", () => {
  it("renders the label and the figure of every cell inside the named group", () => {
    render(withTheme(<StatStrip ariaLabel="Job summary" cells={CELLS} />));
    const strip = screen.getByRole("group", { name: "Job summary" });
    expect(strip).toHaveAttribute("data-stat-strip");
    expect(within(strip).getByText("Finished (24 h)")).toBeInTheDocument();
    expect(strip.querySelector('[data-stat="Finished (24 h)"] [data-stat-figure]')).toHaveTextContent("12");
    expect(strip.querySelector('[data-stat="Failed (24 h)"] [data-stat-figure]')).toHaveTextContent("3");
    // A counted zero is a figure, not a missing one.
    expect(strip.querySelector('[data-stat="In flight"] [data-stat-figure]')).toHaveTextContent("0");
    expect(within(strip).getByTitle("9 completed · 3 failed")).toBeInTheDocument();
  });

  it("writes UNKNOWN for a null or missing figure, never a digit, a zero or a dash", () => {
    render(withTheme(<StatStrip ariaLabel="Strip" cells={[
      { label: "Read failed", value: null, unit: "devices", reason: "read failed" },
      { label: "Absent" },
      { label: "Forced", value: 7, state: "unknown" },
    ]} />));
    const strip = screen.getByRole("group", { name: "Strip" });
    expect(within(strip).getAllByText("UNKNOWN")).toHaveLength(3);
    expect(strip.querySelector("[data-stat-figure]")).toBeNull();
    expect(strip.textContent).not.toMatch(/\d/);
    expect(strip.textContent).not.toContain("—");
    expect(within(strip).getByTitle("read failed")).toHaveAttribute("data-stat-word");
    // The unit belongs to a figure; it is not shown next to the word.
    expect(within(strip).queryByText("devices")).toBeNull();
  });

  it("writes Not evaluated for an evaluation that has not run", () => {
    render(withTheme(<StatStrip ariaLabel="Strip" cells={[{ label: "Pending", value: null, state: "not_evaluated" }]} />));
    expect(screen.getByText("Not evaluated")).toHaveAttribute("data-stat-word");
    expect(screen.queryByText("UNKNOWN")).toBeNull();
  });

  it("renders at most five cells", () => {
    const six: StatCell[] = ["a", "b", "c", "d", "e", "f"].map((label, i) => ({ label: `Cell ${label}`, value: i + 1 }));
    render(withTheme(<StatStrip ariaLabel="Strip" cells={six} />));
    const strip = screen.getByRole("group", { name: "Strip" });
    expect(strip.querySelectorAll("[data-stat]")).toHaveLength(5);
    expect(within(strip).queryByText("Cell f")).toBeNull();
  });

  it("calls the handler of the link cell and follows an href link only through its own handler", () => {
    const onFailed = vi.fn();
    const onRoutes = vi.fn();
    render(withTheme(<StatStrip ariaLabel="Strip" cells={[
      { label: "Failed (24 h)", value: 3, linkLabel: "Open failed jobs", onLinkClick: onFailed },
      { label: "Routes", value: 2, href: "/routes", linkLabel: "Open routes", onLinkClick: onRoutes },
    ]} />));
    fireEvent.click(screen.getByText("Open failed jobs"));
    expect(onFailed).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByText("Open routes"));
    expect(onRoutes).toHaveBeenCalledTimes(1);
    expect(screen.getByText("Open routes")).toHaveAttribute("href", "/routes");
  });

  it("keeps a unit and a plain flag word beside a figure, and never a link on a cell without one", () => {
    render(withTheme(<StatStrip ariaLabel="Strip" cells={[{ label: "Crash/dump alerts (7 d)", value: 2, unit: "devices", flag: "Review" }, { label: "Other", value: 1 }]} />));
    const strip = screen.getByRole("group", { name: "Strip" });
    expect(within(strip).getByText("devices")).toBeInTheDocument();
    expect(within(strip).getByText("Review")).toBeInTheDocument();
    expect(within(strip).queryByRole("link")).toBeNull();
    expect(within(strip).queryByRole("button")).toBeNull();
  });
});
