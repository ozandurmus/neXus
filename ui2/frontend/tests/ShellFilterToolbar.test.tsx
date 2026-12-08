import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { useState } from "react";
import { m3Theme } from "../src/theme/m3Theme";
import { FILTER_SEARCH_DEBOUNCE_MS, FILTER_TOOLBAR_MAX_INLINE, FilterToolbar, activeFilters, splitFilters, type ToolbarFilter } from "../src/ui-kit/FilterToolbar";

const make = (id: string, more: Partial<ToolbarFilter> = {}): ToolbarFilter => ({
  id, label: `Filter ${id}`, kind: "select", value: "", defaultValue: "", onChange: () => {},
  options: [{ value: "", label: "Any" }, { value: "x", label: `Option ${id}` }], ...more });

/** A screen that owns the values, as the toolbar expects. */
function Host({ count = 2, onSearch }: { readonly count?: number; readonly onSearch?: (v: string) => void }) {
  const [search, setSearch] = useState("");
  const [values, setValues] = useState<Record<string, string>>({});
  const filters = Array.from({ length: count }, (_, i) => make(`f${i}`, { value: values[`f${i}`] ?? "", onChange: (v) => setValues((c) => ({ ...c, [`f${i}`]: v })) }));
  return <ThemeProvider theme={m3Theme}><FilterToolbar ariaLabel="Test filters" filters={filters}
    search={{ label: "Search things", value: search, onChange: (v) => { onSearch?.(v); setSearch(v); } }} trailing={<button type="button">Export</button>} /></ThemeProvider>;
}

describe("FilterToolbar", () => {
  afterEach(() => { vi.useRealTimers(); });

  it("splits filters: at most five inline, the rest and any marked overflow behind More filters", () => {
    const all = [...Array.from({ length: 7 }, (_, i) => make(`a${i}`)), make("late", { overflow: true })];
    const { inline, more } = splitFilters(all);
    expect(inline).toHaveLength(FILTER_TOOLBAR_MAX_INLINE);
    expect(more.map((f) => f.id)).toEqual(["a5", "a6", "late"]);
    expect(splitFilters([make("b0", { overflow: true }), make("b1")]).inline.map((f) => f.id)).toEqual(["b1"]);
    expect(activeFilters([make("c0"), make("c1", { value: "x" })]).map((f) => f.id)).toEqual(["c1"]);
  });

  it("applies a chip choice at once, shows it as a removable chip underneath, and has no Apply button", () => {
    const onChange = vi.fn();
    const { rerender } = render(<ThemeProvider theme={m3Theme}><FilterToolbar ariaLabel="Test filters"
      filters={[make("show", { label: "Show", kind: "chips", options: [{ value: "", label: "Everything" }, { value: "x", label: "Only x" }], onChange })]} /></ThemeProvider>);
    expect(screen.queryByRole("button", { name: /apply/i })).toBeNull();
    expect(screen.getByRole("button", { name: "Everything" })).toHaveAttribute("aria-pressed", "true");
    fireEvent.click(screen.getByRole("button", { name: "Only x" }));
    expect(onChange).toHaveBeenCalledWith("x");
    rerender(<ThemeProvider theme={m3Theme}><FilterToolbar ariaLabel="Test filters"
      filters={[make("show", { label: "Show", kind: "chips", value: "x", options: [{ value: "", label: "Everything" }, { value: "x", label: "Only x" }], onChange })]} /></ThemeProvider>);
    const active = document.querySelector("[data-active-filters]") as HTMLElement;
    expect(within(active).getByText("Show: Only x")).toBeInTheDocument();
    fireEvent.click(within(active).getByRole("button", { name: "Remove filter Show: Only x" }));
    expect(onChange).toHaveBeenLastCalledWith("");
  });

  it("applies a dropdown choice at once and lists no active chip while at the default", async () => {
    render(<Host />);
    expect(document.querySelector("[data-active-filters]")).toBeNull();
    fireEvent.mouseDown(screen.getByRole("combobox", { name: "Filter f0" }));
    fireEvent.click(await screen.findByRole("option", { name: "Option f0" }));
    expect(screen.getByText("Filter f0: Option f0")).toBeInTheDocument();
  });

  it("applies the search on Enter at once, and 250 ms after the last keystroke otherwise", () => {
    vi.useFakeTimers();
    const onSearch = vi.fn();
    render(<Host onSearch={onSearch} />);
    const box = screen.getByRole("textbox", { name: "Search things" });
    fireEvent.change(box, { target: { value: "ab" } });
    act(() => { vi.advanceTimersByTime(FILTER_SEARCH_DEBOUNCE_MS - 1); });
    expect(onSearch).not.toHaveBeenCalled();
    fireEvent.change(box, { target: { value: "abc" } });          // a keystroke restarts the wait
    act(() => { vi.advanceTimersByTime(FILTER_SEARCH_DEBOUNCE_MS - 1); });
    expect(onSearch).not.toHaveBeenCalled();
    act(() => { vi.advanceTimersByTime(1); });
    expect(onSearch).toHaveBeenCalledTimes(1); expect(onSearch).toHaveBeenLastCalledWith("abc");
    fireEvent.change(box, { target: { value: "abcd" } });
    fireEvent.keyDown(box, { key: "Enter" });
    expect(onSearch).toHaveBeenCalledTimes(2); expect(onSearch).toHaveBeenLastCalledWith("abcd");
    act(() => { vi.advanceTimersByTime(FILTER_SEARCH_DEBOUNCE_MS * 2); });
    expect(onSearch).toHaveBeenCalledTimes(2);                     // Enter cancelled the pending debounce
  });

  it("shows the applied search as a chip, removing it clears the box, and Clear all resets everything", async () => {
    render(<Host />);
    const box = screen.getByRole("textbox", { name: "Search things" });
    fireEvent.change(box, { target: { value: "bravo" } });
    fireEvent.keyDown(box, { key: "Enter" });
    expect(screen.getByText("Search things: bravo")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Clear all" })).toBeNull();     // one chip: Clear all would only repeat it
    fireEvent.click(screen.getByRole("button", { name: "Remove filter Search things: bravo" }));
    expect(box).toHaveValue("");
    fireEvent.change(box, { target: { value: "bravo" } }); fireEvent.keyDown(box, { key: "Enter" });
    fireEvent.mouseDown(screen.getByRole("combobox", { name: "Filter f0" }));
    fireEvent.click(await screen.findByRole("option", { name: "Option f0" }));
    fireEvent.click(screen.getByRole("button", { name: "Clear all" }));
    expect(document.querySelector("[data-active-filters]")).toBeNull();
    expect(box).toHaveValue("");
  });

  it("puts the sixth filter behind More filters and counts the active ones there", async () => {
    render(<Host count={6} />);
    expect(screen.queryByRole("combobox", { name: "Filter f5" })).toBeNull();
    const more = screen.getByRole("button", { name: /More filters/ });
    expect(more).toHaveTextContent("More filters ▾");
    fireEvent.click(more);
    fireEvent.mouseDown(await screen.findByRole("combobox", { name: "Filter f5" }));
    fireEvent.click(await screen.findByRole("option", { name: "Option f5" }));
    expect(screen.getByRole("button", { name: /More filters \(1\)/, hidden: true })).toBeInTheDocument();
    expect(screen.getByText("Filter f5: Option f5")).toBeInTheDocument();
  });

  it("is one sticky region with the screen actions at the end of the row", () => {
    render(<Host />);
    const bar = screen.getByRole("search", { name: "Test filters" });
    expect(getComputedStyle(bar).position).toBe("sticky");
    expect(within(bar).getByRole("button", { name: "Export" })).toBeInTheDocument();
  });
});
