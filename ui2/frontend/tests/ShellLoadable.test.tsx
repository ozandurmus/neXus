import { act, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Loadable, Skeleton } from "../src/ui-kit/Loadable";

beforeEach(() => { vi.useFakeTimers(); });
afterEach(() => { vi.useRealTimers(); });
const tick = (ms: number) => act(() => { vi.advanceTimersByTime(ms); });
const ui = (loading: boolean) => <Loadable loading={loading} label="Loading things…"><p>content</p></Loadable>;

describe("Loadable", () => {
  it("announces the load at once but shows no skeleton before 150 ms", () => {
    const { container } = render(ui(true));
    expect(screen.getByRole("status")).toHaveTextContent("Loading things…");
    tick(149);
    expect(container.querySelector("[data-skeleton]")).toBeNull();
    tick(1);
    expect(container.querySelector("[data-skeleton]")).not.toBeNull();
  });
  it("never flashes a skeleton for a read that ends before 150 ms", () => {
    const { container, rerender } = render(ui(true));
    tick(100);
    rerender(ui(false));
    expect(screen.getByText("content")).toBeInTheDocument();
    tick(500);
    expect(container.querySelector("[data-skeleton]")).toBeNull();
  });
  it("keeps a shown skeleton for at least 300 ms", () => {
    const { container, rerender } = render(ui(true));
    tick(150);
    tick(50);
    rerender(ui(false));
    expect(container.querySelector("[data-skeleton]")).not.toBeNull();
    expect(screen.queryByText("content")).toBeNull();
    tick(249);
    expect(screen.queryByText("content")).toBeNull();
    tick(1);
    expect(screen.getByText("content")).toBeInTheDocument();
    expect(container.querySelector("[data-skeleton]")).toBeNull();
  });
  it("never hatches a skeleton and hides it from assistive technology", () => {
    const { container } = render(<Skeleton rows={3} />);
    const root = container.querySelector("[data-skeleton]") as HTMLElement;
    expect(root).toHaveAttribute("aria-hidden", "true");
    expect(root.querySelectorAll(".MuiSkeleton-root")).toHaveLength(3);
    expect(root.outerHTML).not.toMatch(/repeating-linear-gradient/);
    for (const el of root.querySelectorAll<HTMLElement>("*")) expect(getComputedStyle(el).backgroundImage).not.toMatch(/repeating-linear-gradient/);
  });
});
