import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";

import { DisplayModeProvider, useDisplayMode } from "../src/ui-kit/displayMode";

function Probe() {
  const { wall } = useDisplayMode();
  return <span>{wall ? "wall" : "standard"}</span>;
}

describe("retired Estate view mode", () => {
  afterEach(() => window.localStorage.clear());

  it("drops a stored estate view and renders the standard shell", () => {
    window.localStorage.setItem("nx.view", "estate");
    render(<DisplayModeProvider search="?view=estate&standard=1"><Probe /></DisplayModeProvider>);
    expect(screen.getByText("standard")).toBeTruthy();
    expect(window.localStorage.getItem("nx.view")).toBeNull();
    expect(document.documentElement.dataset.view).toBeUndefined();
  });

  it("keeps the wall display", () => {
    render(<DisplayModeProvider search="?wall=1"><Probe /></DisplayModeProvider>);
    expect(screen.getByText("wall")).toBeTruthy();
  });
});
