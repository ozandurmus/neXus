import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { SeverityPill, severityLook, severitySx, severityTone } from "../src/shell/severity";
import { VendorBadge } from "../src/shell/States";
import { DARK, LIGHT } from "../src/theme/m3Theme";

describe("one severity mapping (D3)", () => {
  it("maps CRITICAL filled bad, HIGH outlined bad, MEDIUM warn, LOW neutral", () => {
    expect(severityLook("CRITICAL")).toEqual({ tone: "bad", emphasis: "filled" });
    expect(severityLook("HIGH")).toEqual({ tone: "bad", emphasis: "outlined" });
    expect(severityLook("MEDIUM")).toEqual({ tone: "warn", emphasis: "plain" });
    expect(severityLook("LOW")).toEqual({ tone: "neutral", emphasis: "plain" });
    expect(severityTone("ATTENTION")).toBe("warn");
    expect(severityTone("high")).toBe("bad");
  });
  it("never draws an unrecognised word as healthy or red", () => {
    expect(severityTone("UNKNOWN")).toBe("unknown");
    expect(severityTone(null)).toBe("unknown");
    expect(severityTone("INFO")).toBe("neutral");
  });
  it("HIGH is not amber and not filled", () => {
    const high = severitySx("HIGH"), crit = severitySx("CRITICAL");
    expect(high.bgcolor).toBe("transparent");
    expect(high.border).toContain("var(");
    expect(crit.bgcolor).not.toBe(high.bgcolor);
    expect(severitySx("MEDIUM").bgcolor).not.toBe(severitySx("HIGH").bgcolor);
  });
  it("renders the pill with its word and emphasis", () => {
    render(<SeverityPill severity="HIGH" />);
    const pill = screen.getByText("HIGH");
    expect(pill.getAttribute("data-emphasis")).toBe("outlined");
    expect(pill.getAttribute("data-pill")).toBe("bad");
  });
});

describe("vendor swatches (D5)", () => {
  it("defines ASA and FortiGate swatches in both modes, distinct from cp/vsx/pan", () => {
    for (const t of [LIGHT, DARK]) {
      const all = [t.cp, t.vsx, t.pan, t.asa, t.ftnt];
      expect(new Set(all).size).toBe(5);
    }
  });
  it("draws the ASA and FortiGate marker with their own swatch", () => {
    const { container } = render(<><VendorBadge vendor="cisco_asa" /><VendorBadge vendor="fortinet" /></>);
    const squares = container.querySelectorAll("span[aria-label] > span");
    expect(squares.length).toBe(2);
  });
});
