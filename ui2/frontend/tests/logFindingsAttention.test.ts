import { describe, expect, it } from "vitest";

import { parseLogFindingsAttention } from "../src/app-shell/Home/logFindingsAttention";

/** The chips answer as the Home log findings source reads it (design note rule 20). Synthetic bodies only. */
const chip = (device_id: string, state: string, severity: string | null, count = 1) => ({ device_id, state, severity, count, text: "x", coverage: {} });
const answer = (chips: unknown[], extra: Record<string, unknown> = {}) => ({
  enabled: true, shadow: false, shadow_until: null, phase: "LIVE", window_days: 7, counts: "", chips, truncated: false, ...extra,
});

describe("parseLogFindingsAttention", () => {
  it("counts the devices whose chip is FINDINGS with CRITICAL or ATTENTION, each once, and keeps the window", () => {
    const p = parseLogFindingsAttention(answer([
      chip("d1", "FINDINGS", "CRITICAL"), chip("d2", "FINDINGS", "ATTENTION"), chip("d3", "FINDINGS", "ATTENTION"),
      chip("d4", "FINDINGS", "INFO"), chip("d5", "NO_FINDINGS", null, 0), chip("d6", "UNKNOWN", null, 0), chip("d1", "FINDINGS", "ATTENTION"),
    ], { window_days: 14 }));
    expect(p).toEqual({ gate: "live", criticalDeviceIds: ["d1"], attentionDeviceIds: ["d2", "d3"], unknownDevices: 1, unknownDeviceIds: ["d6"], windowDays: 14, truncated: false });
  });

  it("lists the UNKNOWN devices once each, as many ids as `unknownDevices` says", () => {
    const p = parseLogFindingsAttention(answer([chip("d1", "UNKNOWN", null, 0), chip("d2", "NO_FINDINGS", null, 0), chip("d3", "UNKNOWN", null, 0), chip("d1", "UNKNOWN", null, 0)]));
    expect(p?.unknownDeviceIds).toEqual(["d1", "d3"]);
    expect(p?.unknownDevices).toBe(p?.unknownDeviceIds.length);
    expect(parseLogFindingsAttention(answer([chip("d1", "UNKNOWN", null, 0)], { shadow: true }))).toMatchObject({ unknownDevices: 0, unknownDeviceIds: [] });
    expect(parseLogFindingsAttention(answer([chip("d1", "UNKNOWN", null, 0), { device_id: "d2" }]))).toBeNull();
  });

  it("carries truncated", () => {
    expect(parseLogFindingsAttention(answer([chip("d1", "FINDINGS", "CRITICAL")], { truncated: true }))?.truncated).toBe(true);
  });

  it("names no window when the answer does not say one (never a default)", () => {
    expect(parseLogFindingsAttention(answer([], { window_days: undefined }))?.windowDays).toBeNull();
    expect(parseLogFindingsAttention(answer([], { window_days: 0 }))?.windowDays).toBeNull();
  });

  it("reads shadow and off as a gate with nothing to count, even when the answer lists chips", () => {
    const shadow = parseLogFindingsAttention(answer([chip("d1", "FINDINGS", "CRITICAL")], { shadow: true }));
    expect(shadow).toMatchObject({ gate: "shadow", criticalDeviceIds: [], attentionDeviceIds: [] });
    const off = parseLogFindingsAttention(answer([chip("d1", "FINDINGS", "CRITICAL")], { enabled: false }));
    expect(off).toMatchObject({ gate: "off", criticalDeviceIds: [], attentionDeviceIds: [] });
    expect(parseLogFindingsAttention({ enabled: false })).toMatchObject({ gate: "off" });
  });

  it("is unreadable (null) for a body that is not a chips answer", () => {
    expect(parseLogFindingsAttention(null)).toBeNull();
    expect(parseLogFindingsAttention([])).toBeNull();
    expect(parseLogFindingsAttention({})).toBeNull();
    expect(parseLogFindingsAttention({ enabled: "yes" })).toBeNull();
    expect(parseLogFindingsAttention({ enabled: true })).toBeNull();
    expect(parseLogFindingsAttention(answer([], { chips: undefined }))).toBeNull();
    expect(parseLogFindingsAttention(answer([], { chips: "none" }))).toBeNull();
    expect(parseLogFindingsAttention(answer([], { truncated: undefined }))).toBeNull();
  });

  it("is unreadable for a chip without a state, an unknown state, no device id, or FINDINGS without a known severity", () => {
    expect(parseLogFindingsAttention(answer([{ device_id: "d1", severity: "CRITICAL" }]))).toBeNull();
    expect(parseLogFindingsAttention(answer([chip("d1", "BROKEN", null)]))).toBeNull();
    expect(parseLogFindingsAttention(answer([chip("", "FINDINGS", "CRITICAL")]))).toBeNull();
    expect(parseLogFindingsAttention(answer([null]))).toBeNull();
    expect(parseLogFindingsAttention(answer([chip("d1", "FINDINGS", null)]))).toBeNull();
    expect(parseLogFindingsAttention(answer([chip("d1", "FINDINGS", "SEVERE")]))).toBeNull();
  });
});
