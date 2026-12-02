import { describe, expect, it } from "vitest";

// tests/setup.ts: NEXUS_TEST_CLOCK_SHIFT_DAYS moves "now" forward for the lane harness's time_shift step (class 1).
describe("clock shift flag of the test setup", () => {
  it("leaves an explicit date alone and keeps Date.now and new Date() consistent", () => {
    expect(new Date("2026-01-02T03:04:05Z").toISOString()).toBe("2026-01-02T03:04:05.000Z");
    expect(new Date(0).getTime()).toBe(0);
    const before = Date.now();
    expect(new Date().getTime()).toBeGreaterThanOrEqual(before);
    expect(new Date() instanceof Date).toBe(true);
  });

  it("reads the configured number of days ahead when the flag is set", () => {
    const days = Number(process.env.NEXUS_TEST_CLOCK_SHIFT_DAYS ?? "0");
    const real = performance.timeOrigin + performance.now();
    expect(Math.round((Date.now() - real) / 86_400_000) + 0).toBe(days);
  });
});
