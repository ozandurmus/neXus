import "@testing-library/jest-dom/vitest";

if (typeof globalThis.ResizeObserver === "undefined") {
  globalThis.ResizeObserver = class ResizeObserver {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
}

// Screens are lazy chunks (route-level code splitting): under vitest the first import of a screen transforms its whole
// module graph, which can exceed the 1 s default of findBy*/waitFor on a busy machine.
// Stay below testTimeout (vite.config.ts) so a missing element fails with its own message, not a bare test timeout.
import { configure } from "@testing-library/react";
configure({ asyncUtilTimeout: 15000 });

// Ship failure class 1 (date-bound tests): the lane harness's time_shift step runs a lane's changed test files a second
// time with NEXUS_TEST_CLOCK_SHIFT_DAYS set, so `new Date()` and `Date.now()` read that many days ahead while the clock
// keeps running. A test that pins its own clock (vi.useFakeTimers + vi.setSystemTime) is unaffected; a fixture date
// that only works "today" fails the shifted run. Unset (every normal run): nothing changes.
const clockShiftDays = Number(process.env.NEXUS_TEST_CLOCK_SHIFT_DAYS ?? "0");
if (Number.isFinite(clockShiftDays) && clockShiftDays !== 0) {
  const RealDate = Date;
  const offsetMs = clockShiftDays * 86_400_000;
  class ShiftedDate extends RealDate {
    constructor(...args: unknown[]) {
      if (args.length === 0) super(RealDate.now() + offsetMs);
      else super(...(args as [string | number | Date]));
    }

    static now(): number {
      return RealDate.now() + offsetMs;
    }
  }
  globalThis.Date = ShiftedDate as DateConstructor;
}
