import { describe, expect, it } from "vitest";

import { recoveryEntryOf } from "../src/product-modules/recovery/recoveryEntry";

describe("recoveryEntryOf", () => {
  it("reads the canonical rail path", () => {
    expect(recoveryEntryOf("/m/recovery/deviations")).toBe("deviations");
    expect(recoveryEntryOf("/m/recovery/jobs/")).toBe("jobs");
    expect(recoveryEntryOf("/m/recovery/retention", "?section=jobs")).toBe("retention");
  });
  it("reads a legacy section and otherwise opens the fleet", () => {
    expect(recoveryEntryOf("/backups", "?section=retention")).toBe("retention");
    expect(recoveryEntryOf("/backups", "?section=unknown")).toBe("fleet");
    expect(recoveryEntryOf("/", "")).toBe("fleet");
  });
});
