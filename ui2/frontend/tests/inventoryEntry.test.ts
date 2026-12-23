import { describe, expect, it } from "vitest";

import { LIFECYCLE_TABS, inventoryEntryOf, lifecycleTabOf } from "../src/product-modules/inventory/inventoryEntry";

describe("inventoryEntryOf", () => {
  it("reads the canonical rail path", () => {
    expect(inventoryEntryOf("/m/inventory/devices")).toBe("devices");
    expect(inventoryEntryOf("/m/inventory/devices/dev-1")).toBe("devices");
    expect(inventoryEntryOf("/m/inventory/lifecycle/")).toBe("lifecycle");
    expect(inventoryEntryOf("/m/inventory/labels", "?section=groups")).toBe("labels");
    expect(inventoryEntryOf("/", "?screen=inventory&view=labels")).toBe("labels");
    expect(inventoryEntryOf("/m/inventory/compliance", "?view=lifecycle")).toBe("compliance");
  });
  it("keeps the legacy addresses valid", () => {
    expect(inventoryEntryOf("/", "?screen=inventory&view=lifecycle")).toBe("lifecycle");
    expect(inventoryEntryOf("/", "?screen=compliance")).toBe("compliance");
    expect(inventoryEntryOf("/compliance", "")).toBe("compliance");
    expect(inventoryEntryOf("/", "?screen=inventory")).toBe("devices");
    expect(inventoryEntryOf("/devices/dev-1", "")).toBe("devices");
  });
});

describe("lifecycleTabOf", () => {
  it("names the four tabs in strip order", () => {
    expect(LIFECYCLE_TABS.map((t) => t.label)).toEqual(["Fleet", "Catalog", "Vulnerabilities", "Recent upgrades"]);
  });
  it("reads the tab parameter and opens the fleet for a missing or unknown one", () => {
    expect(lifecycleTabOf("?tab=catalog")).toBe("catalog");
    expect(lifecycleTabOf("?view=lifecycle&tab=upgrades")).toBe("upgrades");
    expect(lifecycleTabOf("?tab=interfaces")).toBe("fleet");
    expect(lifecycleTabOf("")).toBe("fleet");
  });
});
