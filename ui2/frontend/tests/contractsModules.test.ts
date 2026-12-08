import { describe, expect, it } from "vitest";

import { ENTITLEABLE_MODULE_IDS, PRODUCT_MODULE_IDS, isEntitled, parseEntitledModules } from "../src/contracts/modules";

describe("contracts/modules", () => {
  it("is the one closed six-value module enum of the module structure contract", () => {
    expect([...PRODUCT_MODULE_IDS]).toEqual(["inventory", "policy", "operations", "recovery", "change", "shell"]);
    expect([...ENTITLEABLE_MODULE_IDS]).toEqual(["inventory", "policy", "operations", "recovery"]);
  });

  it("keeps only active business modules, in contract order, without duplicates", () => {
    expect(parseEntitledModules(["recovery", "policy", "policy", "shell", "change", "unknown", null, 3])).toEqual(["policy", "recovery"]);
  });

  it.each([undefined, null, "inventory", {}, 4])("treats %s as no entitlement (fail closed)", (value) => {
    expect(parseEntitledModules(value)).toEqual([]);
  });

  it("answers entitlement from the server list only", () => {
    expect(isEntitled(["inventory"], "inventory")).toBe(true);
    expect(isEntitled(["inventory"], "policy")).toBe(false);
    expect(isEntitled(undefined, "inventory")).toBe(false);
  });
});
