import { describe, expect, it } from "vitest";
import { CHECK_POINT_SPLUNK_PRESET, detectBindingMapping, detectMapping, presetName, suggestMapping } from "../src/product-modules/policy/offlineCsv";

// Column NAMES only, taken from docs/design/ROU_CHECK_POINT_SPLUNK_EXPORT_MEASUREMENT_2026_11_30.md; no value of any export is in this file.
const headers = ["_time", "time", "date", "source", "src", "src_ip", "dst", "dest", "dest_ip", "dest_port", "service", "proto", "transport", "protocol",
  "rule", "rule_uid", "rule_id", "layer_uuid", "layer_name", "src_zone", "inzone", "dest_zone", "outzone", "action", "rule_action", "event_action", "app", "service_id"];
const keys = ["rule_uid", "layer_uuid", "src_ip", "dest_ip", "dest_port", "_time", "proto"];

describe("Check Point (Splunk) export preset", () => {
  it("suggests every analyzer column from the seven-key header set", () => {
    expect(detectMapping(headers)).toEqual({
      source: "src_ip", destination: "dest_ip", port: "dest_port", protocol: "proto", time: "_time", rule: "rule_uid",
      sourceZone: "src_zone", destinationZone: "dest_zone", action: "action",
    });
    expect(CHECK_POINT_SPLUNK_PRESET.protocol).toBe("proto");
  });
  it("never maps the application, the layer name, the constant protocol or the empty rule column", () => {
    const values = Object.values(detectMapping(headers));
    for (const unused of ["app", "service_id", "layer_name", "protocol", "rule", "source", "time", "date", "inzone", "outzone"]) expect(values).not.toContain(unused);
  });
  it("is the same suggestion in any header order", () => {
    const shuffled = [...headers].reverse().sort((a, b) => (a.length * 7 % 5) - (b.length * 7 % 5));
    expect(shuffled).not.toEqual(headers);
    expect(detectMapping(shuffled)).toEqual(detectMapping(headers));
    expect(presetName(shuffled)).toBe("Check Point export (Splunk)");
  });
  it.each(keys)("without %s the header set gets no preset and today's mapping", key => {
    const lacking = headers.filter(h => h !== key);
    expect(presetName(lacking)).toBeNull();
    const mapping = detectMapping(lacking);
    // The ambiguous columns stay unmapped and the destination zone has no alias, exactly as before the preset.
    expect(mapping.source).toBeUndefined();
    expect(mapping.destination).toBeUndefined();
    expect(mapping.destinationZone).toBeUndefined();
    expect(mapping.protocol).toBeUndefined();
    expect(mapping.action).toBe("action");
    expect(mapping.sourceZone).toBe("src_zone");
  });
  it("keeps today's result for the exact header sets", () => {
    expect(detectMapping(headers.filter(h => h !== "_time"))).toEqual({ port: "dest_port", time: "time", action: "action", sourceZone: "src_zone", rule: "rule_uid" });
    expect(detectMapping(headers.filter(h => h !== "layer_uuid"))).toEqual({ port: "dest_port", action: "action", sourceZone: "src_zone", rule: "rule_uid" });
  });
  it("does not take a plain time column for the _time key", () => {
    expect(presetName(headers.filter(h => h !== "_time"))).toBeNull();
  });
  it("names the preset only for the full header set", () => {
    expect(presetName(headers)).toBe("Check Point export (Splunk)");
    expect(presetName(["src", "srcip", "dst", "dstport", "proto"])).toBeNull();
    expect(presetName([])).toBeNull();
  });
  it("leaves a generic header set alone", () => {
    expect(detectMapping(["src", "srcip", "dst", "dport", "proto"])).toEqual({ destination: "dst", port: "dport", protocol: "proto" });
  });
  it("still finds the layer binding column", () => {
    expect(detectBindingMapping(headers)).toEqual({ layer: "layer_uuid" });
    expect(suggestMapping(headers)).toMatchObject({ layer: "layer_uuid", source: "src_ip" });
  });
});
