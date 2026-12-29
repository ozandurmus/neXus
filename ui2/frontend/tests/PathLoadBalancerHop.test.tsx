import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { UnitBadge, unitName } from "../src/product-modules/policy/pathanalysis/HopUnit";
import { explain, explainFor, loadBalancerNodes, LOAD_BALANCER_RETURN_UNPROVEN } from "../src/product-modules/policy/pathanalysis/pathWords";
import { countsLine, gapLines } from "../src/product-modules/policy/networkmap/NetworkMapPanel";
import type { PathBranch, TopologyMapResponse } from "../src/auth/adminApi";

const MAP: TopologyMapResponse = {
  status: "BUILT",
  snapshot_id: "tps-synthetic",
  built_at: "2026-11-04T07:00:00Z",
  nodes: [],
  networks: [],
  links: [],
  exits: [],
  counts: {
    devices: 2, devices_without_inventory: 0, units: 4, networks: 2, exits: 0, units_without_routes: 0, unplaced_routes: 0,
    units_without_collected_at: 0, oldest_collected_at: null,
  },
};

const BALANCERS = {
  entered: 2, not_entered: 3, not_entered_by_reason: { LB_CLASS_MISSING: 2, LB_NEVER_READ: 1 }, missing_classes: { S7: 2 },
  next_hop_addresses_held_by_two: 4, answered_together: 3,
};

describe("load balancer hops and counts", () => {
  it("is called a load balancer, never a switch, and names both units of a pair", () => {
    render(<ThemeProvider theme={m3Theme}><UnitBadge hop={{ node_kind: "LOAD_BALANCER", vendor: "f5_bigip" }} /></ThemeProvider>);
    expect(screen.getByText("Load balancer")).toBeTruthy();
    expect(unitName({ node_id: "tn-1", hostname: "DEV-TANGO-01", paired_unit: { hostname: "DEV-TANGO-02" } }))
      .toBe("DEV-TANGO-01 + DEV-TANGO-02");
    for (const code of ["LB_RULES_NOT_EVALUATED", "LB_PAIR_DIFFERS", "LB_PAIR_SYNC_NOT_READ", "TOPOLOGY_SOURCE_STALE", "CONFIG_DERIVED"]) {
      expect(explain(code)).not.toContain(code);
      expect(explain(code).toLowerCase()).not.toContain("switch");
    }
  });

  it("has plain words for every reason and caveat of the hop rules", () => {
    for (const code of [
      "LB_VIRTUAL_SERVER_NOT_EVALUATED", "LB_ROUTED_TRAFFIC_SEMANTICS_UNKNOWN", "LB_VS_MATCH_AMBIGUOUS",
      "LB_DISABLED_VS_PRECEDENCE", "LB_PROGRAMMABLE_LOGIC", "LB_SOURCE_TRANSLATION_UNKNOWN", "LB_FILTERS_NOT_READ",
      "LB_STANDALONE_SNAT_NOT_READ", "LB_ROUTED_SOURCE_FROM_GLOBAL_SETTING", "LB_RNAT_PBR_ACL_NOT_READ",
      "LB_PAIR_DIFFERS", "LB_PAIR_SYNC_NOT_READ",
    ]) {
      expect(explain(code)).not.toBe(code);
      expect(explain(code).toLowerCase()).not.toContain("switch ");
    }
  });

  it("changes shared words only for a load balancer", () => {
    expect(explainFor("ROUTING_ONLY", true)).toContain("This load balancer passes");
    expect(explainFor("ROUTING_ONLY", false)).toBe(explain("ROUTING_ONLY"));
    expect(explainFor("NO_FIREWALL_ON_PATH", true)).toContain("load balancers");
    expect(explainFor("NO_FIREWALL_ON_PATH", false)).toBe(explain("NO_FIREWALL_ON_PATH"));
    expect(explain("RETURN_PATH_UNPROVEN")).not.toBe(LOAD_BALANCER_RETURN_UNPROVEN);
    const branch = { hops: [{ node_kind: "CLUSTER_UNIT", node_id: "tn-1" }, { node_kind: "LOAD_BALANCER", node_id: "tn-2" }] };
    expect([...loadBalancerNodes([branch as unknown as PathBranch])]).toEqual(["tn-2"]);
  });

  it("says nothing about load balancers when the map does not count them", () => {
    expect(countsLine(MAP)).not.toContain("load balancer");
    expect(gapLines(MAP).join(" ")).not.toContain("load balancer");
  });

  it("counts those on the map, those left out with why, and the addresses two units hold", () => {
    const map = { ...MAP, counts: { ...MAP.counts!, load_balancers: BALANCERS } };
    expect(countsLine(map)).toContain("2 load balancers entered, 3 not");
    const gaps = gapLines(map).join(" ");
    expect(gaps).toContain("3 load balancers not on the map (a needed read is not complete 2, never read 1); reads missing, by row: S7 2.");
    expect(gaps).toContain("Next-hop addresses held by two load balancers: 4; answered together: 3.");
  });
});
