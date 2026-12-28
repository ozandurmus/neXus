package com.securityexpert.nexus.ui2.service.pathanalysis.topology;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;

/** Which units a name marks as standing at the passive site (PO record 2026-12-28); synthetic names only. */
class PassiveSiteTest {

    private static TopologyGraph.Node unit(String nodeId, String... memberNames) {
        List<TopologyGraph.Member> members = Arrays.stream(memberNames)
                .map(name -> new TopologyGraph.Member("dev-" + nodeId, Optional.ofNullable(name), Optional.empty(),
                        Optional.empty(), Optional.empty()))
                .toList();
        return new TopologyGraph.Node(nodeId, TopologyGraph.NodeKind.CLUSTER_UNIT, "synthetic-vendor", Optional.empty(),
                "physical", Optional.of("main"), members, Optional.empty(), Set.of(), List.of());
    }

    @Test
    void aUnitIsPassiveOnlyWhenEveryMemberHasThePartAsAWholePart() {
        List<TopologyGraph.Node> nodes = List.of(unit("both", "FW-TANGO-04-ODM", "fw_odm.juliet06"),
                unit("one-lacks", "FW-TANGO-04-ODM", "FW-JULIET-06"), unit("inside", "FW-MODMAIN-02"),
                unit("digits", "FW-ODM2-02"), unit("unnamed", "FW-TANGO-04-ODM", null), unit("nobody"));

        assertThat(PassiveSite.nodesOf(nodes, Set.of("odm"))).containsExactly("both");
        assertThat(PassiveSite.nodesOf(nodes, Set.of())).isEmpty();
    }

    @Test
    void theSettingIsACommaSeparatedListAndEmptyMeansNone() {
        assertThat(PassiveSite.nameParts(" ODM , ,drc ")).containsExactlyInAnyOrder("odm", "drc");
        assertThat(PassiveSite.nameParts("")).isEmpty();
        assertThat(PassiveSite.nameParts(null)).isEmpty();
    }
}
