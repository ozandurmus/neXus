package com.securityexpert.nexus.ui2.service.pathanalysis.topology;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.ClassRead;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Request;
import com.securityexpert.nexus.ui2.persistence.topology.TopologySourceRepository.Snapshot;

/** The stored tenant and intra-group isolation reach the groups contract scope and the same-group question read. */
class StoredFabricPolicyGroupTest {

    @Test
    void tenantAndIsolationAreRead() {
        List<Map<String, String>> objects = List.of(
                object("VRF", "vrf", null, null, "enforced"),
                object("BD", "bd", "vrf", "t1", null),
                object("EPG", "epg", "bd", "t1", "enforced"),
                object("L3OUT", "out", "vrf", "t2", null),
                object("EXTERNAL_EPG", "ext", "out", "t2", null));
        var facts = StoredFabricTopologySource.facts("device-1", Optional.empty(), new Snapshot(
                Map.of(Request.A1, new ClassRead("run-1", Instant.parse("2026-12-26T06:00:00Z"), 1)),
                Map.of("ts_aci_object", objects)));

        assertEquals(Map.of("epg", "t1 enforced", "ext", "t2 null"), facts.policy().groups().stream()
                .collect(Collectors.toMap(FabricModel.Group::key, g -> g.tenantKey() + " " + g.isolation())));
    }

    private static Map<String, String> object(String kind, String key, String parent, String tenant,
            String enforcement) {
        Map<String, String> row = new LinkedHashMap<>();
        row.put("kind", kind);
        row.put("object_key", key);
        row.put("label", key);
        row.put("parent_key", parent);
        row.put("tenant_key", tenant);
        row.put("enforcement", enforcement);
        row.put("preferred_group", "no");
        return row;
    }
}
