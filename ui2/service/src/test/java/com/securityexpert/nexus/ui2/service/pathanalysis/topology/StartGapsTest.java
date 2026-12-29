package com.securityexpert.nexus.ui2.service.pathanalysis.topology;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.ObjectMapper;

/** What the graph holds of a source address. Synthetic names and documentation addresses only. */
class StartGapsTest {

    private static final String ESTATE = """
            {"devices": [
              {"device_id": "dev-t04", "vendor": "check_point", "hostname": "FW-TANGO-04",
               "run": {"run_id": "run-t04", "collected_at": "2026-11-04T06:00:00Z", "contexts": [{"context": "physical",
                 "interfaces": [
                   {"name": "eth1", "addresses": [{"address": "198.51.100.1/26", "role": "member"}]},
                   {"name": "eth3", "addresses": []}],
                 "routes": [
                   {"destination": "198.51.100.0/26", "interface": "eth1", "protocol": "kernel", "kind": "CONNECTED", "active": true},
                   {"destination": "198.51.100.128/26", "interface": "eth3", "protocol": "kernel", "kind": "CONNECTED", "active": true},
                   {"destination": "203.0.113.0/26", "next_hop": "192.0.2.200", "interface": "eth3", "protocol": "static", "kind": "IP", "active": true}]}]}}
            ]}
            """;

    private static StartGaps.Found of(String address) throws IOException {
        TopologyGraph graph = TopologyBuilder.build(new TopologyInput("tps-start-gaps",
                Instant.parse("2026-11-04T08:00:00Z"), TopologyFixtures.devices(new ObjectMapper().readTree(ESTATE)),
                List.of(), "synthetic-start-gaps-salt-000000001".getBytes(StandardCharsets.UTF_8)));
        return StartGaps.of(graph, Ipv4Prefix.parseHost(address).orElseThrow().host());
    }

    @Test
    void anAttachedNetworkIsSaidWithItsLength() throws IOException {
        assertEquals("198.51.100.0/26", of("198.51.100.10").attached().orElseThrow().toString());
    }

    @Test
    void aNetworkKnownFromTheRouteTableOnlyCarriesTheMapReason() throws IOException {
        StartGaps.Found found = of("198.51.100.140");

        assertTrue(found.attached().isEmpty());
        assertEquals("198.51.100.128/26", found.unattached().orElseThrow().toString());
        assertEquals(List.of("NETWORK_ONLY_IN_ROUTE_TABLE"), found.unattachedReasons());
    }

    @Test
    void anUnplacedRouteTowardTheAddressIsNamed() throws IOException {
        StartGaps.Found found = of("203.0.113.10");

        assertTrue(found.attached().isEmpty());
        assertTrue(found.unattached().isEmpty());
        assertEquals("203.0.113.0/26", found.routed().orElseThrow().toString());
        assertEquals(1, found.unplacedReasons().size(), found.unplacedReasons().toString());
    }

    @Test
    void anUnknownAddressHasNothing() throws IOException {
        assertEquals(new StartGaps.Found(java.util.Optional.empty(), java.util.Optional.empty(), List.of(),
                java.util.Optional.empty(), List.of()), of("192.0.2.77"));
    }
}
