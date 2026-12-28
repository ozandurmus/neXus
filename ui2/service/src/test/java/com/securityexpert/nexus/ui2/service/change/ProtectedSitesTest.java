package com.securityexpert.nexus.ui2.service.change;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;

/** The match rule of protected sites. Documentation addresses and invented location names only. */
class ProtectedSitesTest {

    private static final ProtectedSites SITES = ProtectedSites.of(List.of("  site-b "), List.of("203.0.113.0/25"),
            List.of(network("192.0.2.0/24", "Site-B", false, false),
                    network("198.51.100.0/24", "Site-A", false, false),
                    network("198.51.100.0/25", "Site-B", true, false),
                    network("198.51.100.128/25", "Site-B", false, true)));

    private final Map<String, PolicySnapshot.PolicyObject> objects = new LinkedHashMap<>();

    @Test
    void anObjectWhollyInsideOrEqualCountsAndNamesTheNetworkAndItsLocation() {
        assertEquals(List.of(new ProtectedSites.Match("SOURCE", "h", "192.0.2.0/24", "Site-B")),
                matches(object("h", "address", "ipv4-address: 192.0.2.10"), null));
        assertEquals(List.of(new ProtectedSites.Match("DESTINATION", "n", "192.0.2.0/24", "Site-B")),
                matches(null, object("n", "address", "subnet4: 192.0.2.0", "mask-length4: 24")));
        assertEquals(1, matches(object("m", "address", "subnet4: 192.0.2.64", "subnet-mask: 255.255.255.192"), null).size());
        assertEquals(1, matches(object("p", "address", "ip-netmask: 203.0.113.0/26", "color: color1"), null).size());
        assertEquals(List.of(new ProtectedSites.Match("SOURCE", "q", "203.0.113.0/25", null)),
                matches(object("q", "address", "literal-less: x", "ip-netmask: 203.0.113.7"), null));
        assertEquals(1, matches(object("203.0.113.9", "address", "203.0.113.9"), null).size());
    }

    @Test
    void aWiderNetworkAnyANegatedCellAndAnotherSiteDoNotCount() {
        assertTrue(matches(object("wide", "address", "ip-netmask: 192.0.0.0/16"), null).isEmpty());
        assertTrue(matches(object("any", "any"), null).isEmpty());
        assertTrue(matches(object("other", "address", "ipv4-address: 198.51.100.5"), null).isEmpty(),
                "Site-A is not protected; the Site-B rows there are disabled or missing");
        object("h", "address", "ipv4-address: 192.0.2.10");
        var rule = rule(new PolicySnapshot.Cell(List.of("h"), true), new PolicySnapshot.Cell(List.of(), false));
        assertTrue(on().matches(rule).isEmpty());
    }

    @Test
    void aRangeCountsOnlyWhenBothEndsLieInOneNetwork() {
        assertEquals(1, matches(object("r", "address", "ip-range: 192.0.2.10-192.0.2.20"), null).size());
        assertEquals(1, matches(object("c", "address", "ipv4-address-first: 192.0.2.1", "ipv4-address-last: 192.0.2.255"),
                null).size());
        assertTrue(matches(object("s", "address", "ip-range: 192.0.2.250-192.0.3.5"), null).isEmpty());
    }

    @Test
    void anUnknownObjectCountsByAnAddressInItsNameAndOnlyThen() {
        assertEquals(List.of(new ProtectedSites.Match("SOURCE", "host_192.0.2.33_app", "192.0.2.0/24", "Site-B")),
                matches(unknown("host_192.0.2.33_app"), null));
        assertTrue(matches(unknown("host_198.51.100.33"), null).isEmpty());
        assertTrue(matches(unknown("app-server"), null).isEmpty());
        assertTrue(matches(unknown("v1192.0.2.33"), null).size() == 0, "digits before the address belong to another number");
        // A known content decides, whatever the name says.
        assertTrue(matches(object("old-192.0.2.5", "address", "ipv4-address: 198.51.100.9"), null).isEmpty());
    }

    @Test
    void aGroupIsJudgedByItsMembersAndTheMemberIsNamed() {
        object("inside", "address", "ipv4-address: 192.0.2.10");
        object("outside", "address", "ipv4-address: 198.51.100.10");
        objects.put("g", new PolicySnapshot.PolicyObject("g", "group-1", "address-group", List.of("outside", "inside", "g"),
                List.of(), "RESOLVED"));
        assertEquals(List.of(new ProtectedSites.Match("SOURCE", "inside", "192.0.2.0/24", "Site-B")), matches("g", null));
    }

    @Test
    void nothingStoredProtectsNothing() {
        assertTrue(ProtectedSites.of(List.of(), List.of(), List.of()).isEmpty());
        assertTrue(ProtectedSites.of(List.of("Site-C"), List.of(), List.of(network("192.0.2.0/24", "Site-B", false, false)))
                .isEmpty());
    }

    private String object(String id, String type, String... values) {
        objects.put(id, new PolicySnapshot.PolicyObject(id, id, type, List.of(), List.of(values), "RESOLVED"));
        return id;
    }

    private String unknown(String name) {
        objects.put(name, new PolicySnapshot.PolicyObject(name, name, "unresolved", List.of(), List.of(), "UNRESOLVED"));
        return name;
    }

    private ProtectedSites.OfPolicy on() {
        return SITES.new OfPolicy(new PolicySnapshot(null, List.of(), objects, List.of()));
    }

    private List<ProtectedSites.Match> matches(String source, String destination) {
        return on().matches(rule(cell(source), cell(destination)));
    }

    private static PolicySnapshot.Cell cell(String ref) {
        return new PolicySnapshot.Cell(ref == null ? List.of() : new ArrayList<>(List.of(ref)), false);
    }

    private static PolicySnapshot.Rule rule(PolicySnapshot.Cell source, PolicySnapshot.Cell destination) {
        return new PolicySnapshot.Rule("r", "u", 1, "rule", true, source, destination, cell(null), cell(null), "allow",
                "", "", Map.of());
    }

    static IpamNetworkRepository.Network network(String block, String location, boolean disabled, boolean missing) {
        var attributes = new IpamNetworkRepository.Attributes(null, null, null, null, null, null, location, null, null,
                null);
        var row = new IpamNetworkRepository.ImportRow("view", block, disabled, null, null, attributes);
        var none = IpamNetworkRepository.Assigned.NONE;
        return new IpamNetworkRepository.Network(block, "CSV", row, none, none, none, null, null, null, null,
                Instant.EPOCH, missing ? Instant.EPOCH : null);
    }
}
