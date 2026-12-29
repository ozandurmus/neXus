package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository;

/** Which network rows protect for rule change jobs: as for the rule decisions, but test networks count. */
class ProtectedSitesForRuleChangesTest {

    private final IpamNetworkRepository networks = mock(IpamNetworkRepository.class);

    @Test
    void testNetworksCountHereAndStillNotForTheRuleDecisions() {
        when(networks.all()).thenReturn(List.of(
                network("192.0.2.0/25", "Site-B", "Production", false, false),
                network("192.0.2.128/25", " Site-B ", "Test", false, false),
                network("198.51.100.0/25", "Site-B", null, true, false),
                network("198.51.100.128/25", "Site-B", null, false, true),
                network("198.18.0.0/16", "Site-B", null, false, false),
                network("203.0.113.0/24", "Site-A", null, false, false)));
        var service = new ProtectedSitesService(() -> List.of("Site-B"), () -> networks);

        assertEquals(List.of("192.0.2.0/25", "192.0.2.128/25"),
                service.networksForRuleChanges().stream().map(n -> n.row().block()).toList());
        long test = 3_221_225_985L + 128; // an address of the test network 192.0.2.128/25
        assertEquals(false, service.current().covers(test, test));
    }

    @Test
    void nothingChosenReadsNothingAndAFailedReadIsNotEmpty() {
        assertEquals(List.of(), new ProtectedSitesService(List::of, () -> null).networksForRuleChanges());
        var unreadable = new ProtectedSitesService(() -> List.of("Site-B"), () -> null);

        assertThrows(IllegalStateException.class, unreadable::networksForRuleChanges);
    }

    private static IpamNetworkRepository.Network network(String block, String location, String environment,
            boolean disabled, boolean missing) {
        var attributes = new IpamNetworkRepository.Attributes(null, null, environment, null, null, null, location, null,
                null, null);
        var row = new IpamNetworkRepository.ImportRow("view", block, disabled, null, null, attributes);
        var none = IpamNetworkRepository.Assigned.NONE;
        return new IpamNetworkRepository.Network(block, "CSV", row, none, none, none, null, null, environment, null,
                Instant.EPOCH, missing ? Instant.EPOCH : null);
    }
}
