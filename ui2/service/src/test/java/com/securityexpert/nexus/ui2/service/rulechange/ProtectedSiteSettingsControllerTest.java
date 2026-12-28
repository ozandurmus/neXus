package com.securityexpert.nexus.ui2.service.rulechange;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.ProtectedSiteSettingsRepository;

/** Validation and normalisation of the protected sites settings. Made-up names and documentation addresses only. */
class ProtectedSiteSettingsControllerTest {

    private final InMemory repository = new InMemory();
    private final ProtectedSiteSettingsController controller = new ProtectedSiteSettingsController(repository,
            () -> List.of(network("192.0.2.0/24", " Site-B "), network("198.51.100.0/24", "site-b"),
                    network("203.0.113.0/24", "")),
            fingerprint -> "Synthetic operator");

    private static final class InMemory implements ProtectedSiteSettingsRepository {
        private Stored stored;

        @Override
        public Optional<Stored> current() {
            return Optional.ofNullable(stored);
        }

        @Override
        public boolean save(List<String> locations, List<String> extraNetworks, int readRevision, String reason,
                String actor) {
            if (readRevision != (stored == null ? 0 : stored.revision())) return false;
            stored = new Stored(locations, extraNetworks, readRevision + 1, reason, actor, Instant.EPOCH);
            return true;
        }
    }

    @Test
    void nothingStoredIsEmptyAndTheIpamLocationsAreOfferedOnce() {
        Map<String, Object> body = controller.read().getBody();

        assertEquals(0, body.get("revision"));
        assertEquals(List.of(), body.get("locations"));
        assertNull(body.get("reason"));
        assertEquals(List.of(Map.of("name", "Site-B", "networks", 2)), body.get("available_locations"));
    }

    @Test
    void networksAreNormalisedAndRepeatsAndBlankLinesDropped() {
        var answer = put(List.of(" Site-B ", "SITE-B", ""),
                List.of("192.0.2.77/24", "", " 192.0.2.0/24", "203.0.113.5"), 0, " standby ");

        assertEquals(200, answer.status());
        assertEquals(List.of("Site-B"), repository.stored.locations());
        assertEquals(List.of("192.0.2.0/24", "203.0.113.5/32"), repository.stored.extraNetworks());
        assertEquals("standby", repository.stored.reason());
    }

    @Test
    void unreadableNetworksNameTheirLineAndStoreNothing() {
        for (String bad : List.of("site", "192.0.2.0/33", "0.0.0.0/0", "192.0.2.1-192.0.2.9", "2001:db8::/32")) {
            var answer = put(List.of(), List.of("192.0.2.0/24", bad), 0, "standby");
            assertEquals("NETWORK_NOT_READABLE", answer.body().get("reason_code"), bad);
            assertEquals(2, answer.body().get("line"), bad);
        }
        assertNull(repository.stored);
    }

    @Test
    void theReasonAndTheLimitsAreRequired() {
        assertEquals("REASON_REQUIRED", put(List.of(), List.of(), 0, "  ").body().get("reason_code"));
        assertEquals("REASON_TOO_LONG", put(List.of(), List.of(), 0, "x".repeat(501)).body().get("reason_code"));
        List<String> many = new ArrayList<>();
        for (int i = 0; i <= ProtectedSiteSettingsController.MAX_NETWORKS; i++) {
            many.add("198.51." + (i / 256) + "." + (i % 256));
        }
        assertEquals("TOO_MANY_NETWORKS", put(List.of(), many, 0, "standby").body().get("reason_code"));
        List<String> sites = java.util.stream.IntStream.range(0, 201).mapToObj(i -> "Site-" + i).toList();
        assertEquals("TOO_MANY_LOCATIONS", put(sites, List.of(), 0, "standby").body().get("reason_code"));
        assertNull(repository.stored);
    }

    @Test
    void aWriteOnAnOlderRevisionChangesNothing() {
        assertEquals(200, put(List.of("Site-B"), List.of(), 0, "first").status());

        var stale = put(List.of(), List.of(), 0, "second");

        assertEquals(409, stale.status());
        assertEquals("first", repository.stored.reason());
    }

    private record Answer(int status, Map<String, Object> body) {
    }

    private Answer put(List<String> locations, List<String> extras, int revision, String reason) {
        var response = controller.write(
                new ProtectedSiteSettingsController.SitesRequest(locations, extras, revision, reason),
                new MockHttpServletRequest());
        return new Answer(response.getStatusCode().value(), response.getBody());
    }

    private static IpamNetworkRepository.Network network(String block, String location) {
        var attributes = new IpamNetworkRepository.Attributes(null, null, null, null, null, null, location, null, null,
                null);
        var row = new IpamNetworkRepository.ImportRow("view", block, false, null, null, attributes);
        var none = IpamNetworkRepository.Assigned.NONE;
        return new IpamNetworkRepository.Network(block, "CSV", row, none, none, none, null, null, null, null,
                Instant.EPOCH, null);
    }
}
