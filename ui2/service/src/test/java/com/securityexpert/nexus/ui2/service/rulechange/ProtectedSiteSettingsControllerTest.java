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

import com.securityexpert.nexus.ui2.persistence.rulechange.ProtectedSiteSettingsRepository;

/** Validation and normalisation of the protected sites settings. Made-up names and documentation addresses only. */
class ProtectedSiteSettingsControllerTest {

    private final InMemory repository = new InMemory();
    private List<String> chosen = List.of("Site-B");
    private final ProtectedSiteSettingsController controller = new ProtectedSiteSettingsController(repository, () -> {
        if (chosen == null) throw new IllegalStateException("settings not readable");
        return chosen;
    }, fingerprint -> "Synthetic operator");

    private static final class InMemory implements ProtectedSiteSettingsRepository {
        private Stored stored;

        @Override
        public Optional<Stored> current() {
            return Optional.ofNullable(stored);
        }

        @Override
        public boolean save(List<String> extraNetworks, int readRevision, String reason, String actor) {
            if (readRevision != (stored == null ? 0 : stored.revision())) return false;
            stored = new Stored(extraNetworks, readRevision + 1, reason, actor, Instant.EPOCH);
            return true;
        }
    }

    @Test
    void nothingStoredIsEmptyAndTheChosenLocationsAreShown() {
        Map<String, Object> body = controller.read().getBody();

        assertEquals(0, body.get("revision"));
        assertEquals(List.of(), body.get("extra_networks"));
        assertNull(body.get("reason"));
        assertEquals(List.of("Site-B"), body.get("locations"));
        assertEquals(true, body.get("locations_readable"));
    }

    @Test
    void anUnreadableChoiceIsNotShownAsNone() {
        chosen = null;

        Map<String, Object> body = controller.read().getBody();

        assertNull(body.get("locations"));
        assertEquals(false, body.get("locations_readable"));
    }

    @Test
    void networksAreNormalisedAndRepeatsAndBlankLinesDropped() {
        var answer = put(List.of("192.0.2.77/24", "", " 192.0.2.0/24", "203.0.113.5"), 0, " standby ");

        assertEquals(200, answer.status());
        assertEquals(List.of("192.0.2.0/24", "203.0.113.5/32"), repository.stored.extraNetworks());
        assertEquals("standby", repository.stored.reason());
    }

    @Test
    void unreadableNetworksNameTheirLineAndStoreNothing() {
        for (String bad : List.of("site", "192.0.2.0/33", "0.0.0.0/0", "192.0.2.1-192.0.2.9", "2001:db8::/32")) {
            var answer = put(List.of("192.0.2.0/24", bad), 0, "standby");
            assertEquals("NETWORK_NOT_READABLE", answer.body().get("reason_code"), bad);
            assertEquals(2, answer.body().get("line"), bad);
        }
        assertNull(repository.stored);
    }

    @Test
    void theReasonAndTheLimitsAreRequired() {
        assertEquals("REASON_REQUIRED", put(List.of(), 0, "  ").body().get("reason_code"));
        assertEquals("REASON_TOO_LONG", put(List.of(), 0, "x".repeat(501)).body().get("reason_code"));
        List<String> many = new ArrayList<>();
        for (int i = 0; i <= ProtectedSiteSettingsController.MAX_NETWORKS; i++) {
            many.add("198.51." + (i / 256) + "." + (i % 256));
        }
        assertEquals("TOO_MANY_NETWORKS", put(many, 0, "standby").body().get("reason_code"));
        assertNull(repository.stored);
    }

    @Test
    void aWriteOnAnOlderRevisionChangesNothing() {
        assertEquals(200, put(List.of("192.0.2.0/24"), 0, "first").status());

        var stale = put(List.of(), 0, "second");

        assertEquals(409, stale.status());
        assertEquals("first", repository.stored.reason());
    }

    private record Answer(int status, Map<String, Object> body) {
    }

    private Answer put(List<String> extras, int revision, String reason) {
        var response = controller.write(
                new ProtectedSiteSettingsController.SitesRequest(extras, revision, reason),
                new MockHttpServletRequest());
        return new Answer(response.getStatusCode().value(), response.getBody());
    }
}
