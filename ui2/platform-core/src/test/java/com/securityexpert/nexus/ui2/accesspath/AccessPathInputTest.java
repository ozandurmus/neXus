package com.securityexpert.nexus.ui2.accesspath;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.List;
import java.util.stream.IntStream;

import org.junit.jupiter.api.Test;

class AccessPathInputTest {

    private static String code(String name, List<String> sources, List<String> destinations, String service) {
        return assertThrows(AccessPathInput.Invalid.class, () -> AccessPathInput.of(name, sources, destinations, service)).code();
    }

    private static List<String> addresses(int count) {
        return IntStream.rangeClosed(1, count).mapToObj(i -> "192.0.2." + i).toList();
    }

    @Test
    void theLimitsAreFiftySourcesTwentyDestinationsAndTwoHundredPairs() {
        List<String> one = List.of("198.51.100.20");
        assertEquals("SOURCES_INVALID", code("q", List.of(), one, "any"));
        assertEquals("SOURCES_INVALID", code("q", addresses(51), one, "any"));
        assertEquals("DESTINATIONS_INVALID", code("q", one, addresses(21), "any"));
        assertEquals("TOO_MANY_PAIRS", code("q", addresses(50), addresses(5), "any"));
        assertEquals(50, AccessPathInput.of("q", addresses(50), addresses(4), "any").sources().size());
    }

    @Test
    void onlyIpv4AddressesAndTheServiceAnyAreTaken() {
        List<String> one = List.of("198.51.100.20");
        for (String bad : List.of("192.0.2.256", "192.0.2.01", "192.0.2.0/24", "2001:db8::1", "host.example")) {
            assertFalse(AccessPathInput.isIpv4(bad), bad);
            assertEquals("SOURCES_INVALID", code("q", List.of(bad), one, "any"), bad);
        }
        assertEquals("SERVICE_NOT_SUPPORTED", code("q", one, one, "tcp:22"));
        assertEquals("NAME_INVALID", code(" ", one, one, "any"));
    }

    @Test
    void repeatedAddressesAreAskedOnce() {
        AccessPathInput input = AccessPathInput.of("q", List.of("192.0.2.1", "192.0.2.1"), List.of("198.51.100.20"), "any");
        assertEquals(List.of("192.0.2.1"), input.sources());
    }
}
