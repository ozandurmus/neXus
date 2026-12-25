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
    void onlyIpv4AddressesAndTheServicesAnyOrOnePortAreTaken() {
        List<String> one = List.of("198.51.100.20");
        for (String bad : List.of("192.0.2.256", "192.0.2.01", "192.0.2.0/24", "2001:db8::1", "host.example")) {
            assertFalse(AccessPathInput.isIpv4(bad), bad);
            assertEquals("SOURCES_INVALID", code("q", List.of(bad), one, "any"), bad);
        }
        for (String bad : List.of("tcp:0", "tcp:65536", "icmp:8", "tcp:22-23", "tcp:22&x=1", "22")) {
            assertEquals("SERVICE_NOT_SUPPORTED", code("q", one, one, bad), bad);
        }
        assertEquals("tcp:443", AccessPathInput.of("q", one, one, "TCP:443").service());
        assertEquals("udp:53", AccessPathInput.of("q", one, one, "udp:53").service());
        assertEquals("any", AccessPathInput.of("q", one, one, " ").service());
        assertEquals("NAME_INVALID", code(" ", one, one, "any"));
    }

    @Test
    void repeatedAddressesAreAskedOnce() {
        AccessPathInput input = AccessPathInput.of("q", List.of("192.0.2.1", "192.0.2.1"), List.of("198.51.100.20"), "any");
        assertEquals(List.of("192.0.2.1"), input.sources());
    }

    // ------------------------------------------------------------------ pasted lines

    private static final AccessPathInput.Access HTTPS =
            new AccessPathInput.Access("192.0.2.10", "198.51.100.20", "tcp:443");

    @Test
    void aLineIsReadInAnyLayout() {
        for (String line : List.of("192.0.2.10 198.51.100.20 TCP 443", "192.0.2.10\t198.51.100.20\ttcp/443",
                "192.0.2.10;198.51.100.20;443;TCP", "from 192.0.2.10 to 198.51.100.20 on 443/tcp", "tcp443 192.0.2.10 198.51.100.20",
                "1) 192.0.2.10/32 -> 198.51.100.20 TCP-443")) {
            assertEquals(List.of(HTTPS), AccessPathInput.ofLines("q", line).accesses(), line);
        }
    }

    @Test
    void theWordAnyAsksEveryServiceAndANumberBesideItIsNotRead() {
        AccessPathInput input = AccessPathInput.ofLines("q",
                "192.0.2.10 198.51.100.20 any\n192.0.2.10 198.51.100.20 any 443\n192.0.2.10 198.51.100.21 company");
        assertEquals(List.of(new AccessPathInput.Access("192.0.2.10", "198.51.100.20", "any")), input.accesses());
        assertEquals(List.of(2, 3), input.unreadableLines());
    }

    @Test
    void anUnreadableLineIsNamedByItsNumberAndNeverDropped() {
        String text = String.join("\n", "# synthetic request", "192.0.2.10 198.51.100.20 TCP 443", "",
                "192.0.2.10 198.51.100.20", "192.0.2.10 TCP 443", "192.0.2.0/24 198.51.100.20 TCP 443",
                "192.0.2.10 198.51.100.20 TCP 80,443", "192.0.2.10 198.51.100.20 80,443 tcp", "192.0.2.10 198.51.100.20 TCP 80-90",
                "192.0.2.10 198.51.100.20 TCP 443 UDP 53", "192.0.2.10 198.51.100.20 TCP 70000",
                "192.0.2.999 198.51.100.20 TCP 443", "192.0.2.10 198.51.100.20 UDP 53");
        AccessPathInput input = AccessPathInput.ofLines("q", text);
        assertEquals(List.of(4, 5, 6, 7, 8, 9, 10, 11, 12), input.unreadableLines());
        assertEquals(List.of(HTTPS, new AccessPathInput.Access("192.0.2.10", "198.51.100.20", "udp:53")), input.accesses());
        assertEquals("lines", input.service());
        assertEquals(List.of("192.0.2.10"), input.sources());
    }

    @Test
    void atMostTwoHundredAccessesAndARepeatedOneIsAskedOnce() {
        String two = "192.0.2.10 198.51.100.20 tcp 443\n192.0.2.10 198.51.100.20 443/TCP";
        assertEquals(1, AccessPathInput.ofLines("q", two).accesses().size());
        assertEquals("tcp:443", AccessPathInput.ofLines("q", two).service());
        String many = IntStream.rangeClosed(1, 201).mapToObj(port -> "192.0.2.10 198.51.100.20 tcp " + port)
                .collect(java.util.stream.Collectors.joining("\n"));
        assertEquals("TOO_MANY_PAIRS",
                assertThrows(AccessPathInput.Invalid.class, () -> AccessPathInput.ofLines("q", many)).code());
        AccessPathInput.Invalid none =
                assertThrows(AccessPathInput.Invalid.class, () -> AccessPathInput.ofLines("q", "nothing here"));
        assertEquals("NO_ACCESS_READ", none.code());
        assertEquals("No line could be read. Unreadable lines: 1.", none.getMessage());
    }
}
