package com.securityexpert.nexus.ui2.service.eventtrigger.binding;

import com.securityexpert.nexus.ui2.service.eventtrigger.binding.UnenrolledTrafficCounter.AddressClass;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.UnenrolledTrafficCounter.BucketKey;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class UnenrolledTrafficCounterTest {

    @Test
    void classifiesRfc1918OtherIpv4AndIpv6Accurately() throws Exception {
        for (String rfc1918 : List.of(
                "10.0.0.1", "10.255.255.254",
                "172.16.0.1", "172.20.10.5", "172.31.255.254",
                "192.168.0.1", "192.168.255.254")) {
            assertEquals(AddressClass.RFC1918,
                    UnenrolledTrafficCounter.classify(InetAddress.getByName(rfc1918)),
                    "Expected RFC1918 for " + rfc1918);
        }

        for (String otherIpv4 : List.of(
                "198.51.100.1", "198.51.100.42", "203.0.113.9",
                "172.15.255.255", "172.32.0.0",
                "192.167.255.255", "192.169.0.0",
                "100.64.0.1", "127.0.0.1")) {
            assertEquals(AddressClass.OTHER_IPV4,
                    UnenrolledTrafficCounter.classify(InetAddress.getByName(otherIpv4)),
                    "Expected OTHER_IPV4 for " + otherIpv4);
        }

        for (String ipv6 : List.of("2001:db8::1", "2001:db8::cafe", "fe80::1", "::1")) {
            assertEquals(AddressClass.IPV6,
                    UnenrolledTrafficCounter.classify(InetAddress.getByName(ipv6)),
                    "Expected IPV6 for " + ipv6);
        }
    }

    @Test
    void aggregatesHourlyCountsAndNeverExposesIpAddressesInSnapshotOrToString() throws Exception {
        Instant hour1 = Instant.parse("2026-11-27T10:00:00Z");
        Instant hour1Mid = Instant.parse("2026-11-27T10:37:45Z");
        Instant hour2 = Instant.parse("2026-11-27T11:00:00Z");
        Instant hour2Late = Instant.parse("2026-11-27T11:59:59Z");

        UnenrolledTrafficCounter counter =
                new UnenrolledTrafficCounter(Clock.fixed(hour1Mid, ZoneOffset.UTC));

        List<String> recordedIps = List.of(
                "10.23.45.67",
                "172.16.88.99",
                "192.168.77.88",
                "198.51.100.42",
                "2001:db8::1"
        );

        assertEquals(AddressClass.RFC1918, counter.recordDrop(InetAddress.getByName("10.23.45.67")));
        assertEquals(AddressClass.RFC1918, counter.recordDrop(InetAddress.getByName("172.16.88.99"), hour1));
        assertEquals(AddressClass.RFC1918, counter.recordDrop(InetAddress.getByName("192.168.77.88"), hour2Late));
        assertEquals(AddressClass.OTHER_IPV4, counter.recordDrop(InetAddress.getByName("198.51.100.42"), hour1Mid));
        assertEquals(AddressClass.IPV6, counter.recordDrop(InetAddress.getByName("2001:db8::1"), hour1Mid));

        assertEquals(2L, counter.count(hour1, AddressClass.RFC1918));
        assertEquals(1L, counter.count(hour2, AddressClass.RFC1918));
        assertEquals(1L, counter.count(hour1, AddressClass.OTHER_IPV4));
        assertEquals(1L, counter.count(hour1, AddressClass.IPV6));
        assertEquals(0L, counter.count(hour2, AddressClass.IPV6));
        assertEquals(3L, counter.totalForClass(AddressClass.RFC1918));

        Map<BucketKey, Long> snapshot = counter.snapshot();
        assertEquals(4, snapshot.size());
        assertEquals(2L, snapshot.get(new BucketKey(hour1, AddressClass.RFC1918)));
        assertEquals(1L, snapshot.get(new BucketKey(hour2, AddressClass.RFC1918)));
        assertEquals(1L, snapshot.get(new BucketKey(hour1, AddressClass.OTHER_IPV4)));
        assertEquals(1L, snapshot.get(new BucketKey(hour1, AddressClass.IPV6)));

        String snapshotText = snapshot.toString();
        String counterText = counter.toString();
        for (String ip : recordedIps) {
            assertFalse(snapshotText.contains(ip), "Snapshot must not contain IP: " + ip);
            assertFalse(counterText.contains(ip), "toString must not contain IP: " + ip);
        }
        assertFalse(counterText.contains("198.51.100"));
        assertFalse(counterText.contains("10.23.45"));
        assertFalse(counterText.contains("172.16.88"));
        assertFalse(counterText.contains("192.168.77"));
        assertFalse(counterText.contains("2001:db8"));

        Map<BucketKey, Long> drained = counter.drainSnapshot();
        assertEquals(snapshot, drained);
        assertTrue(counter.snapshot().isEmpty());
    }
}
