package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;
import java.time.Instant;
import java.time.ZoneId;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;

/** The gateway timezone a Check Point policy's schedules are read in: stored configuration only, else UNKNOWN (null). */
class DeviceTimezonesTest {
    private static PolicySnapshot snapshot(String vendor, String... deviceIds) {
        var targets = Arrays.stream(deviceIds).map(id -> new Target(id, "FW-TANGO-04", "", "UNKNOWN")).toList();
        return new PolicySnapshot(new Metadata("policy-1", "source-1", "MGR-BRAVO-01", vendor, "domain-1", "DOM-TANGO-01", "POL-ALPHA-01",
            "2026-11-28T00:00:00Z", "artifact-1", targets), List.of(), Map.of());
    }
    private static DeviceTimezones zones(Map<String, String> stored) {
        return new DeviceTimezones(ids -> {
            var found = new HashMap<String, String>();
            ids.forEach(id -> { if (stored.containsKey(id)) found.put(id, stored.get(id)); });
            return found;
        }, Instant::now);
    }

    @Test void aStoredGatewayTimezoneIsTheZone() {
        assertEquals(ZoneId.of("Europe/Istanbul"), zones(Map.of("device-1", "Europe/Istanbul")).commonZone(snapshot("CP", "device-1")));
    }
    @Test void aGaiaRegionWithSpacesAroundTheSlashIsTheZone() {
        assertEquals(ZoneId.of("Europe/Istanbul"), zones(Map.of("device-1", "Europe / Istanbul ")).commonZone(snapshot("CP", "device-1")));
    }
    @Test void noStoredTimezoneIsUnknown() {
        assertNull(zones(Map.of()).commonZone(snapshot("CP", "device-1")));
        assertNull(zones(Map.of("device-1", "04")).commonZone(snapshot("CP", "device-1")), "a vendor index is not a region id");
        assertNull(zones(Map.of("device-1", "Europe/Istanbul")).commonZone(snapshot("CP")), "no installation target, no proof");
    }
    @Test void everyTargetMustStateTheSameZone() {
        var stored = new HashMap<String, String>(Map.of("device-1", "Europe/Istanbul", "device-2", "Europe/Istanbul"));
        assertEquals(ZoneId.of("Europe/Istanbul"), zones(stored).commonZone(snapshot("CP", "device-1", "device-2")));
        stored.put("device-2", "Europe/Berlin");
        assertNull(zones(stored).commonZone(snapshot("CP", "device-1", "device-2")), "targets in different zones");
        stored.remove("device-2");
        assertNull(zones(stored).commonZone(snapshot("CP", "device-1", "device-2")), "one target without a stored zone");
    }
    @Test void onlyCheckPointSnapshotsAreRead() {
        var reads = new AtomicInteger();
        var zones = new DeviceTimezones(ids -> { reads.incrementAndGet(); return Map.of("device-1", "Europe/Istanbul"); }, Instant::now);
        assertNull(zones.commonZone(snapshot("PAN", "device-1")));
        assertNull(zones.commonZone(snapshot("ASA", "device-1")));
        assertEquals(0, reads.get());
    }
    @Test void anUnreadableConfigurationIsUnknownNotAnError() {
        var zones = new DeviceTimezones(ids -> { throw new IllegalStateException("denied"); }, Instant::now);
        assertNull(zones.commonZone(snapshot("CP", "device-1")));
        assertTrue(zones.read(snapshot("CP", "device-1")).settled(), "a failed lookup is a final UNKNOWN, not a reason to parse again");
        assertNull(new DeviceTimezones(ids -> null, Instant::now).commonZone(snapshot("CP", "device-1")), "no answer at all is UNKNOWN too");
    }
    @Test void aFailedLookupIsNotRepeatedOnEveryRequestButRetriedLater() {
        var reads = new AtomicInteger();
        var now = new java.util.concurrent.atomic.AtomicReference<>(Instant.parse("2026-11-28T00:00:00Z"));
        var zones = new DeviceTimezones(ids -> { reads.incrementAndGet(); throw new IllegalStateException("timeout"); }, now::get);
        zones.commonZone(snapshot("CP", "device-1")); zones.commonZone(snapshot("CP", "device-1"));
        assertEquals(1, reads.get());
        now.set(now.get().plus(DeviceTimezones.FAILURE_TTL).plusSeconds(1));
        zones.commonZone(snapshot("CP", "device-1"));
        assertEquals(2, reads.get());
    }
    @Test void answersAreReusedForTheTtlOnly() {
        var reads = new AtomicInteger();
        var now = new java.util.concurrent.atomic.AtomicReference<>(Instant.parse("2026-11-28T00:00:00Z"));
        var zones = new DeviceTimezones(ids -> { reads.incrementAndGet(); return Map.of("device-1", "Europe/Istanbul"); }, now::get);
        zones.commonZone(snapshot("CP", "device-1")); zones.commonZone(snapshot("CP", "device-1"));
        assertEquals(1, reads.get());
        now.set(now.get().plus(DeviceTimezones.TTL).plusSeconds(1));
        zones.commonZone(snapshot("CP", "device-1"));
        assertEquals(2, reads.get());
    }
    @Test void devicesAreAskedInBatchesNotOneByOne() {
        var statements = new java.util.ArrayList<Integer>();
        var zones = new DeviceTimezones(ids -> { statements.add(ids.size()); var all = new HashMap<String, String>(); ids.forEach(id -> all.put(id, "Europe/Istanbul")); return all; }, Instant::now);
        var devices = IntStream.range(0, 20).mapToObj(n -> "device-" + n).toArray(String[]::new);
        assertEquals(ZoneId.of("Europe/Istanbul"), zones.commonZone(snapshot("CP", devices)));
        assertEquals(List.of(DeviceTimezones.BATCH, DeviceTimezones.BATCH, 20 - 2 * DeviceTimezones.BATCH), statements);
    }
    @Test void aSnapshotThatRunsOutOfTimeIsUnknownAndNotSettledThenContinuesFromWhereItStopped() {
        var now = new java.util.concurrent.atomic.AtomicReference<>(Instant.parse("2026-11-28T00:00:00Z"));
        var asked = new java.util.ArrayList<String>();
        // Every statement "takes" the whole budget: only the first batch is answered in one read.
        var zones = new DeviceTimezones(ids -> { asked.addAll(ids); now.set(now.get().plus(DeviceTimezones.BUDGET)); var all = new HashMap<String, String>(); ids.forEach(id -> all.put(id, "Europe/Istanbul")); return all; }, now::get);
        var devices = IntStream.range(0, 20).mapToObj(n -> "device-" + n).toArray(String[]::new);
        var first = zones.read(snapshot("CP", devices));
        assertNull(first.zone(), "devices not asked in time leave the schedules UNKNOWN");
        assertFalse(first.settled(), "an incomplete answer is not kept with the snapshot");
        assertEquals(DeviceTimezones.BATCH, asked.size());
        for (int round = 0; round < 3; round++) zones.read(snapshot("CP", devices));
        var last = zones.read(snapshot("CP", devices));
        assertEquals(20, new HashSet<>(asked).size(), "progress is kept between reads");
        assertTrue(last.settled());
        assertEquals(ZoneId.of("Europe/Istanbul"), last.zone());
    }
}
