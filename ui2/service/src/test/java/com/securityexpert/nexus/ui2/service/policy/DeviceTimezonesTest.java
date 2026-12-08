package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;

/**
 * The gateway timezone a Check Point policy's schedules are read in: stored configuration only, else UNKNOWN (null). The request
 * path ({@code commonZone}) reads memory only; the background pass ({@code refresh}) is what asks the database.
 */
class DeviceTimezonesTest {
    private static final Instant T0 = Instant.parse("2026-11-28T00:00:00Z");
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
        }, () -> T0);
    }
    /** The zone after the request path asked and one background pass ran. */
    private static ZoneId zoneAfterPass(DeviceTimezones zones, PolicySnapshot snapshot) {
        zones.commonZone(snapshot, () -> true);
        zones.refresh();
        return zones.commonZone(snapshot, () -> true);
    }

    @Test void aStoredGatewayTimezoneIsTheZoneOnceThePassLoadedIt() {
        assertEquals(ZoneId.of("Europe/Istanbul"), zoneAfterPass(zones(Map.of("device-1", "Europe/Istanbul")), snapshot("CP", "device-1")));
    }
    @Test void aDeviceNotLoadedYetIsUnknownAndTheRequestNeverAsksTheDatabase() {
        var reads = new AtomicInteger();
        var zones = new DeviceTimezones(ids -> { reads.incrementAndGet(); return Map.of("device-1", "Europe/Istanbul"); }, () -> T0);
        for (int n = 0; n < 5; n++) assertNull(zones.commonZone(snapshot("CP", "device-1"), () -> true));
        assertEquals(0, reads.get(), "the request path is memory only");
        assertTrue(zones.refresh());
        assertEquals(1, reads.get());
        assertEquals(ZoneId.of("Europe/Istanbul"), zones.commonZone(snapshot("CP", "device-1"), () -> true));
        assertEquals(1, reads.get());
    }
    @Test void aGaiaRegionWithSpacesAroundTheSlashIsTheZone() {
        assertEquals(ZoneId.of("Europe/Istanbul"), zoneAfterPass(zones(Map.of("device-1", "Europe / Istanbul ")), snapshot("CP", "device-1")));
    }
    @Test void noStoredTimezoneIsUnknown() {
        assertNull(zoneAfterPass(zones(Map.of()), snapshot("CP", "device-1")));
        assertNull(zoneAfterPass(zones(Map.of("device-1", "04")), snapshot("CP", "device-1")), "a vendor index is not a region id");
        assertNull(zoneAfterPass(zones(Map.of("device-1", "Europe/Istanbul")), snapshot("CP")), "no installation target, no proof");
    }
    @Test void everyTargetMustStateTheSameZone() {
        var stored = new HashMap<String, String>(Map.of("device-1", "Europe/Istanbul", "device-2", "Europe/Istanbul"));
        assertEquals(ZoneId.of("Europe/Istanbul"), zoneAfterPass(zones(stored), snapshot("CP", "device-1", "device-2")));
        stored.put("device-2", "Europe/Berlin");
        assertNull(zoneAfterPass(zones(stored), snapshot("CP", "device-1", "device-2")), "targets in different zones");
        stored.remove("device-2");
        assertNull(zoneAfterPass(zones(stored), snapshot("CP", "device-1", "device-2")), "one target without a stored zone");
    }
    @Test void onlyCheckPointSnapshotsAreRead() {
        var reads = new AtomicInteger();
        var zones = new DeviceTimezones(ids -> { reads.incrementAndGet(); return Map.of("device-1", "Europe/Istanbul"); }, () -> T0);
        assertNull(zones.commonZone(snapshot("PAN", "device-1"), () -> true));
        assertNull(zones.commonZone(snapshot("ASA", "device-1"), () -> true));
        assertFalse(zones.refresh(), "nothing was wanted");
        assertEquals(0, reads.get());
    }
    @Test void aPolicyWithoutTimeObjectsNeverAsksForAConfiguration() {
        var reads = new AtomicInteger();
        var zones = new DeviceTimezones(ids -> { reads.incrementAndGet(); return Map.of(); }, () -> T0);
        assertNull(zones.commonZone(snapshot("CP", "device-1"), () -> false));
        assertFalse(zones.refresh());
        assertEquals(0, reads.get());
    }
    @Test void anUnreadableConfigurationIsUnknownNotAnError() {
        var zones = new DeviceTimezones(ids -> { throw new IllegalStateException("denied"); }, () -> T0);
        assertNull(zoneAfterPass(zones, snapshot("CP", "device-1")));
        assertNull(zoneAfterPass(new DeviceTimezones(ids -> null, () -> T0), snapshot("CP", "device-1")), "no answer at all is UNKNOWN too");
    }
    @Test void aFailedLookupIsNotRepeatedEveryPassButRetriedLater() {
        var reads = new AtomicInteger();
        var now = new AtomicReference<>(T0);
        var zones = new DeviceTimezones(ids -> { reads.incrementAndGet(); throw new IllegalStateException("timeout"); }, now::get);
        zoneAfterPass(zones, snapshot("CP", "device-1"));
        zoneAfterPass(zones, snapshot("CP", "device-1"));
        assertEquals(1, reads.get());
        now.set(now.get().plus(DeviceTimezones.FAILURE_TTL).plusSeconds(1));
        zoneAfterPass(zones, snapshot("CP", "device-1"));
        assertEquals(2, reads.get());
    }
    @Test void aFailedRefreshKeepsTheZoneAnEarlierPassFound() {
        var now = new AtomicReference<>(T0);
        var fail = new java.util.concurrent.atomic.AtomicBoolean();
        var zones = new DeviceTimezones(ids -> { if (fail.get()) throw new IllegalStateException("timeout"); return Map.of("device-1", "Europe/Istanbul"); }, now::get);
        assertEquals(ZoneId.of("Europe/Istanbul"), zoneAfterPass(zones, snapshot("CP", "device-1")));
        now.set(now.get().plus(DeviceTimezones.TTL).plusSeconds(1));
        fail.set(true);
        assertEquals(ZoneId.of("Europe/Istanbul"), zoneAfterPass(zones, snapshot("CP", "device-1")), "a slow or failed pass changes nothing visible");
    }
    @Test void answersAreReusedForTheTtlOnlyAndRefreshedOnlyWhenWanted() {
        var reads = new AtomicInteger();
        var now = new AtomicReference<>(T0);
        var zones = new DeviceTimezones(ids -> { reads.incrementAndGet(); return Map.of("device-1", "Europe/Istanbul"); }, now::get);
        zoneAfterPass(zones, snapshot("CP", "device-1")); zoneAfterPass(zones, snapshot("CP", "device-1"));
        assertEquals(1, reads.get());
        now.set(now.get().plus(DeviceTimezones.TTL).plusSeconds(1));
        assertFalse(zones.refresh(), "a stale answer nobody asks about is not read again");
        assertEquals(ZoneId.of("Europe/Istanbul"), zones.commonZone(snapshot("CP", "device-1"), () -> true), "a stale answer is still served");
        assertTrue(zones.refresh());
        assertEquals(2, reads.get());
    }
    @Test void devicesAreAskedInBatchesAndAPassIsLimited() {
        var statements = new ArrayList<Integer>();
        var zones = new DeviceTimezones(ids -> { statements.add(ids.size()); var all = new HashMap<String, String>(); ids.forEach(id -> all.put(id, "Europe/Istanbul")); return all; }, () -> T0);
        var devices = IntStream.range(0, 20).mapToObj(n -> "device-" + n).toArray(String[]::new);
        assertEquals(ZoneId.of("Europe/Istanbul"), zoneAfterPass(zones, snapshot("CP", devices)));
        assertEquals(List.of(DeviceTimezones.BATCH, DeviceTimezones.BATCH, 20 - 2 * DeviceTimezones.BATCH), statements);
        var many = IntStream.range(0, DeviceTimezones.PASS_LIMIT + 10).mapToObj(n -> "gateway-" + n).toArray(String[]::new);
        var asked = new ArrayList<String>();
        var limited = new DeviceTimezones(ids -> { asked.addAll(ids); var all = new HashMap<String, String>(); ids.forEach(id -> all.put(id, "Europe/Istanbul")); return all; }, () -> T0);
        limited.commonZone(snapshot("CP", many), () -> true);
        limited.refresh();
        assertEquals(DeviceTimezones.PASS_LIMIT, asked.size());
        assertNull(limited.commonZone(snapshot("CP", many), () -> true), "the devices beyond the limit are UNKNOWN until the next pass");
        limited.refresh();
        assertEquals(many.length, new HashSet<>(asked).size());
        assertEquals(ZoneId.of("Europe/Istanbul"), limited.commonZone(snapshot("CP", many), () -> true));
    }
    @Test void aPassThatRunsOutOfBudgetStopsAndTheNextOneContinues() {
        var now = new AtomicReference<>(T0);
        var asked = new ArrayList<String>();
        var zones = new DeviceTimezones(ids -> { asked.addAll(ids); now.set(now.get().plus(DeviceTimezones.PASS_BUDGET)); var all = new HashMap<String, String>(); ids.forEach(id -> all.put(id, "Europe/Istanbul")); return all; }, now::get);
        var devices = IntStream.range(0, 20).mapToObj(n -> "device-" + n).toArray(String[]::new);
        zones.commonZone(snapshot("CP", devices), () -> true);
        zones.refresh();
        assertEquals(DeviceTimezones.BATCH, asked.size(), "every statement used the whole budget: one batch per pass");
        assertNull(zones.commonZone(snapshot("CP", devices), () -> true));
        for (int round = 0; round < 3; round++) { zones.refresh(); zones.commonZone(snapshot("CP", devices), () -> true); }
        assertEquals(20, new HashSet<>(asked).size(), "progress is kept between passes");
        assertEquals(ZoneId.of("Europe/Istanbul"), zones.commonZone(snapshot("CP", devices), () -> true));
    }
    @Test void onePassRunsAtATime() throws Exception {
        var inside = new java.util.concurrent.CountDownLatch(1);
        var release = new java.util.concurrent.CountDownLatch(1);
        var zones = new DeviceTimezones(ids -> {
            inside.countDown();
            try { release.await(5, java.util.concurrent.TimeUnit.SECONDS); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
            return Map.of();
        }, () -> T0);
        zones.commonZone(snapshot("CP", "device-1"), () -> true);
        var pass = java.util.concurrent.CompletableFuture.supplyAsync(zones::refresh);
        assertTrue(inside.await(5, java.util.concurrent.TimeUnit.SECONDS));
        assertFalse(zones.refresh(), "a second pass does not start while one runs");
        release.countDown();
        assertTrue(pass.get(5, java.util.concurrent.TimeUnit.SECONDS));
    }
}
