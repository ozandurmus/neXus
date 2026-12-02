package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * The configured timezone of a Check Point gateway, read from its newest stored Gaia configuration
 * ({@code set timezone <region>}); nothing is collected from a device (PO 2026-11-30 B10). A policy's schedules are read in
 * a zone only when every installation target states one and all of them state the same: a missing, unreadable or differing
 * zone leaves the schedules UNKNOWN. Only the one matching line leaves the database, never the configuration text.
 */
final class DeviceTimezones {
    /** How long one device's answer is reused: a changed timezone setting reaches policy views within a minute. */
    static final Duration TTL = Duration.ofSeconds(60);
    private static final String SQL = "select substring(sanitized_text from '(?:^|\\n)set timezone ([^ \\r\\n]+)') as tz "
        + "from device_configuration_run where device_id = {0} and read_kind = 'show_configuration' and sanitized_text is not null "
        + "order by collected_at desc limit 1";

    private record Cached(Optional<ZoneId> zone, Instant at) {}
    private final Function<String, Optional<String>> text;
    private final Supplier<Instant> clock;
    private final Map<String, Cached> cache = new ConcurrentHashMap<>();

    DeviceTimezones(TransactionBoundary transactions) {
        this(deviceId -> transactions.inTransaction(dsl -> dsl.fetchOptional(SQL, deviceId)
            .map(row -> row.get("tz", String.class))), Instant::now);
    }
    DeviceTimezones(Function<String, Optional<String>> text, Supplier<Instant> clock) { this.text = text; this.clock = clock; }

    /** The zone every enrolled target of a Check Point snapshot states, or null (UNKNOWN) for any other case. */
    ZoneId commonZone(PolicySnapshot snapshot) {
        var metadata = snapshot.metadata();
        if (metadata == null || !"CP".equals(metadata.vendor()) || metadata.targets().isEmpty()) return null;
        ZoneId common = null;
        for (String deviceId : metadata.targets().stream().map(PolicySnapshot.Target::deviceId).distinct().toList()) {
            var zone = zone(deviceId);
            if (zone.isEmpty() || (common != null && !common.equals(zone.get()))) return null;
            common = zone.get();
        }
        return common;
    }

    private Optional<ZoneId> zone(String deviceId) {
        Instant now = clock.get();
        var cached = cache.get(deviceId);
        if (cached != null && cached.at().plus(TTL).isAfter(now)) return cached.zone();
        Optional<ZoneId> zone;
        try { zone = text.apply(deviceId).flatMap(PolicySnapshot::configuredZone); }
        catch (RuntimeException unreadable) { zone = Optional.empty(); }
        if (cache.size() > 10_000) cache.clear();
        cache.put(deviceId, new Cached(zone, now));
        return zone;
    }
}
