package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;
import java.util.function.Supplier;
import org.jooq.impl.DSL;

/**
 * The configured timezone of a Check Point gateway, read from its newest stored Gaia configuration
 * ({@code set timezone <region>}); nothing is collected from a device (PO 2026-11-30 B10). A policy's schedules are read in
 * a zone only when every installation target states one and all of them state the same: a missing, unreadable or differing
 * zone leaves the schedules UNKNOWN. Only the one matching line leaves the database, never the configuration text.
 *
 * <p>The lookup sits on the read path of every policy view, so it is bounded and can never fail one: a few devices per
 * statement, a statement timeout, a time budget per snapshot, and an unreadable answer is UNKNOWN (kept for a short time so a
 * broken lookup is not retried on every request). A snapshot whose lookup ran out of budget is reported as not settled, so
 * the caller does not keep it with an incomplete answer.</p>
 */
final class DeviceTimezones {
    /** How long one device's answer (a zone or none) is reused: the setting changes rarely; a changed zone reaches policy views within this time. */
    static final Duration TTL = Duration.ofMinutes(10);
    /** How long a failed lookup is reused before the device is asked again. */
    static final Duration FAILURE_TTL = Duration.ofSeconds(30);
    /** The time one snapshot read may spend asking the database; devices not answered by then leave the schedules UNKNOWN. */
    static final Duration BUDGET = Duration.ofMillis(1500);
    /** The longest one lookup statement may run in the database. */
    static final int STATEMENT_TIMEOUT_MILLIS = 1000;
    /** Devices asked in one statement. */
    static final int BATCH = 8;
    private static final String SQL = "select distinct on (device_id) device_id, "
        + "substring(sanitized_text from '(?:^|\\n)set timezone ([^\\r\\n]+)') as tz "
        + "from device_configuration_run where device_id in ({0}) and read_kind = 'show_configuration' and sanitized_text is not null "
        + "order by device_id, collected_at desc";

    /** A snapshot's zone and whether every target was answered (false: the budget ran out; do not keep the result). */
    record Read(ZoneId zone, boolean settled) {}
    private record Cached(Optional<ZoneId> zone, Instant at, Duration ttl) {}
    /** Newest stored configuration line value per device; a device without a stored line is absent from the map. */
    private final Function<List<String>, Map<String, String>> lines;
    private final Supplier<Instant> clock;
    private final Map<String, Cached> cache = new ConcurrentHashMap<>();

    DeviceTimezones(TransactionBoundary transactions) {
        this(deviceIds -> transactions.inTransaction(dsl -> {
            dsl.fetch("select set_config('statement_timeout', '" + STATEMENT_TIMEOUT_MILLIS + "', true)");
            Map<String, String> found = new HashMap<>();
            for (var row : dsl.fetch(SQL, DSL.list(deviceIds.stream().map(DSL::val).toList()))) {
                String zone = row.get("tz", String.class);
                if (zone != null) found.put(row.get("device_id", String.class), zone);
            }
            return found;
        }), Instant::now);
    }
    DeviceTimezones(Function<List<String>, Map<String, String>> lines, Supplier<Instant> clock) { this.lines = lines; this.clock = clock; }

    /** The zone every enrolled target of a Check Point snapshot states, or null (UNKNOWN) for any other case. */
    ZoneId commonZone(PolicySnapshot snapshot) { return read(snapshot).zone(); }

    Read read(PolicySnapshot snapshot) {
        var metadata = snapshot.metadata();
        if (metadata == null || !"CP".equals(metadata.vendor()) || metadata.targets().isEmpty()) return new Read(null, true);
        List<String> devices = metadata.targets().stream().map(PolicySnapshot.Target::deviceId).distinct().toList();
        boolean settled = ask(devices);
        ZoneId common = null;
        for (String deviceId : devices) {
            var cached = cache.get(deviceId);
            var zone = cached == null ? Optional.<ZoneId>empty() : cached.zone();
            if (zone.isEmpty() || (common != null && !common.equals(zone.get()))) return new Read(null, settled);
            common = zone.get();
        }
        return new Read(common, settled);
    }

    /** Fills the cache for every device without a current answer; false when the time budget ran out first. */
    private boolean ask(List<String> devices) {
        Instant started = clock.get();
        List<String> missing = new ArrayList<>();
        for (String deviceId : devices) {
            var cached = cache.get(deviceId);
            if (cached == null || !cached.at().plus(cached.ttl()).isAfter(started)) missing.add(deviceId);
        }
        for (int from = 0; from < missing.size(); from += BATCH) {
            if (!clock.get().isBefore(started.plus(BUDGET))) return false;
            var batch = missing.subList(from, Math.min(missing.size(), from + BATCH));
            Map<String, String> answers;
            Duration ttl = TTL;
            try { answers = lines.apply(List.copyOf(batch)); }
            catch (RuntimeException unreadable) { answers = Map.of(); ttl = FAILURE_TTL; }
            if (answers == null) answers = Map.of();
            if (cache.size() > 10_000) cache.clear();
            Instant now = clock.get();
            for (String deviceId : batch)
                cache.put(deviceId, new Cached(Optional.ofNullable(answers.get(deviceId)).flatMap(PolicySnapshot::configuredZone), now, ttl));
        }
        return true;
    }
}
