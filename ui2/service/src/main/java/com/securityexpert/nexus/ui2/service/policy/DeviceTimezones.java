package com.securityexpert.nexus.ui2.service.policy;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BooleanSupplier;
import java.util.function.Function;
import java.util.function.Supplier;
import org.jooq.impl.DSL;

/**
 * The configured timezone of a Check Point gateway, read from its newest stored Gaia configuration
 * ({@code set timezone <region>}); nothing is collected from a device (PO 2026-11-30 B10). A policy's schedules are read in
 * a zone only when every installation target states one and all of them state the same: a missing, unreadable, differing or
 * not yet loaded zone leaves the schedules UNKNOWN (26 h expiry margin). Only the one matching line leaves the database, never
 * the configuration text.
 *
 * <p><b>The request path is memory only.</b> {@link #commonZone} reads an in-memory map device id to zone and never touches the
 * database, a lock held by a query, or the configuration text (the stored text of one gateway is megabytes). A device the map
 * does not hold yet is UNKNOWN, and the request only notes that the device is wanted. The map is filled by {@link #refresh},
 * one background pass at a time (single flight; the scheduled bean {@link PolicyScheduleZoneRefresher} calls it): wanted devices
 * first, then devices whose answer is older than {@link #TTL}, at most {@link #PASS_LIMIT} devices per pass, {@link #BATCH}
 * devices per statement, a statement timeout, and a time budget per pass. The pass runs its own connection and transaction
 * (a {@link TransactionBoundary} call is one transaction on a connection of its own, never the caller's), so a statement
 * that times out can only abort the pass. A failed or slow pass changes nothing visible but a zone staying UNKNOWN.</p>
 *
 * <p>The pass cadence, limits and TTL are internal cache timing, not operator values.</p>
 */
final class DeviceTimezones {
    /** How long one device's answer (a zone or none) is current; an older one is still served and queued for a new read. */
    static final Duration TTL = Duration.ofMinutes(10);
    /** How long a failed read waits before the device is asked again. */
    static final Duration FAILURE_TTL = Duration.ofSeconds(30);
    /** The time one pass may spend asking the database; devices not reached stay as they are and are asked by the next pass. */
    static final Duration PASS_BUDGET = Duration.ofSeconds(20);
    /** The longest one lookup statement may run in the database. */
    static final int STATEMENT_TIMEOUT_MILLIS = 1000;
    /** Devices asked in one statement. */
    static final int BATCH = 8;
    /** Devices asked in one pass. */
    static final int PASS_LIMIT = 64;
    /** Devices remembered as wanted between two passes; more are dropped and re-noted by the next request that needs them. */
    static final int WANTED_LIMIT = 10_000;
    /** An answer not refreshed for a day (nobody needed the device) is dropped by a pass. */
    static final Duration IDLE_EVICTION = Duration.ofHours(24);
    // The newest stored configuration of each device is chosen by key columns only; the text is then read for that one row, so the
    // line search never runs over older stored configurations.
    private static final String SQL = "select n.device_id, substring(r.sanitized_text from '(?:^|\\n)set timezone ([^\\r\\n]+)') as tz "
        + "from (select distinct on (device_id) device_id, run_id from device_configuration_run "
        + "where device_id in ({0}) and read_kind = 'show_configuration' and sanitized_text is not null "
        + "order by device_id, collected_at desc) n join device_configuration_run r on r.run_id = n.run_id";

    /** What the map holds for one device. {@code loaded=false}: never answered (a failed first read), UNKNOWN. */
    private record Entry(Optional<ZoneId> zone, boolean loaded, Instant loadedAt, Instant nextAttempt) {}
    /** Newest stored configuration line value per device; a device without a stored line is absent from the map. */
    private final Function<List<String>, Map<String, String>> lines;
    private final Supplier<Instant> clock;
    private final Map<String, Entry> zones = new ConcurrentHashMap<>();
    private final Set<String> wanted = ConcurrentHashMap.newKeySet();
    private final AtomicBoolean running = new AtomicBoolean();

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

    /**
     * The zone every installation target of a Check Point snapshot states, or null (UNKNOWN) for any other case, including a
     * device not loaded yet. Memory only. {@code carriesSchedule} is asked only when a device is missing or stale, to decide
     * whether the policy is worth a read at all (a policy without time objects never asks for a configuration).
     */
    ZoneId commonZone(PolicySnapshot snapshot, BooleanSupplier carriesSchedule) {
        var metadata = snapshot.metadata();
        if (metadata == null || !"CP".equals(metadata.vendor()) || metadata.targets().isEmpty()) return null;
        List<String> devices = metadata.targets().stream().map(PolicySnapshot.Target::deviceId).distinct().toList();
        Instant now = clock.get();
        ZoneId common = null;
        boolean decided = false, unknown = false, interest = false;
        for (String deviceId : devices) {
            var entry = zones.get(deviceId);
            if (entry == null || !entry.loaded() || !entry.loadedAt().plus(TTL).isAfter(now)) interest = true;
            Optional<ZoneId> zone = entry == null || !entry.loaded() ? Optional.empty() : entry.zone();
            if (zone.isEmpty() || (decided && !common.equals(zone.get()))) unknown = true;
            else { common = zone.get(); decided = true; }
        }
        if (interest && carriesSchedule.getAsBoolean()) note(devices);
        return unknown ? null : common;
    }

    private void note(List<String> devices) {
        for (String deviceId : devices) {
            if (wanted.size() >= WANTED_LIMIT) return;
            wanted.add(deviceId);
        }
    }

    /**
     * One background pass; false when another pass is running (single flight) or nothing was due. Never throws: a statement
     * that fails or times out marks its devices for a later retry and leaves every answer already held as it is.
     */
    boolean refresh() {
        if (!running.compareAndSet(false, true)) return false;
        try {
            Instant started = clock.get();
            var due = due(started);
            if (due.isEmpty()) return false;
            for (int from = 0; from < due.size(); from += BATCH) {
                if (!clock.get().isBefore(started.plus(PASS_BUDGET))) break;
                var batch = List.copyOf(due.subList(from, Math.min(due.size(), from + BATCH)));
                Map<String, String> answers = null;
                boolean failed = false;
                try { answers = lines.apply(batch); }
                catch (RuntimeException unreadable) { failed = true; }
                if (answers == null) answers = Map.of();
                Instant at = clock.get();
                for (String deviceId : batch) apply(deviceId, failed, answers.get(deviceId), at);
            }
            evict(started);
            return true;
        } finally { running.set(false); }
    }

    /** The devices to ask this pass: wanted ones that were never loaded, then wanted stale ones oldest first, at most {@link #PASS_LIMIT}. */
    private List<String> due(Instant now) {
        List<String> candidates = new ArrayList<>();
        for (String deviceId : wanted) {
            var entry = zones.get(deviceId);
            if (entry != null && entry.nextAttempt() != null && entry.nextAttempt().isAfter(now)) continue;
            if (entry == null || !entry.loaded() || !entry.loadedAt().plus(TTL).isAfter(now)) candidates.add(deviceId);
        }
        candidates.sort(Comparator.comparing((String id) -> { var e = zones.get(id); return e != null && e.loaded() ? 1 : 0; })
            .thenComparing(id -> { var e = zones.get(id); return e == null || e.loadedAt() == null ? Instant.MIN : e.loadedAt(); }));
        var chosen = candidates.size() > PASS_LIMIT ? candidates.subList(0, PASS_LIMIT) : candidates;
        // Everything chosen leaves the wanted set; a request that still needs a device after the pass notes it again.
        wanted.removeAll(chosen);
        // A wanted device that is current or waiting for its retry needs nothing now.
        var keep = new java.util.HashSet<>(candidates);
        wanted.removeIf(id -> !keep.contains(id));
        return List.copyOf(chosen);
    }

    private void apply(String deviceId, boolean failed, String line, Instant at) {
        var old = zones.get(deviceId);
        if (failed) {
            // A failed read keeps what was known (a zone answered earlier stays; a device never loaded stays UNKNOWN) and waits to retry.
            Instant retry = at.plus(FAILURE_TTL);
            zones.put(deviceId, old == null ? new Entry(Optional.empty(), false, at, retry)
                : new Entry(old.zone(), old.loaded(), old.loadedAt(), retry));
            return;
        }
        Optional<ZoneId> zone = Optional.ofNullable(line).flatMap(PolicySnapshot::configuredZone);
        zones.put(deviceId, new Entry(zone, true, at, null));
    }

    private void evict(Instant now) {
        zones.values().removeIf(entry -> entry.loadedAt().plus(IDLE_EVICTION).isBefore(now));
    }
}
