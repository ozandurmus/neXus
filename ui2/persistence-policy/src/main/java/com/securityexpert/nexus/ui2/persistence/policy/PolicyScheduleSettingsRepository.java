package com.securityexpert.nexus.ui2.persistence.policy;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Objects;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * The policy schedule and hygiene settings row (V360, V364 and the snapshot freshness migration): how many days ahead a schedule
 * end counts as "expiring" (default 14, allowed 1 to 90), after how many days without a hit a rule counts as "unused" (default
 * 180 since the V364 default of 90 was replaced under the Policy Insights decision D3 of 2026-12-09, allowed 1 to 3650), after how many hours a stored policy snapshot counts as "stale" (default 24, allowed 1 to 168) and after
 * how many days it counts as "old" (default 7, allowed 1 to 90), and (V409) how many object rows the policy history stores per
 * change before it marks the rest {@code CAP_REACHED} (default 200, allowed 1 to 2000), and (V465) the protected sites of the
 * rule decisions: IPAM location names, empty by default. One
 * row (the table's CHECKs are the last guard; the service validates first). A write goes through
 * {@link AuditedTransactionBoundary}, so the V360 audit trigger records the actor and the old and new value.
 */
public final class PolicyScheduleSettingsRepository {
    /** The audit action id of every write ({@code app.action_id}); the same id the action registry carries. */
    public static final String WRITE_ACTION = "policy_schedule_settings_write";
    public static final int DEFAULT_EXPIRING_HORIZON_DAYS = 14, MIN_EXPIRING_HORIZON_DAYS = 1, MAX_EXPIRING_HORIZON_DAYS = 90;
    public static final int DEFAULT_UNUSED_DAYS = 180, MIN_UNUSED_DAYS = 1, MAX_UNUSED_DAYS = 3650;
    public static final int DEFAULT_SNAPSHOT_STALE_HOURS = 24, MIN_SNAPSHOT_STALE_HOURS = 1, MAX_SNAPSHOT_STALE_HOURS = 168;
    public static final int DEFAULT_SNAPSHOT_OLD_DAYS = 7, MIN_SNAPSHOT_OLD_DAYS = 1, MAX_SNAPSHOT_OLD_DAYS = 90;
    /** V409: the most object rows the history trigger stores per revision (contract 2026-12-16 section 10.3, PCI-Q5). */
    public static final int DEFAULT_HISTORY_OBJECT_CAP = 200, MIN_HISTORY_OBJECT_CAP = 1, MAX_HISTORY_OBJECT_CAP = 2000;

    /** V413: the days a cleanup stage gate waits after the collection that observed the stage (Q5). */
    public static final int DEFAULT_CLEANUP_WAIT_DAYS = 7, MIN_CLEANUP_WAIT_DAYS = 1, MAX_CLEANUP_WAIT_DAYS = 90;
    /** V413: Flow 7, the long-disabled rule cleanup (Q27): on by default, minimum disabled age N days. */
    public static final boolean DEFAULT_DISABLED_CLEANUP_ENABLED = true;
    public static final int DEFAULT_DISABLED_CLEANUP_DAYS = 90, MIN_DISABLED_CLEANUP_DAYS = 1, MAX_DISABLED_CLEANUP_DAYS = 3650;

    /** V465: the most protected sites, and the longest name (the length the IPAM location column allows). */
    public static final int MAX_PROTECTED_SITES = 200, MAX_PROTECTED_SITE_LENGTH = 256;

    /** The V413 cleanup settings; as a write, a null field keeps the stored value. */
    public record CleanupValues(Integer waitDays, Boolean disabledEnabled, Integer disabledDays) {
        public static final CleanupValues DEFAULTS = new CleanupValues(DEFAULT_CLEANUP_WAIT_DAYS, DEFAULT_DISABLED_CLEANUP_ENABLED,
                DEFAULT_DISABLED_CLEANUP_DAYS);
        public boolean isEmpty() {
            return waitDays == null && disabledEnabled == null && disabledDays == null;
        }
    }

    /** {@code updatedAt} and {@code updatedBy} are null for a database that holds no row (the defaults then apply). */
    public record Settings(int expiringHorizonDays, int unusedDays, int snapshotStaleHours, int snapshotOldDays, int historyObjectCap,
            CleanupValues cleanup, List<String> protectedSites, Instant updatedAt, String updatedBy) {
        public Settings { protectedSites = List.copyOf(protectedSites); }
        /** A row read before the protected sites column existed: none is chosen. */
        public Settings(int expiringHorizonDays, int unusedDays, int snapshotStaleHours, int snapshotOldDays, int historyObjectCap,
                CleanupValues cleanup, Instant updatedAt, String updatedBy) {
            this(expiringHorizonDays, unusedDays, snapshotStaleHours, snapshotOldDays, historyObjectCap, cleanup, List.of(),
                    updatedAt, updatedBy);
        }
        /** A row read before the cleanup columns existed: the cleanup settings are the shipped defaults. */
        public Settings(int expiringHorizonDays, int unusedDays, int snapshotStaleHours, int snapshotOldDays, int historyObjectCap,
                Instant updatedAt, String updatedBy) {
            this(expiringHorizonDays, unusedDays, snapshotStaleHours, snapshotOldDays, historyObjectCap, CleanupValues.DEFAULTS,
                    updatedAt, updatedBy);
        }
        /** A row read before the history object cap existed: the cap is the shipped default. */
        public Settings(int expiringHorizonDays, int unusedDays, int snapshotStaleHours, int snapshotOldDays, Instant updatedAt, String updatedBy) {
            this(expiringHorizonDays, unusedDays, snapshotStaleHours, snapshotOldDays, DEFAULT_HISTORY_OBJECT_CAP, updatedAt, updatedBy);
        }
        /** A row read before the freshness columns existed: the freshness thresholds are the shipped defaults. */
        public Settings(int expiringHorizonDays, int unusedDays, Instant updatedAt, String updatedBy) {
            this(expiringHorizonDays, unusedDays, DEFAULT_SNAPSHOT_STALE_HOURS, DEFAULT_SNAPSHOT_OLD_DAYS, updatedAt, updatedBy);
        }
    }

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public PolicyScheduleSettingsRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    public Settings read() {
        return transactions.inTransaction(PolicyScheduleSettingsRepository::select);
    }

    /**
     * Stores the given values in one statement (the caller has validated the ranges and the stale-before-old rule); a null value
     * keeps what the row holds (the default on a database without a row) and returns the stored row.
     */
    public Settings write(String actorFingerprint, Integer expiringHorizonDays, Integer unusedDays, Integer snapshotStaleHours, Integer snapshotOldDays) {
        return write(actorFingerprint, expiringHorizonDays, unusedDays, snapshotStaleHours, snapshotOldDays, null);
    }

    /** As the four-value write, with the V409 history object cap (null keeps the stored value). */
    public Settings write(String actorFingerprint, Integer expiringHorizonDays, Integer unusedDays, Integer snapshotStaleHours, Integer snapshotOldDays,
            Integer historyObjectCap) {
        return write(actorFingerprint, expiringHorizonDays, unusedDays, snapshotStaleHours, snapshotOldDays, historyObjectCap,
                new CleanupValues(null, null, null));
    }

    /** As the five-value write, with the V413 cleanup settings (a null field keeps the stored value). */
    public Settings write(String actorFingerprint, Integer expiringHorizonDays, Integer unusedDays, Integer snapshotStaleHours, Integer snapshotOldDays,
            Integer historyObjectCap, CleanupValues cleanup) {
        return write(actorFingerprint, expiringHorizonDays, unusedDays, snapshotStaleHours, snapshotOldDays, historyObjectCap, cleanup, null);
    }

    /** As the write above, with the V465 protected sites (null keeps the stored list; an empty list clears it). */
    public Settings write(String actorFingerprint, Integer expiringHorizonDays, Integer unusedDays, Integer snapshotStaleHours, Integer snapshotOldDays,
            Integer historyObjectCap, CleanupValues cleanup, List<String> protectedSites) {
        Objects.requireNonNull(cleanup, "cleanup");
        if (expiringHorizonDays == null && unusedDays == null && snapshotStaleHours == null && snapshotOldDays == null && historyObjectCap == null
                && cleanup.isEmpty() && protectedSites == null) {
            throw new IllegalArgumentException("no setting to write");
        }
        if (cleanup.waitDays() != null && (cleanup.waitDays() < MIN_CLEANUP_WAIT_DAYS || cleanup.waitDays() > MAX_CLEANUP_WAIT_DAYS)) {
            throw new IllegalArgumentException("cleanup_wait_days out of range");
        }
        if (cleanup.disabledDays() != null
                && (cleanup.disabledDays() < MIN_DISABLED_CLEANUP_DAYS || cleanup.disabledDays() > MAX_DISABLED_CLEANUP_DAYS)) {
            throw new IllegalArgumentException("disabled_cleanup_days out of range");
        }
        if (expiringHorizonDays != null && (expiringHorizonDays < MIN_EXPIRING_HORIZON_DAYS || expiringHorizonDays > MAX_EXPIRING_HORIZON_DAYS)) {
            throw new IllegalArgumentException("expiring_horizon_days out of range");
        }
        if (unusedDays != null && (unusedDays < MIN_UNUSED_DAYS || unusedDays > MAX_UNUSED_DAYS)) {
            throw new IllegalArgumentException("unused_days out of range");
        }
        if (snapshotStaleHours != null && (snapshotStaleHours < MIN_SNAPSHOT_STALE_HOURS || snapshotStaleHours > MAX_SNAPSHOT_STALE_HOURS)) {
            throw new IllegalArgumentException("snapshot_stale_hours out of range");
        }
        if (snapshotOldDays != null && (snapshotOldDays < MIN_SNAPSHOT_OLD_DAYS || snapshotOldDays > MAX_SNAPSHOT_OLD_DAYS)) {
            throw new IllegalArgumentException("snapshot_old_days out of range");
        }
        if (historyObjectCap != null && (historyObjectCap < MIN_HISTORY_OBJECT_CAP || historyObjectCap > MAX_HISTORY_OBJECT_CAP)) {
            throw new IllegalArgumentException("history_object_cap out of range");
        }
        if (protectedSites != null && (protectedSites.size() > MAX_PROTECTED_SITES || protectedSites.stream()
                .anyMatch(site -> site == null || site.isBlank() || site.length() > MAX_PROTECTED_SITE_LENGTH))) {
            throw new IllegalArgumentException("protected_sites out of range");
        }
        String[] sites = protectedSites == null ? null : protectedSites.toArray(String[]::new);
        return audited.inTransaction(actorFingerprint, WRITE_ACTION, dsl -> {
            dsl.execute("insert into policy_schedule_settings(settings_id, expiring_horizon_days, unused_days, snapshot_stale_hours, snapshot_old_days, "
                    + "history_object_cap, cleanup_wait_days, disabled_cleanup_enabled, disabled_cleanup_days, protected_sites, updated_at, updated_by) "
                    + "values ('default', coalesce(cast({0} as integer), " + DEFAULT_EXPIRING_HORIZON_DAYS + "), "
                    + "coalesce(cast({1} as integer), " + DEFAULT_UNUSED_DAYS + "), coalesce(cast({2} as integer), " + DEFAULT_SNAPSHOT_STALE_HOURS + "), "
                    + "coalesce(cast({3} as integer), " + DEFAULT_SNAPSHOT_OLD_DAYS + "), coalesce(cast({4} as integer), " + DEFAULT_HISTORY_OBJECT_CAP
                    + "), coalesce(cast({6} as integer), " + DEFAULT_CLEANUP_WAIT_DAYS + "), coalesce(cast({7} as boolean), "
                    + DEFAULT_DISABLED_CLEANUP_ENABLED + "), coalesce(cast({8} as integer), " + DEFAULT_DISABLED_CLEANUP_DAYS
                    + "), coalesce(cast({9} as text[]), cast(string_to_array('', ',') as text[])), now(), {5}) on conflict (settings_id) do update set "
                    + "expiring_horizon_days = coalesce(cast({0} as integer), policy_schedule_settings.expiring_horizon_days), "
                    + "unused_days = coalesce(cast({1} as integer), policy_schedule_settings.unused_days), "
                    + "snapshot_stale_hours = coalesce(cast({2} as integer), policy_schedule_settings.snapshot_stale_hours), "
                    + "snapshot_old_days = coalesce(cast({3} as integer), policy_schedule_settings.snapshot_old_days), "
                    + "history_object_cap = coalesce(cast({4} as integer), policy_schedule_settings.history_object_cap), "
                    + "cleanup_wait_days = coalesce(cast({6} as integer), policy_schedule_settings.cleanup_wait_days), "
                    + "disabled_cleanup_enabled = coalesce(cast({7} as boolean), policy_schedule_settings.disabled_cleanup_enabled), "
                    + "disabled_cleanup_days = coalesce(cast({8} as integer), policy_schedule_settings.disabled_cleanup_days), "
                    + "protected_sites = coalesce(cast({9} as text[]), policy_schedule_settings.protected_sites), "
                    + "updated_at = now(), updated_by = excluded.updated_by",
                    expiringHorizonDays, unusedDays, snapshotStaleHours, snapshotOldDays, historyObjectCap, actorFingerprint,
                    cleanup.waitDays(), cleanup.disabledEnabled(), cleanup.disabledDays(), sites);
            return select(dsl);
        });
    }

    private static Settings select(org.jooq.DSLContext dsl) {
        return dsl.fetchOptional("select expiring_horizon_days, unused_days, snapshot_stale_hours, snapshot_old_days, history_object_cap, cleanup_wait_days, disabled_cleanup_enabled, "
                + "disabled_cleanup_days, protected_sites, updated_at, updated_by from policy_schedule_settings "
                + "where settings_id = 'default'")
                .map(r -> {
                    OffsetDateTime at = r.get("updated_at", OffsetDateTime.class);
                    return new Settings(r.get("expiring_horizon_days", Integer.class), r.get("unused_days", Integer.class),
                            r.get("snapshot_stale_hours", Integer.class), r.get("snapshot_old_days", Integer.class),
                            r.get("history_object_cap", Integer.class), new CleanupValues(r.get("cleanup_wait_days", Integer.class),
                                    r.get("disabled_cleanup_enabled", Boolean.class), r.get("disabled_cleanup_days", Integer.class)),
                            List.of(r.get("protected_sites", String[].class)),
                            at == null ? null : at.toInstant(),
                            r.get("updated_by", String.class));
                })
                .orElse(new Settings(DEFAULT_EXPIRING_HORIZON_DAYS, DEFAULT_UNUSED_DAYS, DEFAULT_SNAPSHOT_STALE_HOURS, DEFAULT_SNAPSHOT_OLD_DAYS,
                        DEFAULT_HISTORY_OBJECT_CAP, CleanupValues.DEFAULTS, null, null));
    }
}
