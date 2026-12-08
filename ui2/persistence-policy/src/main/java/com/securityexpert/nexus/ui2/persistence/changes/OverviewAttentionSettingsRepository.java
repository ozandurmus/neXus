package com.securityexpert.nexus.ui2.persistence.changes;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.Objects;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * The Home attention list thresholds (V362): how old a newest backup may be, how many days ahead a license end counts as
 * "soon", and how many days back the unknown-actor change row looks. One row; the defaults are the numbers the Home screen
 * used while they were constants (7 / 30 / 7), the table's CHECKs are the last guard (the service validates first). A write
 * goes through {@link AuditedTransactionBoundary}, so the V362 audit trigger records the actor and the old and new values.
 */
public final class OverviewAttentionSettingsRepository {
    /** The audit action id of every write ({@code app.action_id}); the same id the action registry carries. */
    public static final String WRITE_ACTION = "overview_attention_settings_write";
    public static final int DEFAULT_BACKUP_STALE_DAYS = 7, MIN_BACKUP_STALE_DAYS = 1, MAX_BACKUP_STALE_DAYS = 90;
    public static final int DEFAULT_LICENSE_SOON_DAYS = 30, MIN_LICENSE_SOON_DAYS = 1, MAX_LICENSE_SOON_DAYS = 59;
    public static final int DEFAULT_CHANGE_WINDOW_DAYS = 7, MIN_CHANGE_WINDOW_DAYS = 1, MAX_CHANGE_WINDOW_DAYS = 31;

    /** {@code updatedAt} and {@code updatedBy} are null for a database that holds no row (the defaults then apply). */
    public record Settings(int backupStaleDays, int licenseSoonDays, int changeWindowDays, Instant updatedAt, String updatedBy) {
        public static Settings defaults() {
            return new Settings(DEFAULT_BACKUP_STALE_DAYS, DEFAULT_LICENSE_SOON_DAYS, DEFAULT_CHANGE_WINDOW_DAYS, null, null);
        }
    }

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public OverviewAttentionSettingsRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    public Settings read() {
        return transactions.inTransaction(OverviewAttentionSettingsRepository::select);
    }

    /** Stores the three values (one statement; the caller has validated the ranges) and returns the stored row. */
    public Settings write(String actorFingerprint, int backupStaleDays, int licenseSoonDays, int changeWindowDays) {
        if (backupStaleDays < MIN_BACKUP_STALE_DAYS || backupStaleDays > MAX_BACKUP_STALE_DAYS
                || licenseSoonDays < MIN_LICENSE_SOON_DAYS || licenseSoonDays > MAX_LICENSE_SOON_DAYS
                || changeWindowDays < MIN_CHANGE_WINDOW_DAYS || changeWindowDays > MAX_CHANGE_WINDOW_DAYS) {
            throw new IllegalArgumentException("overview attention setting out of range");
        }
        return audited.inTransaction(actorFingerprint, WRITE_ACTION, dsl -> {
            dsl.execute("insert into overview_attention_settings(settings_id, backup_stale_days, license_soon_days, change_window_days, "
                    + "updated_at, updated_by) values ('default', {0}, {1}, {2}, now(), {3}) on conflict (settings_id) do update set "
                    + "backup_stale_days = excluded.backup_stale_days, license_soon_days = excluded.license_soon_days, "
                    + "change_window_days = excluded.change_window_days, updated_at = now(), updated_by = excluded.updated_by",
                    backupStaleDays, licenseSoonDays, changeWindowDays, actorFingerprint);
            return select(dsl);
        });
    }

    private static Settings select(org.jooq.DSLContext dsl) {
        return dsl.fetchOptional("select backup_stale_days, license_soon_days, change_window_days, updated_at, updated_by "
                + "from overview_attention_settings where settings_id = 'default'")
                .map(r -> {
                    OffsetDateTime at = r.get("updated_at", OffsetDateTime.class);
                    return new Settings(r.get("backup_stale_days", Integer.class), r.get("license_soon_days", Integer.class),
                            r.get("change_window_days", Integer.class), at == null ? null : at.toInstant(), r.get("updated_by", String.class));
                })
                .orElse(Settings.defaults());
    }
}
