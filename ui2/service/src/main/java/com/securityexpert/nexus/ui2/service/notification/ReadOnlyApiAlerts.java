package com.securityexpert.nexus.ui2.service.notification;

import java.io.IOException;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Objects;

import org.jooq.Record;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccessRepository;
import com.securityexpert.nexus.ui2.persistence.identity.ApiAccountRepository;
import com.securityexpert.nexus.ui2.platform.metrics.NexusMetrics;

/**
 * Notifications and retention of the read-only API accounts (READ_ONLY_API_ACCOUNT_CONTRACT_2026_12_30.md sections 2, 7 and 9),
 * over the syslog target of the product: a new account or key, the first use of a key from a new address, use of a revoked or
 * expired key, a good key from a refused address, a day's bytes over three times the account's usual day, a usage table of 10 GB
 * and a key that ends in 30, 14 or 3 days. Everything is derived from the stored rows, so nothing is lost by a restart.
 *
 * <p>A line names account id and key id only: never an address, a typed text or a value a caller sent. With syslog switched off
 * nothing is sent and the events are not kept for later.</p>
 */
@Service
public class ReadOnlyApiAlerts {

    static final String TAG = "READ_ONLY_API";
    static final String STATE = "read_only_api:";
    static final long TABLE_BYTES = 10L * 1024 * 1024 * 1024;
    static final int VOLUME_FACTOR = 3;
    static final int EARLIER_DAYS = 3;
    static final int PRUNE_BATCH = 5_000;
    static final List<String> ENDED_KEY = List.of("KEY_REVOKED", "KEY_EXPIRED");
    static final List<String> REFUSED_ADDRESS =
            List.of("ADDRESS_REFUSED", "ADDRESS_MISSING", "ADDRESS_UNREADABLE", "ADDRESS_OF_A_PROXY");
    /** Rows of a transaction that is still running are not visible yet; the window ends this long before now. */
    private static final Duration SETTLED = Duration.ofMinutes(1);
    private static final Duration LONGEST_WINDOW = Duration.ofDays(1);
    private static final int[] EXPIRY_DAYS = {3, 14, 30};
    private static final long LOCK_ID = 10010504L;
    private static final System.Logger LOG = System.getLogger(ReadOnlyApiAlerts.class.getName());

    /** What was told already; the database in production, a map in tests. */
    interface State {
        String get(String key);

        void put(String key, String value);
    }

    private final NotificationSettingsStore settingsStore;
    private final TransactionBoundary transactions;
    private final ApiAccessRepository usage;
    private final ApiAccountRepository accounts;
    private NotificationForwarder.SyslogSink syslog = SyslogSender::send;
    private Instant lastLongLook = Instant.EPOCH;

    public ReadOnlyApiAlerts(NotificationSettingsStore settingsStore, TransactionBoundary transactions, ApiAccessRepository usage,
            ApiAccountRepository accounts) {
        this.settingsStore = Objects.requireNonNull(settingsStore, "settingsStore");
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.usage = Objects.requireNonNull(usage, "usage");
        this.accounts = Objects.requireNonNull(accounts, "accounts");
    }

    ReadOnlyApiAlerts withSyslog(NotificationForwarder.SyslogSink sink) {
        this.syslog = Objects.requireNonNull(sink, "sink");
        return this;
    }

    @Scheduled(fixedDelay = 120_000, initialDelay = 100_000)
    public void tick() {
        try {
            NotificationSettings settings = settingsStore.read();
            transactions.inTransaction(db -> {
                if (!Boolean.TRUE.equals(db.fetchValue("select pg_try_advisory_xact_lock(" + LOCK_ID + ")", Boolean.class))) {
                    return null;
                }
                pass(settings, usage.now(), new State() {
                    @Override
                    public String get(String key) {
                        Record row = db.fetchOne("select value from notification_state where key = {0}", STATE + key);
                        return row == null ? null : row.get("value", String.class);
                    }

                    @Override
                    public void put(String key, String value) {
                        db.execute("insert into notification_state(key, value) values ({0}, {1}) "
                                + "on conflict (key) do update set value = excluded.value, updated_at = now()", STATE + key, value);
                    }
                });
                return null;
            });
        } catch (RuntimeException failure) {
            LOG.log(System.Logger.Level.WARNING, "[READ_API_ALERTS_FAILED] {0}", failure.getClass().getSimpleName());
        }
    }

    /** One look at everything new since the last one. A line that cannot be sent leaves its state, so the next pass repeats it. */
    void pass(NotificationSettings settings, Instant now, State state) {
        Instant to = now.minus(SETTLED);
        Instant from = instant(state.get("seen_until"));
        if (from == null || !settings.syslogEnabled()) {
            state.put("seen_until", to.toString());
            return;
        }
        if (from.isBefore(to.minus(LONGEST_WINDOW))) from = to.minus(LONGEST_WINDOW);
        if (!to.isAfter(from)) return;
        String day = to.atOffset(ZoneOffset.UTC).toLocalDate().toString();

        boolean sent = true;
        for (var made : usage.keysMade(from, to)) {
            sent &= once(settings, state, "key_made:" + made.keyId(), "told", SyslogSender.Severity.INFORMATIONAL,
                    (made.firstKey() ? "new API account " : "new key for API account ") + made.accountId() + ", key " + made.keyId());
        }
        for (var use : usage.firstUses(from, to)) {
            sent &= send(settings, SyslogSender.Severity.INFORMATIONAL, "key " + use.keyId() + " of API account " + use.accountId()
                    + " was used for the first time from a new address; the audit log says from where");
        }
        for (var refused : usage.refusals(from, to, ENDED_KEY)) {
            boolean revoked = "KEY_REVOKED".equals(refused.result());
            sent &= once(settings, state, "ended_key:" + refused.keyId(), day, SyslogSender.Severity.WARNING, (revoked ? "revoked" : "expired")
                    + " key " + refused.keyId() + " of API account " + refused.accountId() + " is still being used and was refused");
        }
        for (var refused : usage.refusals(from, to, REFUSED_ADDRESS)) {
            sent &= once(settings, state, "address:" + refused.keyId(), day, SyslogSender.Severity.WARNING, "good key " + refused.keyId()
                    + " of API account " + refused.accountId() + " was presented from an address that is not allowed; the usage record says from where");
        }
        if (sent) state.put("seen_until", to.toString());

        if (now.isBefore(lastLongLook.plus(Duration.ofHours(1)))) return;
        lastLongLook = now;
        longLook(settings, now, day, state);
    }

    /** What changes slowly and costs more to read: once an hour. */
    private void longLook(NotificationSettings settings, Instant now, String day, State state) {
        for (var key : usage.keysExpiringWithinDays(EXPIRY_DAYS[EXPIRY_DAYS.length - 1])) {
            long hours = Duration.between(now, key.expiresAt()).toHours();
            for (int days : EXPIRY_DAYS) {
                if (hours >= days * 24L) continue;
                String told = state.get("expiry:" + key.keyId());
                if (told == null || Integer.parseInt(told) > days) {
                    if (send(settings, SyslogSender.Severity.WARNING, "key " + key.keyId() + " of API account " + key.accountId()
                            + " ends in less than " + days + " days (" + key.expiresAt() + ")")) {
                        state.put("expiry:" + key.keyId(), Integer.toString(days));
                    }
                }
                break;
            }
        }
        for (var volume : usage.volumes(EARLIER_DAYS)) {
            if (volume.today() > VOLUME_FACTOR * volume.usualDay()) {
                once(settings, state, "volume:" + volume.accountId(), day, SyslogSender.Severity.WARNING, "API account " + volume.accountId()
                        + " read " + volume.today() + " bytes in 24 hours, its usual day is " + volume.usualDay() + " bytes");
            }
        }
        boolean large = usage.usageTableBytes() >= TABLE_BYTES;
        if (large) {
            once(settings, state, "table", "large", SyslogSender.Severity.WARNING, "the record of API requests has reached 10 GB; "
                    + "keep it for fewer days or lower the limits of an account");
        } else if ("large".equals(state.get("table"))) {
            state.put("table", "small");
        }
    }

    private boolean once(NotificationSettings settings, State state, String key, String value, SyslogSender.Severity severity, String line) {
        if (value.equals(state.get(key))) return true;
        if (!send(settings, severity, line)) return false;
        state.put(key, value);
        return true;
    }

    private boolean send(NotificationSettings settings, SyslogSender.Severity severity, String line) {
        try {
            syslog.send(settings, severity, TAG, line);
            NexusMetrics.recordNotificationSend("syslog_read_only_api", "success");
            return true;
        } catch (IOException failure) {
            NexusMetrics.recordNotificationSend("syslog_read_only_api", "failure");
            LOG.log(System.Logger.Level.WARNING, "[NOTIFY_SYSLOG_FAILED] read-only API");
            return false;
        }
    }

    private static Instant instant(String text) {
        try {
            return text == null ? null : Instant.parse(text);
        } catch (java.time.format.DateTimeParseException unreadable) {
            return null;
        }
    }

    /** Setting "keep API usage": removes older rows in batches, each a transaction of its own. */
    @Scheduled(cron = "0 40 3 * * *")
    public void removeOldUsage() {
        try {
            int keep = accounts.access().usageRetentionDays();
            while (usage.pruneUsage(keep, PRUNE_BATCH) == PRUNE_BATCH) {
                Thread.sleep(100);
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        } catch (RuntimeException failure) {
            LOG.log(System.Logger.Level.WARNING, "[READ_API_RETENTION_FAILED] {0}", failure.getClass().getSimpleName());
        }
    }
}
