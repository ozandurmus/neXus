package com.securityexpert.nexus.ui2.service.policy;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.Objects;
import java.util.function.Supplier;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.rouledger.JooqRouLedgerRepository;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository;

/**
 * The usage ledger's two housekeeping passes (amendment sections 6.3, 10, 11; step L4): once an hour it folds the daily rows
 * of days past the 35-day correction window into the cumulative rows, then deletes what retention lets go (observed value
 * sets after the value-set window, 90 days by default; cumulative, coverage, rule and registry rows after the removal window,
 * 400 days by default). The two windows are security_admin settings ({@link RouLedgerSettingsService#retention()}, read at the
 * start of each retention pass; an unreadable setting means the defaults, never a failed pass) and are passed to the repository
 * with the explicit {@code now} and {@code today}. Thin on purpose: the rules live in {@link RouLedgerRepository}. The ledger day is UTC until the installation setting of D8 exists. The log carries counts
 * and exception class names only, never a scope, rule key, object id or gateway value.
 * {@code ui2.rou-ledger.maintenance.enabled=false} switches the passes off.
 */
@Service
public class RouLedgerMaintenance {
    static final String ACTOR = "system:rou-ledger-maintenance";
    static final String TAG = "[ROU_LEDGER_MAINTENANCE]";
    private static final System.Logger LOG = System.getLogger(RouLedgerMaintenance.class.getName());

    private final RouLedgerRepository repository;
    private final Supplier<LedgerRetentionWindows.Current> retention;
    private final boolean enabled;
    private final Clock clock;

    @Autowired
    public RouLedgerMaintenance(TransactionBoundary transactions, RouLedgerSettingsService settings,
            @Value("${ui2.rou-ledger.maintenance.enabled:true}") boolean enabled) {
        this(new JooqRouLedgerRepository(transactions), settings::retention, enabled, Clock.systemUTC());
    }

    RouLedgerMaintenance(RouLedgerRepository repository, Supplier<LedgerRetentionWindows.Current> retention, boolean enabled, Clock clock) {
        this.repository = Objects.requireNonNull(repository, "repository");
        this.retention = Objects.requireNonNull(retention, "retention");
        this.enabled = enabled;
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    @Scheduled(fixedDelay = 3_600_000, initialDelay = 900_000)
    public void tick() {
        if (enabled) pass();
    }

    /** One fold, then one retention pass; a failure of one does not stop the other and is retried on the next tick. */
    boolean pass() {
        Instant now = clock.instant();
        LocalDate today = now.atOffset(ZoneOffset.UTC).toLocalDate();
        boolean ok = true;
        try {
            var fold = repository.fold(ACTOR, today, null);
            LOG.log(System.Logger.Level.INFO, TAG + " fold: " + fold.uploadsSealed() + " upload(s) sealed, " + fold.usageRowsFolded()
                + " usage row(s) folded, " + fold.dailyRowsDeleted() + " daily row(s) deleted");
        } catch (RuntimeException failure) {
            ok = false;
            LOG.log(System.Logger.Level.WARNING, TAG + " fold failed (" + failure.getClass().getSimpleName() + "); retried next pass");
        }
        try {
            var windows = retention.get();
            var result = repository.retain(ACTOR, now, today, windows.valueSetDays(), windows.removalDays(), null);
            LOG.log(System.Logger.Level.INFO, TAG + " retention (" + windows.valueSetDays() + "/" + windows.removalDays() + " days): "
                + result.valueSets() + " value set(s), " + result.cumulativeRows()
                + " cumulative, " + result.coverageRows() + " coverage, " + result.ruleRows() + " rule and " + result.uploads()
                + " registry row(s) deleted");
        } catch (RuntimeException failure) {
            ok = false;
            LOG.log(System.Logger.Level.WARNING, TAG + " retention failed (" + failure.getClass().getSimpleName() + "); retried next pass");
        }
        return ok;
    }
}
