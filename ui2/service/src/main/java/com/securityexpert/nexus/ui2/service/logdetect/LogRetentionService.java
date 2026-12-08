package com.securityexpert.nexus.ui2.service.logdetect;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.LongSupplier;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Retention;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogRetentionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogRetentionRepository.TableState;

/**
 * The daily retention pass of the log detection engine and its counts-only read (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md
 * section 8.5, PROVISIONAL values):
 *
 * <ul>
 *   <li>{@code log_event_count} rows of a device-local day older than the roll-up age ({@link #EVENT_COUNT_DAYS} days by default) are rolled up into
 *       {@code log_event_count_daily} and removed, in bounded batches of one transaction each; a day is rolled whole or
 *       not at all, so a reader finds a day in one table;</li>
 *   <li>roll-up rows, coverage rows and findings older than the keep age ({@link #KEEP_DAYS} days by default) are removed; a finding that is still
 *       OPEN is never removed, and its action rows go with it. Action rows of a removed finding are removed in the same
 *       audited transaction;</li>
 *   <li>catalogs, templates, template statistics, index state and chunks are not touched.</li>
 * </ul>
 *
 * <p>Both ages are operator settings (V356: 14 to 90 and 90 to 730 days); the pass reads them once at its start, so a change
 * takes effect with the next pass, never in the middle of one; a failed read gives the defaults and the pass still runs.
 * The pass does nothing while the P1 switch is off. A failed batch ends that step only: the batches before it committed
 * whole (each batch moves counts and removes the rows it moved in one transaction), the other steps still run, and the
 * state row of the table says {@code FAILED}. Every reader window is shorter than the age a row must reach before it goes:
 * layer-B baselines read 28 days, the timeline 7, the chip 7, the budget 28, the list at most 180; a rolled day is still read
 * by the baseline and the peer line from the daily table.</p>
 */
public final class LogRetentionService {
    private static final System.Logger LOG = System.getLogger(LogRetentionService.class.getName());
    /** The system actor of the audited removal of action rows. */
    public static final String SYSTEM_ACTOR = "system:log-retention";
    /** The default: evidence rows older than this many days are rolled up to days (design 8.5). */
    public static final int EVENT_COUNT_DAYS = Retention.DEFAULT_EVENT_COUNT_DAYS;
    /** The default: roll-ups, findings, actions and coverage are kept this many days (design 8.5). */
    public static final int KEEP_DAYS = Retention.DEFAULT_KEEP_DAYS;
    /** Rows one batch moves; one transaction each, so a transaction never holds more than this. */
    static final int BATCH_ROWS = 2000;
    /** Batches one step may run in one pass (bounded work; the next day's pass continues). */
    static final int MAX_BATCHES_PER_STEP = 500;
    /** The sentence the findings panel and the read carry, with the default ages. */
    public static final String KEPT = kept(Retention.DEFAULTS);
    private static final ZoneId ZONE = ZoneId.of("Europe/Istanbul");

    /** The sentence the findings panel and the read carry for the ages in force. */
    static String kept(Retention r) {
        return "Kept: findings " + r.keepDays() + " days, event counts " + r.eventCountDays() + " days then daily";
    }

    /** The per-table words of the read for the ages in force. */
    static Map<String, String> policy(Retention r) {
        return Map.of(
                "log_event_count", r.eventCountDays() + " days, then rolled up to days",
                "log_event_count_daily", r.keepDays() + " days",
                "log_finding", r.keepDays() + " days; an OPEN finding is kept",
                "log_finding_action", r.keepDays() + " days; kept with a finding that is kept",
                "log_coverage", r.keepDays() + " days");
    }

    /** The ages in force: the stored ones, or the defaults when the read fails (a pass is never skipped for a setting read). */
    private Retention retention() {
        try {
            Retention r = settings.settings().retention();
            if (r != null && r.eventCountDays() >= 1 && r.keepDays() >= r.eventCountDays()) return r;
        } catch (RuntimeException e) {
            LOG.log(System.Logger.Level.WARNING, "log retention settings read failed cause={0}; the defaults apply",
                    e.getClass().getSimpleName());
        }
        return Retention.DEFAULTS;
    }

    /** What one pass did, per table. */
    public record PassSummary(String status, Map<String, Long> removed, Map<String, String> outcomes) {
        static PassSummary skipped(String why) {
            return new PassSummary(why, Map.of(), Map.of());
        }
    }

    private final LogRetentionRepository store;
    private final LogDetectionRepository settings;
    private final Clock clock;
    private final LongSupplier nanoClock;
    private final int batchRows;
    private final AtomicBoolean running = new AtomicBoolean();

    public LogRetentionService(LogRetentionRepository store, LogDetectionRepository settings, Clock clock) {
        this(store, settings, clock, System::nanoTime, BATCH_ROWS);
    }

    LogRetentionService(LogRetentionRepository store, LogDetectionRepository settings, Clock clock, LongSupplier nanoClock,
            int batchRows) {
        this.store = Objects.requireNonNull(store, "store");
        this.settings = Objects.requireNonNull(settings, "settings");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.nanoClock = Objects.requireNonNull(nanoClock, "nanoClock");
        this.batchRows = batchRows;
    }

    private LocalDate today() {
        return LocalDate.now(clock.withZone(ZONE));
    }

    /** One bounded pass. Does nothing while the P1 switch is off or while another pass runs. */
    public PassSummary runOnce(Duration budget) {
        if (!settings.settings().enabled()) return PassSummary.skipped("DISABLED");
        if (!running.compareAndSet(false, true)) return PassSummary.skipped("ALREADY_RUNNING");
        try {
            return pass(budget);
        } finally {
            running.set(false);
        }
    }

    private interface Batch {
        /** Runs one batch; returns the rows it removed (0: nothing left) and adds to {@code extra} what it rolled. */
        int run(long[] extra);
    }

    private PassSummary pass(Duration budget) {
        long deadline = nanoClock.getAsLong() + budget.toNanos();
        LocalDate today = today();
        Retention ages = retention();
        LocalDate rollBefore = today.minusDays(ages.eventCountDays());
        LocalDate keepBefore = today.minusDays(ages.keepDays());
        Instant keepInstant = keepBefore.atStartOfDay(ZONE).toInstant();
        Map<String, Long> removed = new LinkedHashMap<>();
        Map<String, String> outcomes = new LinkedHashMap<>();
        long[] actionsFromFindings = {0};
        // Findings first: its transaction also removes the action rows of the findings it removes.
        step("log_event_count", deadline, removed, outcomes, extra -> {
            var r = store.rollUpEventCounts(rollBefore, batchRows);
            extra[0] += r.rawRows();
            return r.rawRows();
        });
        step("log_event_count_daily", deadline, removed, outcomes, extra -> store.deleteDailyBefore(SYSTEM_ACTOR, keepBefore, batchRows));
        step("log_finding", deadline, removed, outcomes, extra -> {
            var r = store.deleteFindingsBefore(SYSTEM_ACTOR, keepBefore, batchRows);
            actionsFromFindings[0] += r.actions();
            return r.findings();
        });
        step("log_finding_action", deadline, removed, outcomes, extra ->
                store.deleteOrphanActionsBefore(SYSTEM_ACTOR, keepInstant, batchRows));
        removed.merge("log_finding_action", actionsFromFindings[0], Long::sum);
        step("log_coverage", deadline, removed, outcomes, extra -> store.deleteCoverageBefore(SYSTEM_ACTOR, keepBefore, batchRows));
        // The action rows removed with their findings belong to the action table's state row.
        record(removed, outcomes, "log_finding_action", 0);
        boolean failed = outcomes.containsValue("FAILED");
        return new PassSummary(failed ? "FAILED" : outcomes.containsValue("PARTIAL") ? "PARTIAL" : "COMPLETE", removed, outcomes);
    }

    private void step(String table, long deadline, Map<String, Long> removed, Map<String, String> outcomes,
            Batch batch) {
        long total = 0;
        long[] extra = {0};
        String outcome = "PARTIAL";
        try {
            for (int i = 0; i < MAX_BATCHES_PER_STEP; i++) {
                if (nanoClock.getAsLong() > deadline) break;
                int n = batch.run(extra);
                if (n == 0) {
                    outcome = "COMPLETE";
                    break;
                }
                total += n;
            }
        } catch (RuntimeException e) {
            outcome = "FAILED";
            LOG.log(System.Logger.Level.WARNING, "log retention step failed table={0} cause={1}", table, e.getClass().getSimpleName());
        }
        removed.merge(table, total, Long::sum);
        outcomes.put(table, outcome);
        try {
            if (!table.equals("log_finding_action")) {
                store.recordPass(table, clock.instant(), total, table.equals("log_event_count") ? extra[0] : 0, outcome);
            }
        } catch (RuntimeException e) {
            LOG.log(System.Logger.Level.WARNING, "log retention state write failed table={0} cause={1}", table, e.getClass().getSimpleName());
        }
    }

    /** Writes the action table's state row once its two removals (with findings, and orphans) are known. */
    private void record(Map<String, Long> removed, Map<String, String> outcomes, String table, long rolled) {
        String findingOutcome = outcomes.getOrDefault("log_finding", "PARTIAL");
        String own = outcomes.getOrDefault(table, "PARTIAL");
        String outcome = "FAILED".equals(own) || "FAILED".equals(findingOutcome) ? "FAILED"
                : "COMPLETE".equals(own) && "COMPLETE".equals(findingOutcome) ? "COMPLETE" : "PARTIAL";
        outcomes.put(table, outcome);
        try {
            store.recordPass(table, clock.instant(), removed.getOrDefault(table, 0L), rolled, outcome);
        } catch (RuntimeException e) {
            LOG.log(System.Logger.Level.WARNING, "log retention state write failed table={0} cause={1}", table, e.getClass().getSimpleName());
        }
    }

    // ------------------------------------------------------------ read

    /**
     * The counts-only read ({@code GET /api/v2/log-findings/retention}): per managed table its row count, the oldest day it holds,
     * the time of the last pass and the rows that pass removed. No device name, token or line; the answer is the same for every
     * role. A store that cannot be read is UNKNOWN, never an empty table.
     */
    public LogFindingReadService.Answer read() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("time_basis", "DEVICE_LOCAL");
        Retention ages = retention();
        body.put("kept", kept(ages));
        body.put("retention_event_count_days", ages.eventCountDays());
        body.put("retention_keep_days", ages.keepDays());
        body.put("pass_runs", false);
        body.put("counts", "rows per table now; the oldest device-local day each holds; the last pass's time and the rows it removed "
                + "(event counts: rows rolled up to days)");
        List<Map<String, Object>> tables = new ArrayList<>();
        try {
            body.put("pass_runs", settings.settings().enabled());
            Map<String, String> words = policy(ages);
            for (TableState t : store.states()) tables.add(table(t, words));
            body.put("state", "READ");
        } catch (RuntimeException e) {
            LOG.log(System.Logger.Level.WARNING, "log retention read failed cause={0}", e.getClass().getSimpleName());
            tables.clear();
            body.put("state", "UNKNOWN");
            body.put("reason", "RETENTION_STORE_UNREADABLE");
        }
        body.put("tables", tables);
        return LogFindingReadService.Answer.ok(body);
    }

    private static Map<String, Object> table(TableState t, Map<String, String> policy) {
        Map<String, Object> m = new LinkedHashMap<>();
        // "table" is a key the masking layer rewrites as a routing-table name; the field is named "store" so it stays as sent.
        m.put("store", t.table());
        m.put("retention", policy.get(t.table()));
        m.put("rows", t.rows());
        m.put("oldest_day", t.oldestDay() == null ? null : t.oldestDay().toString());
        m.put("last_pass_at", t.lastPassAt() == null ? null : t.lastPassAt().toString());
        m.put("rows_removed_last_pass", t.rowsRemoved());
        m.put("rows_rolled_last_pass", t.rowsRolled());
        m.put("last_pass_outcome", t.lastOutcome());
        return m;
    }
}
