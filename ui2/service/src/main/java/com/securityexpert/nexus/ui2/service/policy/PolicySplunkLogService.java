package com.securityexpert.nexus.ui2.service.policy;

import java.io.ByteArrayOutputStream;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.persistence.splunk.SplunkRuleSearchLog;
import com.securityexpert.nexus.ui2.persistence.splunk.SplunkSearchLog.Result;
import com.securityexpert.nexus.ui2.persistence.splunk.SplunkSettingsStore;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.splunk.SplunkConnection;
import com.securityexpert.nexus.ui2.service.splunk.SplunkCsv;
import com.securityexpert.nexus.ui2.service.splunk.SplunkRunSlots;
import com.securityexpert.nexus.ui2.service.splunk.SplunkSearchGuard;
import com.securityexpert.nexus.ui2.service.splunk.SplunkSearchJob;

/**
 * The traffic of one rule, asked from Splunk (PO_DECISION_RECORD_2026_12_27_SPLUNK_RULE_LOG_QUERY): a Check Point rule by its
 * UID, a Palo Alto rule by its name. One fixed search built from the stored rule and the stored settings, in parts of at most 31 days that run one after the other and
 * end where the stored policy was collected; or, asked since the last install, they run from that install until now
 * ({@link RuleTrafficPeriod}). All parts are whole or there is no file. The file is held in memory until the
 * browser fetched it, at most ten minutes, and never stored or logged.
 */
public final class PolicySplunkLogService implements AutoCloseable {

    static final int PART_DAYS = 31;
    /** In place of a number of days: a question since the last install, whose panel has no shorter period. */
    private static final int SINCE_INSTALL_DAYS = 0;
    static final List<Integer> PERIODS = List.of(1, 7, 31, 62, 93);
    static final int MAX_ROWS = 500_000;
    static final Duration HELD = Duration.ofMinutes(10);
    /** All held files together; the oldest goes first. */
    static final long HELD_BYTES = 200L * 1024 * 1024;
    static final List<String> COLUMNS =
            List.of("time", "src", "dest", "dest_port", "proto", "rule_uid", "action", "count");
    static final List<String> PALO_ALTO_COLUMNS =
            List.of("time", "src", "dest", "dest_port", "transport", "rule", "action", "count");

    /** A time cell of the search: epoch seconds. */
    private static final Pattern EPOCH = Pattern.compile("\\d{1,12}(\\.\\d{1,9})?");

    static final Pattern CHECK_POINT_UID =
            Pattern.compile("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");
    /** What Panorama allows in a rule name; no quote, backslash or wildcard among it, so a quoted name adds no search text. */
    static final Pattern PALO_ALTO_NAME = Pattern.compile("[A-Za-z0-9][A-Za-z0-9 _.-]{0,62}");
    /** Where the Palo Alto traffic log is and what its columns are called (PO 2026-12-27). */
    static final String PALO_ALTO_LOG = "index=paloalto_fw sourcetype=pan:traffic";

    /** A request that is not run, with the words for the person. */
    static final class Refusal extends RuntimeException {
        private static final long serialVersionUID = 1L;
        private final int status;
        private final String code;

        Refusal(int status, String code, String message) {
            super(message);
            this.status = status;
            this.code = code;
        }

        int status() {
            return status;
        }

        Map<String, Object> body() {
            return Map.of("error", code, "message", getMessage());
        }
    }

    private enum State {
        RUNNING, DONE, FAILED, CANCELLED
    }

    private static final class Run {
        final String id = UUID.randomUUID().toString();
        final String actor;
        final String policyId;
        final String ruleId;
        final String uid;
        final String period;
        final int days;
        final String fileName;
        final int parts;
        final List<String> columns;
        final Instant started;
        /** The period of a question since the last install; null for a number of days. */
        final RuleTrafficPeriod since;
        final CountDownLatch cancel = new CountDownLatch(1);
        SplunkRunSlots.Ticket ticket;
        State state = State.RUNNING;
        int part = 1;
        Instant finished;
        String message;
        long rows;
        /** The CSV, until the browser fetched it or its time is over. */
        byte[] file;
        ScheduledFuture<?> expiry;

        Run(String actor, String policyId, String ruleId, String uid, String period, int days, String fileName,
                int parts, List<String> columns, Instant started, RuleTrafficPeriod since) {
            this.started = started;
            this.since = since;
            this.actor = actor;
            this.policyId = policyId;
            this.ruleId = ruleId;
            this.uid = uid;
            this.period = period;
            this.days = days;
            this.fileName = fileName;
            this.parts = parts;
            this.columns = columns;
        }
    }

    /** No file, and why. */
    private static final class NoFile extends Exception {
        private static final long serialVersionUID = 1L;

        NoFile(String message) {
            super(message);
        }
    }

    private final SplunkConnection connection;
    private final SplunkRuleSearchLog log;
    private final SplunkRunSlots slots;
    private final SplunkSearchJob job;
    private final SplunkSearchJob.Limits limits;
    private final int maxRows;
    private final Duration held;
    private final RuleTrafficStart installs;
    /** The end of a period since the last install is the time of the question. */
    private final Clock clock;
    private final Map<String, Run> byActor = new HashMap<>();
    private final ScheduledThreadPoolExecutor timer = new ScheduledThreadPoolExecutor(1, task -> {
        Thread thread = new Thread(task, "splunk-rule-log-expiry");
        thread.setDaemon(true);
        return thread;
    });

    public PolicySplunkLogService(SplunkConnection connection, SplunkRuleSearchLog log, SplunkRunSlots slots,
            RuleTrafficStart installs) {
        this(connection, log, slots, installs, SplunkSearchJob.Limits.DEFAULT, MAX_ROWS, HELD, Clock.systemUTC());
    }

    PolicySplunkLogService(SplunkConnection connection, SplunkRuleSearchLog log, SplunkRunSlots slots,
            SplunkSearchJob.Limits limits, int maxRows, Duration held) {
        this(connection, log, slots, policyId -> Optional.empty(), limits, maxRows, held, Clock.systemUTC());
    }

    PolicySplunkLogService(SplunkConnection connection, SplunkRuleSearchLog log, SplunkRunSlots slots,
            RuleTrafficStart installs, SplunkSearchJob.Limits limits, int maxRows, Duration held, Clock clock) {
        this.installs = installs;
        this.clock = clock;
        this.connection = connection;
        this.log = log;
        this.slots = slots;
        this.job = new SplunkSearchJob(connection, limits);
        this.limits = limits;
        this.maxRows = maxRows;
        this.held = held;
        timer.setRemoveOnCancelPolicy(true);
    }

    /** Whether this rule can be asked, and this person's question for it. */
    synchronized Map<String, Object> current(String actor, PolicySnapshot snapshot, String ruleId) {
        String vendor = snapshot.metadata().vendor();
        Map<String, Object> body = new LinkedHashMap<>();
        boolean byName = "PAN".equals(vendor);
        body.put("availability", !byName && !"CP".equals(vendor) ? "UNSUPPORTED"
                : connection.ready() ? "READY" : "NOT_SET_UP");
        body.put("ruleKey", byName ? "NAME" : "UID");
        Run run = byActor.get(actor);
        boolean ofThisRule = run != null && run.policyId.equals(snapshot.metadata().id()) && run.ruleId.equals(ruleId);
        body.put("run", ofThisRule ? view(run) : null);
        return body;
    }

    /** Answers at once; the parts run on their own thread. */
    Map<String, Object> start(String actor, PolicySnapshot snapshot, String ruleId, int days) {
        if (!PERIODS.contains(days)) throw new Refusal(400, "PERIOD_INVALID", "Choose 1, 7, 31, 62 or 93 days.");
        PolicySnapshot.Rule rule = askable(snapshot, ruleId);
        LocalDate to = collectedDay(snapshot);
        LocalDate from = to.minusDays(days);
        return launch(actor, snapshot, rule, ruleId, days + "d_to_" + to, from.atStartOfDay(ZoneOffset.UTC).toEpochSecond(),
                to.atStartOfDay(ZoneOffset.UTC).toEpochSecond(), from, to, null);
    }

    /**
     * The same question from the last install of the policy until now. {@code entered} counts when the install is unknown
     * or earlier than it ({@link RuleTrafficPeriod}).
     */
    Map<String, Object> startSinceInstall(String actor, PolicySnapshot snapshot, String ruleId, String entered) {
        PolicySnapshot.Rule rule = askable(snapshot, ruleId);
        RuleTrafficPeriod since = RuleTrafficPeriod.sinceInstall(installs, snapshot.metadata().id(), entered, clock);
        return launch(actor, snapshot, rule, ruleId, since.from() + "_to_" + since.to(), since.from().getEpochSecond(),
                since.to().getEpochSecond(), since.from().atOffset(ZoneOffset.UTC).toLocalDate(),
                since.to().atOffset(ZoneOffset.UTC).toLocalDate(), since);
    }

    private static PolicySnapshot.Rule askable(PolicySnapshot snapshot, String ruleId) {
        String vendor = snapshot.metadata().vendor();
        if (!"PAN".equals(vendor) && !"CP".equals(vendor)) {
            throw new Refusal(409, "UNSUPPORTED_VENDOR", "Only a Check Point or Palo Alto rule can be asked for.");
        }
        return rule(snapshot, ruleId);
    }

    private Map<String, Object> launch(String actor, PolicySnapshot snapshot, PolicySnapshot.Rule rule, String ruleId,
            String period, long start, long end, LocalDate from, LocalDate to, RuleTrafficPeriod since) {
        boolean byName = "PAN".equals(snapshot.metadata().vendor());
        boolean hasUid = rule.uuid() != null && CHECK_POINT_UID.matcher(rule.uuid()).matches();
        String uid = hasUid ? rule.uuid() : "-";
        if (byName && (rule.name() == null || !PALO_ALTO_NAME.matcher(rule.name()).matches())) {
            log.recordRule(actor, Result.REFUSED, uid, period, null);
            throw new Refusal(409, "NO_RULE_NAME",
                    "The stored policy holds no name for this rule that Splunk can be asked for.");
        }
        if (!byName && !hasUid) {
            log.recordRule(actor, Result.REFUSED, "-", period, null);
            throw new Refusal(409, "NO_RULE_UID",
                    "The stored policy holds no Check Point UID for this rule, so Splunk cannot be asked for it.");
        }
        SplunkSettingsStore.Settings settings = connection.settings().orElse(null);
        if (settings == null || !connection.ready()) {
            throw new Refusal(409, "NOT_SET_UP", "Splunk is not set up or is switched off.");
        }
        SplunkSearchGuard.Checked search = byName ? paloAlto(rule.name()) : checkPoint(settings, uid);
        long partSeconds = Duration.ofDays(PART_DAYS).toSeconds();
        int parts = (int) ((end - start + partSeconds - 1) / partSeconds);
        // A question since the last install has no number of days.
        int days = since == null ? (int) ((end - start) / Duration.ofDays(1).toSeconds()) : SINCE_INSTALL_DAYS;
        Run run = new Run(actor, snapshot.metadata().id(), ruleId, uid, period, days, fileName(rule, from, to), parts,
                byName ? PALO_ALTO_COLUMNS : COLUMNS, clock.instant(), since);
        synchronized (this) {
            try {
                run.ticket = slots.take(actor);
            } catch (SplunkRunSlots.Full full) {
                throw new Refusal(409, full.code(), full.getMessage());
            }
            // On record before anything is sent; no record, no question.
            try {
                log.recordRule(actor, Result.STARTED, uid, period, null);
            } catch (RuntimeException unrecorded) {
                slots.release(run.ticket);
                throw unrecorded;
            }
            Run before = byActor.get(actor);
            if (before != null) drop(before);
            byActor.put(actor, run);
        }
        Thread thread = new Thread(() -> execute(run, search, start, end), "splunk-rule-log");
        thread.setDaemon(true);
        thread.start();
        synchronized (this) {
            return view(run);
        }
    }

    private static SplunkSearchGuard.Checked checkPoint(SplunkSettingsStore.Settings settings, String uid) {
        // The settings card allows plain names only and the UID matched its form, so nothing here can add search text.
        return checked("search index=" + settings.cpIndex() + " sourcetype=" + settings.cpSourceType() + " rule_uid=\"" + uid
                + "\" action=allowed (proto=6 OR proto=17) | bin _time span=1d | stats count by _time src dest dest_port "
                + "proto rule_uid action | eval time=floor(_time) | table time src dest dest_port proto rule_uid action count");
    }

    private static SplunkSearchGuard.Checked paloAlto(String name) {
        // The name matched PALO_ALTO_NAME, so nothing here can add search text.
        return checked("search " + PALO_ALTO_LOG + " rule=\"" + name + "\" action=allowed (transport=tcp OR transport=udp) "
                + "| bin _time span=1d | stats count by _time src dest dest_port transport rule action "
                + "| eval time=floor(_time) | table time src dest dest_port transport rule action count");
    }

    static SplunkSearchGuard.Checked checked(String text) {
        try {
            return SplunkSearchGuard.check(text);
        } catch (SplunkSearchGuard.Refused refused) {
            throw new Refusal(409, "SEARCH_REFUSED", "The stored index or source type cannot be searched safely.");
        }
    }

    private void execute(Run run, SplunkSearchGuard.Checked search, long start, long end) {
        ByteArrayOutputStream file = new ByteArrayOutputStream();
        long rows = 0;
        String message = null;
        Result outcome = Result.FAILED;
        State state = State.FAILED;
        try {
            write(file, run.columns);
            for (int part = 1; part <= run.parts; part++) {
                synchronized (this) {
                    run.part = part;
                }
                // Splunk's latest is exclusive, so two parts share no second.
                long earliest = start + (part - 1) * Duration.ofDays(PART_DAYS).toSeconds();
                long latest = Math.min(end, earliest + Duration.ofDays(PART_DAYS).toSeconds());
                SplunkSearchJob.Result result =
                        job.run(run.actor, search, Long.toString(earliest), Long.toString(latest), run.cancel);
                if (!result.whole()) {
                    // One part alone can pass the limit; any other cut result is not helped by a shorter period.
                    boolean large = result.rows().size() >= limits.rows() || result.bytes() >= limits.bytes();
                    throw new NoFile("Part " + part + " of " + run.parts + ": " + String.join(" ", result.notes())
                            + (large ? " " + shorter(run.days) : ""));
                }
                rows += result.rows().size();
                if (rows > maxRows) throw new NoFile(tooLarge(run.days));
                append(file, result, part, run);
            }
            state = State.DONE;
            outcome = Result.DONE;
            if (rows == 0) {
                message = "Splunk returned no rows for this rule in the period. That does not prove the rule is unused.";
            }
        } catch (NoFile why) {
            message = why.getMessage();
        } catch (SplunkSearchJob.Failed failed) {
            message = failed.getMessage();
            if (failed.code().equals("CANCELLED")) outcome = Result.CANCELLED;
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            message = "The question was interrupted. Ask again.";
        } catch (RuntimeException | OutOfMemoryError unexpected) {
            // The text of the exception is not passed on: it can quote a row or a request.
            message = "The question could not be completed.";
        }
        synchronized (this) {
            slots.release(run.ticket);
            // A cancel that came while the last page was read: the person was told it is cancelled.
            if (run.state == State.CANCELLED) {
                outcome = Result.CANCELLED;
            } else {
                run.state = state;
                run.message = message;
                run.finished = clock.instant();
                if (state == State.DONE) {
                    run.rows = rows;
                    if (rows > 0) run.file = file.toByteArray();
                }
                hold(run);
            }
        }
        log.recordRule(run.actor, outcome, run.uid, run.period, outcome == Result.DONE ? rows : null);
    }

    /** One part's rows under the one header, in the order of its columns. */
    private static void append(ByteArrayOutputStream file, SplunkSearchJob.Result result, int part, Run run)
            throws NoFile {
        if (result.rows().isEmpty()) return;
        int[] at = run.columns.stream().mapToInt(result.columns()::indexOf).toArray();
        int time = run.columns.indexOf("time");
        for (int column : at) {
            if (column < 0) {
                throw new NoFile("Part " + part + " of " + run.parts + ": Splunk did not return the expected columns.");
            }
        }
        List<String> cells = new ArrayList<>(run.columns.size());
        for (String[] row : result.rows()) {
            cells.clear();
            for (int column : at) cells.add(column < row.length ? row[column] : "");
            if (run.since != null) cells.set(time, notBefore(cells.get(time), run.since.from()));
            write(file, cells);
            if (file.size() > OfflineCsv.MAX_BYTES) throw new NoFile(tooLarge(run.days));
        }
    }

    /**
     * The search counts per day, so the first day's row is stamped at the start of that day, before the install; the
     * analysis would read it as traffic from before the change. A time that cannot be read stays as it is.
     */
    private static String notBefore(String time, Instant start) {
        return EPOCH.matcher(time).matches() && new BigDecimal(time).compareTo(BigDecimal.valueOf(start.getEpochSecond())) < 0
                ? Long.toString(start.getEpochSecond()) : time;
    }

    private static void write(ByteArrayOutputStream file, List<String> cells) {
        StringBuilder line = new StringBuilder();
        for (int i = 0; i < cells.size(); i++) {
            if (i > 0) line.append(',');
            line.append(SplunkCsv.cell(cells.get(i)));
        }
        file.writeBytes(line.append("\r\n").toString().getBytes(StandardCharsets.UTF_8));
    }

    private static String tooLarge(int days) {
        return "The rule has more traffic than one file holds (500,000 rows or 100 MB). " + shorter(days);
    }

    /** What to ask for instead: the next shorter period of the list. */
    static String shorter(int days) {
        if (days == SINCE_INSTALL_DAYS) return "Use the period choice of the rule detail to ask for a shorter period.";
        int at = PERIODS.indexOf(days);
        if (at <= 0) return "There is no shorter period to ask for; upload a log export of a part of the day instead.";
        int next = PERIODS.get(at - 1);
        return "Ask for a shorter period: " + next + (next == 1 ? " day." : " days.");
    }

    synchronized Map<String, Object> cancel(String actor, String runId) {
        Run run = own(actor, runId);
        if (run.state == State.RUNNING) {
            run.state = State.CANCELLED;
            run.message = "Cancelled.";
            run.finished = clock.instant();
            run.cancel.countDown();
            slots.release(run.ticket);
            hold(run);
        }
        return view(run);
    }

    /** The file and its name. {@code fetched} drops it: it is held only until the browser has it. */
    record Download(String fileName, byte[] content, Runnable fetched) {
        @Override public String toString() {
            return "Download[redacted]";
        }
    }

    synchronized Download download(String actor, String runId) {
        Run run = own(actor, runId);
        if (run.file == null) throw new Refusal(409, "NO_FILE", "There is no file for this question.");
        return new Download(run.fileName, run.file, () -> forget(run));
    }

    private synchronized void forget(Run run) {
        if (byActor.get(run.actor) == run) drop(run);
    }

    /** Starts the ten minutes and keeps the held files within their bound. */
    private void hold(Run run) {
        if (byActor.get(run.actor) != run) return;
        if (run.expiry != null) run.expiry.cancel(false);
        run.expiry = timer.schedule(() -> forget(run), held.toMillis(), TimeUnit.MILLISECONDS);
        List<Run> files = new ArrayList<>(byActor.values().stream().filter(r -> r.file != null).toList());
        files.sort(Comparator.comparing(r -> r.finished));
        long total = files.stream().mapToLong(r -> r.file.length).sum();
        for (Run oldest : files) {
            if (total <= HELD_BYTES || oldest == run) break;
            total -= oldest.file.length;
            drop(oldest);
        }
    }

    private void drop(Run run) {
        if (run.expiry != null) run.expiry.cancel(false);
        run.file = null;
        byActor.remove(run.actor, run);
    }

    /** Another person's question does not exist for this one. */
    private Run own(String actor, String runId) {
        Run run = byActor.get(actor);
        if (run == null || !run.id.equals(runId)) {
            throw new Refusal(404, "RESULT_GONE", "This answer is no longer held. Ask again.");
        }
        return run;
    }

    private Map<String, Object> view(Run run) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("runId", run.id);
        body.put("state", run.state.name());
        body.put("elapsedSeconds",
                Duration.between(run.started, run.finished == null ? clock.instant() : run.finished).toSeconds());
        body.put("part", run.part);
        body.put("parts", run.parts);
        body.put("message", run.message);
        body.put("rows", run.rows);
        body.put("fileName", run.file == null ? null : run.fileName);
        // Null for a number of days, so the screen never takes one kind of answer for the other.
        body.put("from", run.since == null ? null : run.since.from().toString());
        body.put("to", run.since == null ? null : run.since.to().toString());
        body.put("fromSource", run.since == null ? null : run.since.fromSource());
        body.put("shortened", run.since == null ? null : run.since.shortened());
        return body;
    }

    /** The rule of the stored policy; its UID comes from here and never from the browser. */
    static PolicySnapshot.Rule rule(PolicySnapshot snapshot, String ruleId) {
        List<PolicySnapshot.Rule> found = new ArrayList<>();
        Set<String> uids = new LinkedHashSet<>();
        for (var section : snapshot.sections()) {
            for (var rule : section.rules()) {
                if (ruleId != null && (ruleId.equals(rule.id()) || ruleId.equals(rule.uuid()))) {
                    found.add(rule);
                    uids.add(rule.uuid());
                }
            }
        }
        if (found.isEmpty()) throw new Refusal(404, "RULE_NOT_FOUND", "The stored policy does not hold this rule.");
        if (uids.size() > 1) throw new Refusal(409, "RULE_AMBIGUOUS", "More than one stored rule answers to this id.");
        return found.get(0);
    }

    /** The log ends where this day starts, so it is never newer than the policy. */
    private static LocalDate collectedDay(PolicySnapshot snapshot) {
        String collected = snapshot.metadata().collectedAt();
        if (collected != null) {
            try {
                return OffsetDateTime.parse(collected).withOffsetSameInstant(ZoneOffset.UTC).toLocalDate();
            } catch (DateTimeParseException unreadable) {
                // Refused below.
            }
        }
        throw new Refusal(409, "COLLECTION_TIME_UNKNOWN", "When the stored policy was collected is not known.");
    }

    /** A file name from the rule's name: letters, digits, dot, dash and underscore only. */
    static String fileName(PolicySnapshot.Rule rule, LocalDate from, LocalDate to) {
        String name = rule.name() == null ? "" : rule.name().replaceAll("[^A-Za-z0-9._-]+", "_");
        if (name.isBlank() || name.equals("_")) name = "rule_" + rule.number();
        return "splunk_" + name.substring(0, Math.min(name.length(), 60)) + "_" + from + "_" + to + ".csv";
    }

    @Override
    public synchronized void close() {
        byActor.values().forEach(run -> run.cancel.countDown());
        byActor.clear();
        timer.shutdownNow();
    }
}
