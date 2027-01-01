package com.securityexpert.nexus.ui2.service.policy;

import java.io.ByteArrayOutputStream;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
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
 * The accesses that passed on one rule from its package's last install until the question, asked from Splunk
 * (RULE_ACTIVITY_CHECKER_2026_12_30): a Check Point rule by its UID, a Palo Alto rule by its name. One fixed search built
 * from the stored rule and the stored settings, in parts of at most 31 days that run one after the other. All parts are
 * whole or there is no answer. The answer is held in memory for at most ten minutes and never stored or logged.
 *
 * <p>The search counts per day, so one question gives both the accesses and, for tcp and udp, the day rows in the file form of
 * {@link PolicySplunkLogService}, which the narrowing analysis reads. When the per-day answer is larger than one answer
 * holds, the accesses are asked without days and there are no day rows.</p>
 */
public final class PolicyRuleTrafficService implements AutoCloseable {

    static final int PART_DAYS = 31;
    static final int MAX_ROWS = 500_000;
    static final int VIEW_ROWS = 1_000;
    static final Duration HELD = Duration.ofMinutes(10);
    /** All held answers together; the oldest goes first. */
    static final long HELD_BYTES = 200L * 1024 * 1024;
    /**
     * Stands for a value the log does not have, so that the count keeps the event: a port or protocol (ICMP) is shown
     * empty, a source or destination stays as this.
     */
    private static final String NONE = "-";
    private static final Pattern COUNT = Pattern.compile("\\d{1,18}");
    private static final Pattern EPOCH = Pattern.compile("\\d{1,12}(\\.\\d{1,9})?");

    private enum State {
        RUNNING, DONE, FAILED, CANCELLED
    }

    private record Flow(String src, String dest, String port, String proto) {
    }

    /** {@code first} and {@code last} are epoch seconds. */
    private record Seen(long count, long first, long last) {
        Seen plus(Seen other) {
            return new Seen(count + other.count, Math.min(first, other.first), Math.max(last, other.last));
        }
    }

    private static final class Run {
        final String id = UUID.randomUUID().toString();
        final String actor;
        final String policyId;
        final String ruleId;
        final String uid;
        /** The vendor's name of the protocol column. */
        final String protoColumn;
        final Instant from;
        final Instant to;
        final String fromSource;
        final boolean shortened;
        final String fileName;
        final int parts;
        final Instant started;
        final CountDownLatch cancel = new CountDownLatch(1);
        SplunkRunSlots.Ticket ticket;
        State state = State.RUNNING;
        int part = 1;
        Instant finished;
        String message;
        int total;
        List<Map<String, Object>> rows = List.of();
        /** The CSV of all rows, until its time is over. */
        byte[] file;
        /** The day rows as the narrowing analysis reads them; null when there is none or none is held. */
        byte[] logFile;
        /** How many day rows there are; null when they are not available, and then {@code logNote} says why. */
        Long logRows;
        String logNote;
        ScheduledFuture<?> expiry;

        Run(String actor, String policyId, String ruleId, String uid, String protoColumn, Instant from, Instant to,
                String fromSource, boolean shortened, String fileName, Instant started) {
            this.actor = actor;
            this.policyId = policyId;
            this.ruleId = ruleId;
            this.uid = uid;
            this.protoColumn = protoColumn;
            this.from = from;
            this.to = to;
            this.fromSource = fromSource;
            this.shortened = shortened;
            this.fileName = fileName;
            long partSeconds = Duration.ofDays(PART_DAYS).toSeconds();
            this.parts = (int) ((to.getEpochSecond() - from.getEpochSecond() + partSeconds - 1) / partSeconds);
            this.started = started;
        }

        String period() {
            return from + "_to_" + to;
        }
    }

    /** The day rows of one question, built part by part. */
    private static final class DayLog {
        final ByteArrayOutputStream file = new ByteArrayOutputStream();
        long rows;
        /** False once the day rows are larger than one file holds: then they are dropped and only the accesses go on. */
        boolean whole = true;

        void drop() {
            whole = false;
            file.reset();
        }
    }

    /** No answer, and why. */
    private static final class NoAnswer extends Exception {
        private static final long serialVersionUID = 1L;

        NoAnswer(String message) {
            super(message);
        }
    }

    private final SplunkConnection connection;
    private final SplunkRuleSearchLog log;
    private final SplunkRunSlots slots;
    private final RuleTrafficStart installs;
    private final SplunkSearchJob job;
    private final SplunkSearchJob.Limits limits;
    private final int maxRows;
    private final Duration held;
    /** The end of the period is the time of the question. */
    private final Clock clock;
    private final Map<String, Run> byActor = new HashMap<>();
    private final ScheduledThreadPoolExecutor timer = new ScheduledThreadPoolExecutor(1, task -> {
        Thread thread = new Thread(task, "splunk-rule-traffic-expiry");
        thread.setDaemon(true);
        return thread;
    });

    public PolicyRuleTrafficService(SplunkConnection connection, SplunkRuleSearchLog log, SplunkRunSlots slots,
            RuleTrafficStart installs) {
        this(connection, log, slots, installs, SplunkSearchJob.Limits.DEFAULT, MAX_ROWS, HELD, Clock.systemUTC());
    }

    PolicyRuleTrafficService(SplunkConnection connection, SplunkRuleSearchLog log, SplunkRunSlots slots,
            RuleTrafficStart installs, SplunkSearchJob.Limits limits, int maxRows, Duration held, Clock clock) {
        this.connection = connection;
        this.log = log;
        this.slots = slots;
        this.installs = installs;
        this.job = new SplunkSearchJob(connection, limits);
        this.limits = limits;
        this.maxRows = maxRows;
        this.held = held;
        this.clock = clock;
        timer.setRemoveOnCancelPolicy(true);
    }

    /** Whether this rule can be asked, and this person's question for it. */
    synchronized Map<String, Object> current(String actor, PolicySnapshot snapshot, String ruleId) {
        String vendor = snapshot.metadata().vendor();
        boolean byName = "PAN".equals(vendor);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("availability", !byName && !"CP".equals(vendor) ? "UNSUPPORTED"
                : connection.ready() ? "READY" : "NOT_SET_UP");
        body.put("ruleKey", byName ? "NAME" : "UID");
        Run run = byActor.get(actor);
        boolean ofThisRule = run != null && run.policyId.equals(snapshot.metadata().id()) && run.ruleId.equals(ruleId);
        body.put("run", ofThisRule ? view(run) : null);
        return body;
    }

    /** Answers at once; the parts run on their own thread. {@code entered}: see {@link RuleTrafficPeriod}. */
    Map<String, Object> start(String actor, PolicySnapshot snapshot, String ruleId, String entered) {
        boolean byName = "PAN".equals(snapshot.metadata().vendor());
        if (!byName && !"CP".equals(snapshot.metadata().vendor())) {
            throw refusal(409, "UNSUPPORTED_VENDOR", "Only a Check Point or Palo Alto rule can be asked for.");
        }
        PolicySnapshot.Rule rule = PolicySplunkLogService.rule(snapshot, ruleId);
        RuleTrafficPeriod since = RuleTrafficPeriod.sinceInstall(installs, snapshot.metadata().id(), entered, clock);
        Instant from = since.from(), to = since.to();
        boolean hasUid = rule.uuid() != null && PolicySplunkLogService.CHECK_POINT_UID.matcher(rule.uuid()).matches();
        String uid = hasUid ? rule.uuid() : "-";
        String period = from + "_to_" + to;
        if (byName && (rule.name() == null || !PolicySplunkLogService.PALO_ALTO_NAME.matcher(rule.name()).matches())) {
            log.recordRule(actor, Result.REFUSED, uid, period, null);
            throw refusal(409, "NO_RULE_NAME", "The stored policy holds no name for this rule that Splunk can be asked for.");
        }
        if (!byName && !hasUid) {
            log.recordRule(actor, Result.REFUSED, "-", period, null);
            throw refusal(409, "NO_RULE_UID",
                    "The stored policy holds no Check Point UID for this rule, so Splunk cannot be asked for it.");
        }
        SplunkSettingsStore.Settings settings = connection.settings().orElse(null);
        if (settings == null || !connection.ready()) {
            throw refusal(409, "NOT_SET_UP", "Splunk is not set up or is switched off.");
        }
        String protoColumn = byName ? "transport" : "proto";
        String asked = byName
                ? PolicySplunkLogService.PALO_ALTO_LOG + " rule=\"" + rule.name() + "\""
                : "index=" + settings.cpIndex() + " sourcetype=" + settings.cpSourceType() + " rule_uid=\"" + uid + "\"";
        SplunkSearchGuard.Checked daily = dailySearch(asked, protoColumn, byName ? "rule" : "rule_uid");
        SplunkSearchGuard.Checked search = search(asked, protoColumn);
        Run run = new Run(actor, snapshot.metadata().id(), ruleId, uid, protoColumn, from, to,
                since.fromSource(), since.shortened(),
                PolicySplunkLogService.fileName(rule, from.atOffset(ZoneOffset.UTC).toLocalDate(),
                        to.atOffset(ZoneOffset.UTC).toLocalDate()),
                clock.instant());
        synchronized (this) {
            // This person's earlier question here gives up its place to the new one.
            Run before = byActor.get(actor);
            if (before != null) stop(before);
            try {
                run.ticket = slots.take(actor);
            } catch (SplunkRunSlots.Full full) {
                throw refusal(409, full.code(), full.getMessage());
            }
            // On record before anything is sent; no record, no question.
            try {
                log.recordRule(actor, Result.STARTED, uid, run.period(), null);
            } catch (RuntimeException unrecorded) {
                slots.release(run.ticket);
                throw unrecorded;
            }
            if (before != null) drop(before);
            byActor.put(actor, run);
        }
        Thread thread = new Thread(() -> execute(run, daily, search), "splunk-rule-traffic");
        thread.setDaemon(true);
        thread.start();
        synchronized (this) {
            return view(run);
        }
    }

    /** {@code rule}: built from the settings and a UID or name that matched its pattern, so it adds no search text. */
    private static SplunkSearchGuard.Checked search(String rule, String proto) {
        return PolicySplunkLogService.checked("search " + rule + " action=allowed | fillnull value=\"" + NONE
                + "\" src dest dest_port " + proto + " | stats count min(_time) as first max(_time) as last by src dest dest_port "
                + proto + " | table src dest dest_port " + proto + " count first last");
    }

    /**
     * The same question with the day in a field of its own, so that {@code first} and {@code last} stay the real times. It
     * also groups by the rule and action columns of the day rows; the accesses add those groups together again.
     */
    private static SplunkSearchGuard.Checked dailySearch(String rule, String proto, String ruleColumn) {
        String by = " src dest dest_port " + proto + " " + ruleColumn + " action";
        return PolicySplunkLogService.checked("search " + rule + " action=allowed | fillnull value=\"" + NONE
                + "\" src dest dest_port " + proto + " | bin span=1d _time as day | stats count min(_time) as first "
                + "max(_time) as last by day" + by + " | eval day=floor(day) | table day" + by + " count first last");
    }

    private void execute(Run run, SplunkSearchGuard.Checked daily, SplunkSearchGuard.Checked search) {
        Map<Flow, Seen> merged = new HashMap<>();
        DayLog days = new DayLog();
        List<Map<String, Object>> shown = List.of();
        byte[] file = null;
        String message = null;
        Result outcome = Result.FAILED;
        State state = State.FAILED;
        // Whether Splunk is still asked per day.
        boolean perDay = true;
        try {
            PolicySplunkLogService.write(days.file, logColumns(run));
            for (int part = 1; part <= run.parts; part++) {
                synchronized (this) {
                    run.part = part;
                }
                // Splunk's latest is exclusive, so two parts share no second.
                long earliest = run.from.getEpochSecond() + (part - 1) * Duration.ofDays(PART_DAYS).toSeconds();
                long latest = Math.min(run.to.getEpochSecond(), earliest + Duration.ofDays(PART_DAYS).toSeconds());
                SplunkSearchJob.Result result = job.run(run.actor, perDay ? daily : search, Long.toString(earliest),
                        Long.toString(latest), run.cancel);
                // Days make more rows than the accesses have: this part and the rest are asked without them.
                if (!result.whole() && perDay
                        && (result.rows().size() >= limits.rows() || result.bytes() >= limits.bytes())) {
                    perDay = false;
                    days.drop();
                    result = job.run(run.actor, search, Long.toString(earliest), Long.toString(latest), run.cancel);
                }
                if (!result.whole()) {
                    throw new NoAnswer("Part " + part + " of " + run.parts + ": " + String.join(" ", result.notes()));
                }
                merge(merged, result, part, run);
                if (perDay && days.whole) appendDays(days, result, part, run);
            }
            List<Map.Entry<Flow, Seen>> ordered = new ArrayList<>(merged.entrySet());
            ordered.sort(ORDER);
            file = csv(ordered);
            shown = ordered.stream().limit(VIEW_ROWS).map(PolicyRuleTrafficService::row).toList();
            state = State.DONE;
            outcome = Result.DONE;
            if (merged.isEmpty()) {
                message = "No passed traffic was found for this rule in the period. This alone does not prove the rule is "
                        + "unused: logging can be off and logs can arrive late.";
            }
        } catch (NoAnswer why) {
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
            // A cancelled or replaced run already gave up its place, and the person was told it is cancelled.
            if (run.state == State.CANCELLED) {
                outcome = Result.CANCELLED;
            } else {
                slots.release(run.ticket);
                run.state = state;
                run.message = message;
                run.finished = clock.instant();
                if (state == State.DONE) {
                    run.total = merged.size();
                    run.rows = shown;
                    run.file = file;
                    if (perDay && days.whole) {
                        run.logRows = days.rows;
                        if (days.rows > 0) run.logFile = days.file.toByteArray();
                    } else {
                        run.logNote = "The traffic per day is more than one answer holds, so no narrower rules can be "
                                + "worked out from it.";
                    }
                }
                hold(run);
            }
        }
        log.recordRule(run.actor, outcome, run.uid, run.period(),
                outcome == Result.DONE ? (long) merged.size() : null);
    }

    /** Adds one part's rows; a row that cannot be read ends the question. */
    private void merge(Map<Flow, Seen> merged, SplunkSearchJob.Result result, int part, Run run) throws NoAnswer {
        if (result.rows().isEmpty()) return;
        String where = "Part " + part + " of " + run.parts + ": ";
        int[] at = List.of("src", "dest", "dest_port", run.protoColumn, "count", "first", "last").stream()
                .mapToInt(result.columns()::indexOf).toArray();
        for (int column : at) {
            if (column < 0) throw new NoAnswer(where + "Splunk did not return the expected columns.");
        }
        String[] cells = new String[at.length];
        for (String[] row : result.rows()) {
            for (int i = 0; i < at.length; i++) cells[i] = at[i] < row.length ? row[at[i]] : "";
            if (cells[0].isBlank() || cells[1].isBlank() || !COUNT.matcher(cells[4]).matches()
                    || !EPOCH.matcher(cells[5]).matches() || !EPOCH.matcher(cells[6]).matches()) {
                throw new NoAnswer(where + "Splunk returned a row that cannot be read.");
            }
            Flow flow = new Flow(cells[0], cells[1], value(cells[2]), value(cells[3]));
            Seen seen = new Seen(Long.parseLong(cells[4]), new BigDecimal(cells[5]).longValue(),
                    new BigDecimal(cells[6]).longValue());
            merged.merge(flow, seen, Seen::plus);
            if (merged.size() > maxRows) throw new NoAnswer(tooLarge());
        }
    }

    private static List<String> logColumns(Run run) {
        return run.protoColumn.equals("transport") ? PolicySplunkLogService.PALO_ALTO_COLUMNS
                : PolicySplunkLogService.COLUMNS;
    }

    /**
     * One part's day rows as {@link PolicySplunkLogService} writes them: tcp and udp only, no row without a source,
     * destination or port, and no row stamped before the start of the period.
     */
    private void appendDays(DayLog days, SplunkSearchJob.Result result, int part, Run run) throws NoAnswer {
        if (result.rows().isEmpty()) return;
        List<String> columns = logColumns(run);
        // The search names the day "day"; the file names it "time".
        int[] at = columns.stream().mapToInt(c -> result.columns().indexOf(c.equals("time") ? "day" : c)).toArray();
        for (int column : at) {
            if (column < 0) {
                throw new NoAnswer("Part " + part + " of " + run.parts + ": Splunk did not return the expected columns.");
            }
        }
        boolean paloAlto = run.protoColumn.equals("transport");
        List<String> cells = new ArrayList<>(columns.size());
        for (String[] row : result.rows()) {
            cells.clear();
            for (int column : at) cells.add(column < row.length ? row[column] : "");
            String proto = cells.get(4);
            boolean tcpOrUdp = paloAlto ? proto.equalsIgnoreCase("tcp") || proto.equalsIgnoreCase("udp")
                    : proto.equals("6") || proto.equals("17");
            if (!tcpOrUdp || cells.subList(1, 4).contains(NONE)) continue;
            if (!EPOCH.matcher(cells.get(0)).matches()) {
                throw new NoAnswer("Part " + part + " of " + run.parts + ": Splunk returned a row that cannot be read.");
            }
            cells.set(0, notBefore(cells.get(0), run.from));
            PolicySplunkLogService.write(days.file, cells);
            days.rows++;
            if (days.rows > maxRows || days.file.size() > OfflineCsv.MAX_BYTES) {
                days.drop();
                return;
            }
        }
    }

    /**
     * The search counts per day, so the first day's row is stamped at the start of that day, before the period; the
     * analysis would read it as traffic from before the change.
     */
    private static String notBefore(String day, Instant start) {
        return new BigDecimal(day).compareTo(BigDecimal.valueOf(start.getEpochSecond())) < 0
                ? Long.toString(start.getEpochSecond()) : day;
    }

    private static String value(String cell) {
        return cell.equals(NONE) ? "" : cell;
    }

    private static final Comparator<Map.Entry<Flow, Seen>> ORDER =
            Comparator.<Map.Entry<Flow, Seen>>comparingLong(e -> e.getValue().count()).reversed()
                    .thenComparing(e -> e.getKey().src())
                    .thenComparing(e -> e.getKey().dest())
                    .thenComparing(e -> e.getKey().port())
                    .thenComparing(e -> e.getKey().proto());

    private static byte[] csv(List<Map.Entry<Flow, Seen>> rows) throws NoAnswer {
        ByteArrayOutputStream file = new ByteArrayOutputStream();
        file.writeBytes("src,dest,port,proto,count,first,last\r\n".getBytes(StandardCharsets.UTF_8));
        for (var entry : rows) {
            Flow flow = entry.getKey();
            Seen seen = entry.getValue();
            String line = String.join(",", address(flow.src()), address(flow.dest()),
                    SplunkCsv.cell(flow.port()), SplunkCsv.cell(flow.proto()), Long.toString(seen.count()),
                    Instant.ofEpochSecond(seen.first()).toString(), Instant.ofEpochSecond(seen.last()).toString());
            file.writeBytes((line + "\r\n").getBytes(StandardCharsets.UTF_8));
            if (file.size() > OfflineCsv.MAX_BYTES) throw new NoAnswer(tooLarge());
        }
        return file.toByteArray();
    }

    /** The placeholder is this class's own text, so it needs no guard against being read as a formula. */
    private static String address(String value) {
        return value.equals(NONE) ? NONE : SplunkCsv.cell(value);
    }

    private static Map<String, Object> row(Map.Entry<Flow, Seen> entry) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("src", entry.getKey().src());
        row.put("dest", entry.getKey().dest());
        row.put("port", entry.getKey().port());
        row.put("proto", entry.getKey().proto());
        row.put("count", entry.getValue().count());
        row.put("first", Instant.ofEpochSecond(entry.getValue().first()).toString());
        row.put("last", Instant.ofEpochSecond(entry.getValue().last()).toString());
        return row;
    }

    private static String tooLarge() {
        return "The rule has more traffic than one answer holds (500,000 rows or 100 MB).";
    }

    private static PolicySplunkLogService.Refusal refusal(int status, String code, String message) {
        return new PolicySplunkLogService.Refusal(status, code, message);
    }

    synchronized Map<String, Object> cancel(String actor, String runId) {
        Run run = own(actor, runId);
        if (run.state == State.RUNNING) {
            stop(run);
            hold(run);
        }
        return view(run);
    }

    /** Ends a running question and frees its place; nothing for one that has ended. */
    private void stop(Run run) {
        if (run.state != State.RUNNING) return;
        run.state = State.CANCELLED;
        run.message = "Cancelled.";
        run.finished = clock.instant();
        run.cancel.countDown();
        slots.release(run.ticket);
    }

    record Download(String fileName, byte[] content) {
        @Override public String toString() {
            return "Download[redacted]";
        }
    }

    /** {@code kind}: null for the file of the accesses, {@code log} for the day rows of the analysis. */
    synchronized Download download(String actor, String runId, String kind) {
        if (kind != null && !kind.equals("log")) throw refusal(400, "KIND_INVALID", "There is no file of this kind.");
        Run run = own(actor, runId);
        byte[] content = kind == null ? run.file : run.logFile;
        if (content == null) throw refusal(409, "NO_FILE", "There is no file for this question.");
        return new Download(run.fileName, content);
    }

    private synchronized void forget(Run run) {
        if (byActor.get(run.actor) == run) drop(run);
    }

    /** Starts the ten minutes and keeps the held answers within their bound. */
    private void hold(Run run) {
        if (byActor.get(run.actor) != run) return;
        if (run.expiry != null) run.expiry.cancel(false);
        run.expiry = timer.schedule(() -> forget(run), held.toMillis(), TimeUnit.MILLISECONDS);
        List<Run> files = new ArrayList<>(byActor.values().stream().filter(r -> r.file != null).toList());
        files.sort(Comparator.comparing(r -> r.finished));
        long total = files.stream().mapToLong(PolicyRuleTrafficService::heldBytes).sum();
        for (Run oldest : files) {
            if (total <= HELD_BYTES || oldest == run) break;
            total -= heldBytes(oldest);
            drop(oldest);
        }
    }

    private static long heldBytes(Run run) {
        return (long) run.file.length + (run.logFile == null ? 0 : run.logFile.length);
    }

    private void drop(Run run) {
        if (run.expiry != null) run.expiry.cancel(false);
        run.file = null;
        run.logFile = null;
        run.rows = List.of();
        byActor.remove(run.actor, run);
    }

    /** Another person's question does not exist for this one. */
    private Run own(String actor, String runId) {
        Run run = byActor.get(actor);
        if (run == null || !run.id.equals(runId)) {
            throw refusal(404, "RESULT_GONE", "This answer is no longer held. Ask again.");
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
        body.put("from", run.from.toString());
        body.put("to", run.to.toString());
        body.put("fromSource", run.fromSource);
        body.put("shortened", run.shortened);
        body.put("total", run.total);
        body.put("rows", run.rows);
        body.put("logRows", run.logRows);
        body.put("logNote", run.logNote);
        return body;
    }

    @Override
    public synchronized void close() {
        byActor.values().forEach(run -> run.cancel.countDown());
        byActor.clear();
        timer.shutdownNow();
    }
}
