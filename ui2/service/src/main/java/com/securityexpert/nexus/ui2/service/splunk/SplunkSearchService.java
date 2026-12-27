package com.securityexpert.nexus.ui2.service.splunk;

import java.io.IOException;
import java.io.Writer;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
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

import com.securityexpert.nexus.ui2.persistence.splunk.SplunkSearchLog;

/**
 * The free Splunk search (PO 2026-12-27): one running search per person and two in all, its rows held in memory for at most
 * ten minutes, one result per person. Rows and search texts are never stored or logged; the audit row holds who, when, the
 * period, the length of the search and the result.
 */
public final class SplunkSearchService implements AutoCloseable {

    static final int SHOWN_ROWS = 1_000;
    static final int SHOWN_CELL = 2_000;
    static final Duration HELD = Duration.ofMinutes(10);
    /** All held results together, counted as the CSV they were read from; the oldest goes first. */
    static final long HELD_BYTES = 200L * 1024 * 1024;

    private static final Map<String, String> PERIODS =
            Map.of("24h", "-24h", "7d", "-7d", "31d", "-31d", "93d", "-93d");
    private static final Pattern NUMBER = Pattern.compile("-?\\d{1,30}(\\.\\d{1,30})?([eE][-+]?\\d{1,3})?");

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

    /** {@code label}: the period as the audit row names it. */
    private record Period(String label, String earliest, String latest) {
    }

    private enum State {
        RUNNING, DONE, FAILED, CANCELLED
    }

    private static final class Run {
        final String id = UUID.randomUUID().toString();
        final String actor;
        /** Given back to its owner only, so the field can be filled again; never stored or logged. */
        final String search;
        final Instant started;
        final CountDownLatch cancel = new CountDownLatch(1);
        State state = State.RUNNING;
        Instant finished;
        SplunkSearchJob.Result result;
        String message;
        ScheduledFuture<?> expiry;
        SplunkRunSlots.Ticket ticket;

        Run(String actor, String search, Instant started) {
            this.actor = actor;
            this.search = search;
            this.started = started;
        }
    }

    private final SplunkConnection connection;
    private final SplunkSearchLog log;
    private final SplunkSearchJob job;
    private final Duration held;
    private final Map<String, Run> byActor = new HashMap<>();
    private final ScheduledThreadPoolExecutor timer = new ScheduledThreadPoolExecutor(1, task -> {
        Thread thread = new Thread(task, "splunk-search-expiry");
        thread.setDaemon(true);
        return thread;
    });

    private final SplunkRunSlots slots;

    public SplunkSearchService(SplunkConnection connection, SplunkSearchLog log, SplunkRunSlots slots) {
        this(connection, log, SplunkSearchJob.Limits.DEFAULT, HELD, slots);
    }

    SplunkSearchService(SplunkConnection connection, SplunkSearchLog log, SplunkSearchJob.Limits limits, Duration held) {
        this(connection, log, limits, held, new SplunkRunSlots());
    }

    private SplunkSearchService(SplunkConnection connection, SplunkSearchLog log, SplunkSearchJob.Limits limits,
            Duration held, SplunkRunSlots slots) {
        this.slots = slots;
        this.connection = connection;
        this.log = log;
        this.job = new SplunkSearchJob(connection, limits);
        this.held = held;
        timer.setRemoveOnCancelPolicy(true);
    }

    /** Whether a search can be asked, and this person's running or held search. */
    synchronized Map<String, Object> current(String actor) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("ready", connection.ready());
        Run run = byActor.get(actor);
        body.put("run", run == null ? null : view(run, null, false));
        return body;
    }

    /** Answers at once with the id; the search runs on its own thread. */
    Map<String, Object> start(String actor, String search, String period, String from, String to) {
        Period when = period(period, from, to);
        int length = search == null ? 0 : search.length();
        SplunkSearchGuard.Checked checked;
        try {
            checked = SplunkSearchGuard.check(search);
        } catch (SplunkSearchGuard.Refused refused) {
            log.record(actor, SplunkSearchLog.Result.REFUSED, when.label(), length, null);
            throw new Refusal(400, "SEARCH_REFUSED", refused.getMessage());
        }
        if (!connection.ready()) throw new Refusal(409, "NOT_SET_UP", "Splunk is not set up or is switched off.");
        Run run;
        synchronized (this) {
            SplunkRunSlots.Ticket ticket;
            try {
                ticket = slots.take(actor);
            } catch (SplunkRunSlots.Full full) {
                throw new Refusal(409, full.code(), full.getMessage());
            }
            // On record before anything is sent; no record, no search.
            try {
                log.record(actor, SplunkSearchLog.Result.STARTED, when.label(), length, null);
            } catch (RuntimeException unrecorded) {
                slots.release(ticket);
                throw unrecorded;
            }
            Run before = byActor.get(actor);
            if (before != null) drop(before);
            run = new Run(actor, search, Instant.now());
            run.ticket = ticket;
            byActor.put(actor, run);
        }
        Run started = run;
        Thread thread = new Thread(() -> execute(started, checked, when, length), "splunk-search");
        thread.setDaemon(true);
        thread.start();
        synchronized (this) {
            return view(started, null, false);
        }
    }

    private void execute(Run run, SplunkSearchGuard.Checked search, Period when, int length) {
        SplunkSearchJob.Result result = null;
        String message = null;
        SplunkSearchLog.Result outcome = SplunkSearchLog.Result.FAILED;
        try {
            result = job.run(run.actor, search, when.earliest(), when.latest(), run.cancel);
            outcome = result.whole() ? SplunkSearchLog.Result.DONE : SplunkSearchLog.Result.PARTIAL;
        } catch (SplunkSearchJob.Failed failed) {
            message = failed.getMessage();
            if (failed.code().equals("CANCELLED")) outcome = SplunkSearchLog.Result.CANCELLED;
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            message = "The search was interrupted.";
        } catch (RuntimeException | OutOfMemoryError unexpected) {
            // The text of the exception is not passed on: it can quote a row or a request.
            message = "The search could not be completed.";
        }
        Long rows = null;
        synchronized (this) {
            slots.release(run.ticket);
            // A cancel that came while the last page was read: the person was told it is cancelled.
            if (run.state == State.CANCELLED) outcome = SplunkSearchLog.Result.CANCELLED;
            else {
                run.state = result == null ? State.FAILED : State.DONE;
                run.result = result;
                run.message = message;
                run.finished = Instant.now();
                if (result != null) rows = (long) result.rows().size();
                hold(run);
            }
        }
        log.record(run.actor, outcome, when.label(), length, rows);
    }

    /** Starts the ten minutes and keeps the held results within their bound. */
    private void hold(Run run) {
        if (byActor.get(run.actor) != run) return;
        if (run.expiry != null) run.expiry.cancel(false);
        run.expiry = timer.schedule(() -> expire(run), held.toMillis(), TimeUnit.MILLISECONDS);
        List<Run> results = new ArrayList<>(byActor.values().stream().filter(r -> r.result != null).toList());
        results.sort(Comparator.comparing(r -> r.finished));
        long total = results.stream().mapToLong(r -> r.result.bytes()).sum();
        for (Run oldest : results) {
            if (total <= HELD_BYTES || oldest == run) break;
            total -= oldest.result.bytes();
            drop(oldest);
        }
    }

    private synchronized void expire(Run run) {
        if (byActor.get(run.actor) == run) drop(run);
    }

    private void drop(Run run) {
        if (run.expiry != null) run.expiry.cancel(false);
        run.result = null;
        byActor.remove(run.actor, run);
    }

    synchronized Map<String, Object> read(String actor, String id, Integer sort, boolean descending) {
        return view(own(actor, id), sort, descending);
    }

    synchronized Map<String, Object> cancel(String actor, String id) {
        Run run = own(actor, id);
        if (run.state == State.RUNNING) {
            run.state = State.CANCELLED;
            run.message = "Cancelled.";
            run.finished = Instant.now();
            run.cancel.countDown();
            slots.release(run.ticket);
            hold(run);
        }
        return view(run, null, false);
    }

    /** Writes every held row as CSV, in the order Splunk returned them. */
    interface Download {
        void write(Writer out) throws IOException;
    }

    synchronized Download download(String actor, String id) {
        SplunkSearchJob.Result result = own(actor, id).result;
        if (result == null) throw new Refusal(409, "NO_RESULT", "This search has no result to download.");
        return out -> {
            record(out, result.columns(), result.columns().size());
            for (String[] row : result.rows()) record(out, java.util.Arrays.asList(row), result.columns().size());
        };
    }

    private static void record(Writer out, List<String> cells, int width) throws IOException {
        for (int i = 0; i < width; i++) {
            if (i > 0) out.write(',');
            out.write(SplunkCsv.cell(i < cells.size() ? cells.get(i) : ""));
        }
        out.write("\r\n");
    }

    /** Another person's search does not exist for this one. */
    private Run own(String actor, String id) {
        Run run = byActor.get(actor);
        if (run == null || !run.id.equals(id)) {
            throw new Refusal(404, "RESULT_GONE",
                    "This result is no longer held (at most 10 minutes, one per person). Run the search again.");
        }
        return run;
    }

    private Map<String, Object> view(Run run, Integer sort, boolean descending) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("id", run.id);
        body.put("state", run.state.name());
        body.put("elapsedSeconds",
                Duration.between(run.started, run.finished == null ? Instant.now() : run.finished).toSeconds());
        body.put("message", run.message);
        body.put("search", run.search);
        SplunkSearchJob.Result result = run.result;
        if (result == null) return body;
        body.put("columns", result.columns());
        body.put("rows", shown(result, sort, descending));
        body.put("totalRows", result.rows().size());
        body.put("reportedRows", result.reported());
        body.put("whole", result.whole());
        body.put("notes", result.notes());
        body.put("heldUntil", run.finished.plus(held).toString());
        return body;
    }

    /** The first rows after sorting all of them, each cell as long as a screen can use. */
    private static List<List<String>> shown(SplunkSearchJob.Result result, Integer sort, boolean descending) {
        List<String[]> rows = result.rows();
        if (sort != null && sort >= 0 && sort < result.columns().size()) {
            int column = sort;
            Comparator<String> values = SplunkSearchService::compare;
            Comparator<String> directed = descending ? values.reversed() : values;
            rows = new ArrayList<>(rows);
            // Empty cells stay at the end in both directions.
            rows.sort(Comparator.<String[], Boolean>comparing(r -> cellOf(r, column).isEmpty())
                    .thenComparing(r -> cellOf(r, column), directed));
        }
        List<List<String>> shown = new ArrayList<>();
        for (String[] row : rows.subList(0, Math.min(SHOWN_ROWS, rows.size()))) {
            List<String> cells = new ArrayList<>(result.columns().size());
            for (int i = 0; i < result.columns().size(); i++) {
                String cell = cellOf(row, i);
                cells.add(cell.length() <= SHOWN_CELL ? cell : cell.substring(0, SHOWN_CELL) + "...");
            }
            shown.add(cells);
        }
        return shown;
    }

    private static String cellOf(String[] row, int column) {
        return column < row.length ? row[column] : "";
    }

    /** Numbers by value and before text. */
    private static int compare(String left, String right) {
        boolean a = NUMBER.matcher(left).matches();
        boolean b = NUMBER.matcher(right).matches();
        if (a && b) return Double.compare(Double.parseDouble(left), Double.parseDouble(right));
        if (a != b) return a ? -1 : 1;
        return left.compareToIgnoreCase(right);
    }

    private static Period period(String period, String from, String to) {
        if (period != null && PERIODS.containsKey(period)) return new Period(period, PERIODS.get(period), "now");
        if ("range".equals(period) && from != null && to != null) {
            try {
                Instant start = Instant.parse(from);
                Instant end = Instant.parse(to);
                if (start.isBefore(end) && start.getEpochSecond() >= 0) {
                    return new Period("from_" + start + "_to_" + end, Long.toString(start.getEpochSecond()),
                            Long.toString(end.getEpochSecond()));
                }
            } catch (DateTimeParseException invalid) {
                // Refused below.
            }
        }
        throw new Refusal(400, "PERIOD_INVALID", "Choose a period, or a start before an end.");
    }

    @Override
    public synchronized void close() {
        byActor.values().forEach(run -> run.cancel.countDown());
        byActor.clear();
        timer.shutdownNow();
    }
}
