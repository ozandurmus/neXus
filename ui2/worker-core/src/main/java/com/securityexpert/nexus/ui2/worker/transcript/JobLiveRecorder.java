package com.securityexpert.nexus.ui2.worker.transcript;

import java.util.HashSet;
import java.util.Objects;
import java.util.Set;
import java.util.function.LongSupplier;
import java.util.regex.Pattern;

/**
 * Writes the live lines of one running job. Every text is redacted here, before the sink sees it. A failed write never
 * reaches the job: recording pauses for {@link #RETRY_AFTER_NANOS} and then says how many lines are missing.
 */
public final class JobLiveRecorder {

    /** The closed list of line kinds. */
    public enum Kind {
        SENT, ANSWER, NOTE, PROGRESS, WARNING, ERROR;

        public String wire() { return name().toLowerCase(java.util.Locale.ROOT); }
    }

    public record Event(Kind kind, String operation, String target, String outcome, Long bytes, Long durationMs,
            String detail) {}

    @FunctionalInterface
    public interface Sink {
        void append(Event event);
    }

    static final int MAX_EVENTS = 20_000;
    /** Lines one item of a job over a list may write (request, answer, reads and notes of one rule). */
    static final int EVENTS_PER_ITEM = 12;
    static final int MAX_TEXT = 600;
    static final long RETRY_AFTER_NANOS = 30_000_000_000L;
    static final long PROGRESS_EVERY_NANOS = 5_000_000_000L;
    private static final int MAX_DISTINCT_WARNINGS = 500;
    private static final String CREDENTIAL = "[credential]";
    private static final System.Logger LOG = System.getLogger(JobLiveRecorder.class.getName());

    // What the transcript redaction does not cover: session ids (Check Point sid), name=value forms and headers.
    private static final Pattern HEADER = Pattern.compile(
            "(?i)\\b(authorization|proxy-authorization|cookie|set-cookie|x-pan-key|x-chkp-sid|x-auth-token)\\b[\"']?\\s*[:=].*");
    private static final Pattern NAMED = Pattern.compile(
            "(?i)\\b(sid|session[-_]?id|password|passwd|passphrase|secret|token|api[-_]?key|key)\\b([\"']?\\s*[:=]\\s*[\"']?)"
                    + "[^\\s\"',;&<>}\\]\\[]+");
    private static final Pattern SPACED = Pattern.compile("(?i)(\\bsid\\b|--session-id\\b|\\bbearer\\b|(?<=\\s)-p(?=\\s))(\\s+[\"']?)"
            + "[^\\s\"',;&<>}\\]\\[]+");
    private static final Pattern BASIC = Pattern.compile("(?i)\\bbasic\\s+[A-Za-z0-9+/=]{8,}");
    /** A long mixed-case letter-and-digit run has the shape of a session id or key, whatever stands before it. */
    private static final Pattern OPAQUE = Pattern.compile("[A-Za-z0-9_+=-]{32,}");
    private static final Pattern CONTROL = Pattern.compile("[\\p{Cntrl}]+");

    private final Sink sink;
    private final LongSupplier nanos;
    private int maxEvents = MAX_EVENTS;
    private final Set<String> warned = new HashSet<>();
    private int written;
    private int lost;
    private long retryAt;
    private long progressAt;
    private String lastProgress = "";

    /** The sink of one job that stores into the job_live_event table. */
    public static Sink sink(com.securityexpert.nexus.ui2.persistence.jobrecords.JobLiveEventRepository store, String jobId) {
        return event -> store.append(jobId, event.kind().wire(), event.operation(), event.target(), event.outcome(),
                event.bytes(), event.durationMs(), event.detail());
    }

    public JobLiveRecorder(Sink sink) {
        this(sink, System::nanoTime);
    }

    /** For a job that works through a list: the line limit grows with it, so a long list is not cut off half way. */
    public static JobLiveRecorder forItems(Sink sink, int items) {
        JobLiveRecorder recorder = new JobLiveRecorder(sink);
        recorder.maxEvents = MAX_EVENTS + Math.multiplyExact(Math.max(0, items), EVENTS_PER_ITEM);
        return recorder;
    }

    JobLiveRecorder(Sink sink, LongSupplier nanos) {
        this.sink = Objects.requireNonNull(sink, "sink");
        this.nanos = nanos;
        this.retryAt = nanos.getAsLong();
        this.progressAt = retryAt;
    }

    public synchronized void sent(String operation, String target) {
        add(new Event(Kind.SENT, operation, target, null, null, null, null));
    }

    public synchronized void answer(String operation, String target, String outcome, long bytes, long durationMs) {
        add(new Event(Kind.ANSWER, operation, target, outcome, bytes < 0 ? null : bytes, Math.max(0, durationMs), null));
    }

    public synchronized void note(String text) {
        add(new Event(Kind.NOTE, null, null, null, null, null, text));
    }

    /** At most one progress line per five seconds, and only when the counts changed. */
    public synchronized void progress(String counts) {
        long now = nanos.getAsLong();
        if (counts.equals(lastProgress) || now - progressAt < 0) return;
        progressAt = now + PROGRESS_EVERY_NANOS;
        lastProgress = counts;
        add(new Event(Kind.PROGRESS, null, null, null, null, null, counts));
    }

    /** The same warning is written once. */
    public synchronized void warning(String text) {
        warning(text, null, null);
    }

    /** A warning that names something: the name goes into {@code target} only, once for each text and name. */
    public synchronized void warning(String text, String operation, String target) {
        if (warned.size() < MAX_DISTINCT_WARNINGS && warned.add(target == null ? String.valueOf(text)
                : text + "\n" + target)) {
            add(new Event(Kind.WARNING, operation, target, null, null, null, text));
        }
    }

    public synchronized void error(String text) {
        add(new Event(Kind.ERROR, null, null, null, null, null, text));
    }

    /** The job's last line: written also when the line limit was reached and at once after a failed write. */
    public synchronized void closing(Kind kind, String text) {
        retryAt = nanos.getAsLong();
        write(new Event(kind, null, null, null, null, null, text));
    }

    private void add(Event event) {
        if (written > maxEvents) return;
        if (written == maxEvents) {
            write(new Event(Kind.WARNING, null, null, null, null, null,
                    "the live view stops after " + maxEvents + " lines; the job continues"));
            written = maxEvents + 1;
            return;
        }
        write(event);
    }

    private void write(Event event) {
        if (nanos.getAsLong() - retryAt < 0) {
            lost++;
            return;
        }
        try {
            if (lost > 0) {
                sink.append(new Event(Kind.WARNING, null, null, null, null, null,
                        lost + " lines could not be recorded"));
                lost = 0;
            }
            sink.append(new Event(event.kind(), clean(event.operation()), clean(event.target()), clean(event.outcome()),
                    event.bytes(), event.durationMs(), clean(event.detail())));
            written++;
        } catch (RuntimeException unrecorded) {
            lost++;
            retryAt = nanos.getAsLong() + RETRY_AFTER_NANOS;
            LOG.log(System.Logger.Level.WARNING, "JOB_LIVE_LINE_NOT_WRITTEN {0}", unrecorded.getClass().getSimpleName());
        }
    }

    /** The transcript redaction, then the live view's own patterns, one line, bounded length. */
    static String clean(String text) {
        if (text == null) return null;
        String safe = JobTranscript.redactText(text);
        safe = CONTROL.matcher(safe).replaceAll(" ");
        safe = HEADER.matcher(safe).replaceAll("$1: " + CREDENTIAL);
        safe = NAMED.matcher(safe).replaceAll("$1$2" + CREDENTIAL);
        safe = SPACED.matcher(safe).replaceAll("$1$2" + CREDENTIAL);
        safe = BASIC.matcher(safe).replaceAll(CREDENTIAL);
        safe = OPAQUE.matcher(safe).replaceAll(found -> opaque(found.group()) ? CREDENTIAL : found.group());
        return safe.length() > MAX_TEXT ? safe.substring(0, MAX_TEXT - 3) + "..." : safe;
    }

    private static boolean opaque(String run) {
        return run.chars().anyMatch(Character::isUpperCase) && run.chars().anyMatch(Character::isLowerCase)
                && run.chars().anyMatch(Character::isDigit);
    }
}
