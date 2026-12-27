package com.securityexpert.nexus.ui2.service.splunk;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * ONE Splunk search job from start to end: created, watched until it is done, its rows read as CSV in pages, and deleted,
 * also on cancel and on failure. It takes only a search {@link SplunkSearchGuard} let through. The free search and any
 * other caller that asks Splunk use this class.
 *
 * <p>Only the v2 results path is confirmed from the vendor page, so the number of rows read is compared with the number the
 * finished job reports, and a result that is not provably whole says so. Nothing is logged.</p>
 */
public final class SplunkSearchJob {

    static final String JOBS = "/services/search/jobs";
    static final String RESULTS = "/services/search/v2/jobs/";
    static final int PAGE_ROWS = 10_000;
    private static final Duration REQUEST = Duration.ofSeconds(60);
    private static final Duration DELETE = Duration.ofSeconds(15);
    private static final int STATUS_BYTES = 2 * 1024 * 1024;
    private static final int MAX_COLUMNS = 2_000;
    private static final int MAX_MESSAGE = 400;
    private static final Pattern SID = Pattern.compile("[A-Za-z0-9_.\\-]{1,256}");
    private static final Pattern URL = Pattern.compile("(?i)https?://\\S+");
    private static final Pattern ADDRESS_PORT = Pattern.compile("\\b\\d{1,3}(\\.\\d{1,3}){3}:\\d{2,5}\\b");
    private static final ObjectMapper MAPPER = new ObjectMapper();

    /** {@code runtime}: the whole job. {@code rows} and {@code bytes} (of the CSV): what is read at most. */
    public record Limits(Duration runtime, int rows, long bytes, Duration firstPoll, Duration slowestPoll) {
        public static final Limits DEFAULT =
                new Limits(Duration.ofMinutes(15), 500_000, 100L * 1024 * 1024, Duration.ofMillis(500), Duration.ofSeconds(3));
    }

    /**
     * {@code rows}: a row may be shorter than {@code columns}, the rest is empty. {@code reported}: the finished job's own
     * count, null when it gave none. {@code whole} false: {@code notes} say why.
     */
    public record Result(List<String> columns, List<String[]> rows, Long reported, boolean whole, List<String> notes,
            long bytes) {
        @Override public String toString() {
            return "Result[redacted]";
        }
    }

    /** Why there is no result, in words for the person who asked; never an address or a token. */
    public static final class Failed extends Exception {
        private static final long serialVersionUID = 1L;
        private final String code;

        Failed(String code, String message) {
            super(message);
            this.code = code;
        }

        public String code() {
            return code;
        }
    }

    private final SplunkConnection connection;
    private final Limits limits;

    public SplunkSearchJob(SplunkConnection connection, Limits limits) {
        this.connection = connection;
        this.limits = limits;
    }

    /**
     * Blocks until the rows are read. {@code earliest} and {@code latest} are Splunk time terms or epoch seconds, written by
     * the caller's code. Counting {@code cancel} down ends the job before its next request.
     */
    public Result run(String actor, SplunkSearchGuard.Checked search, String earliest, String latest, CountDownLatch cancel)
            throws Failed, InterruptedException {
        long end = System.nanoTime() + limits.runtime().toNanos();
        String sid = create(actor, search, earliest, latest, end);
        try {
            JsonNode job = await(actor, sid, cancel, end);
            return read(actor, sid, job, cancel, end);
        } finally {
            delete(actor, sid);
        }
    }

    private String create(String actor, SplunkSearchGuard.Checked search, String earliest, String latest, long end)
            throws Failed, InterruptedException {
        // auto_cancel and timeout: Splunk drops the job by itself if this service can no longer delete it.
        String form = "search=" + encoded(search.text()) + "&earliest_time=" + encoded(earliest) + "&latest_time="
                + encoded(latest) + "&exec_mode=normal&output_mode=json&max_count=" + limits.rows()
                + "&auto_cancel=120&timeout=600";
        SplunkConnection.Answer answer =
                ask(actor, JOBS, form.getBytes(StandardCharsets.UTF_8), STATUS_BYTES, end);
        if (answer.httpStatus() != 201 && answer.httpStatus() != 200) throw refused(answer);
        String sid = json(answer).path("sid").asText("");
        if (!SID.matcher(sid).matches()) throw unexpected();
        return sid;
    }

    private JsonNode await(String actor, String sid, CountDownLatch cancel, long end) throws Failed, InterruptedException {
        Duration pause = limits.firstPoll();
        while (true) {
            stopIfOver(cancel, end);
            SplunkConnection.Answer answer = ask(actor, JOBS + "/" + sid + "?output_mode=json", null, STATUS_BYTES, end);
            // 204: the job is not there to be read yet.
            if (answer.httpStatus() != 204) {
                if (answer.httpStatus() != 200) throw refused(answer);
                JsonNode content = json(answer).path("entry").path(0).path("content");
                if (content.isMissingNode()) throw unexpected();
                if (yes(content.path("isFailed")) || content.path("dispatchState").asText("").equals("FAILED")) {
                    String said = said(content, "ERROR", "FATAL", "WARN");
                    throw new Failed("SEARCH_FAILED", said.isEmpty() ? "Splunk reports that the search failed." : "Splunk: " + said);
                }
                if (yes(content.path("isDone"))) return content;
            }
            cancel.await(Math.min(pause.toMillis(), Math.max(1, TimeUnit.NANOSECONDS.toMillis(end - System.nanoTime()))),
                    TimeUnit.MILLISECONDS);
            pause = pause.multipliedBy(2).compareTo(limits.slowestPoll()) > 0 ? limits.slowestPoll() : pause.multipliedBy(2);
        }
    }

    private Result read(String actor, String sid, JsonNode job, CountDownLatch cancel, long end)
            throws Failed, InterruptedException {
        JsonNode count = job.path("resultCount");
        Long reported = count.canConvertToLong() ? count.asLong()
                : count.asText("").matches("\\d{1,18}") ? Long.parseLong(count.asText()) : null;
        List<String> columns = new ArrayList<>();
        Map<String, Integer> index = new HashMap<>();
        List<String[]> rows = new ArrayList<>();
        // Log values repeat: one copy of each is held.
        Map<String, String> values = new HashMap<>();
        Set<String> notes = new LinkedHashSet<>();
        long bytes = 0;
        boolean bound = false;
        while (!bound) {
            stopIfOver(cancel, end);
            int most = (int) Math.min(limits.bytes() - bytes, Integer.MAX_VALUE - 16);
            SplunkConnection.Answer answer = ask(actor, RESULTS + sid + "/results?output_mode=csv&count=" + PAGE_ROWS
                    + "&offset=" + rows.size(), null, most, end);
            if (answer.httpStatus() == 204) break;
            if (answer.httpStatus() != 200) throw refused(answer);
            byte[] body = answer.body();
            bytes += body.length;
            List<List<String>> page = SplunkCsv.parse(new String(body, StandardCharsets.UTF_8), answer.truncated());
            Arrays.fill(body, (byte) 0);
            if (answer.truncated()) {
                notes.add("The result is cut: only the first " + megabytes(limits.bytes()) + " are read.");
                bound = true;
            }
            if (page.size() < 2) break;
            int[] target = columns(page.get(0), columns, index);
            for (List<String> record : page.subList(1, page.size())) {
                if (rows.size() >= limits.rows()) {
                    bound = true;
                    break;
                }
                String[] row = new String[columns.size()];
                Arrays.fill(row, "");
                for (int i = 0; i < record.size() && i < target.length; i++) {
                    row[target[i]] = values.computeIfAbsent(record.get(i), v -> v);
                }
                rows.add(row);
            }
            if (reported != null && rows.size() >= reported) break;
            if (rows.size() >= limits.rows()) break;
        }
        if (rows.size() >= limits.rows()) {
            notes.add("Only the first " + String.format(Locale.ROOT, "%,d", limits.rows()) + " rows are kept; there may be more.");
        }
        if (reported == null) {
            notes.add("Splunk did not report a number of rows, so it is not known whether the result is whole.");
        } else if (reported != rows.size()) {
            notes.add("The result is cut: " + String.format(Locale.ROOT, "%,d of %,d", rows.size(), reported)
                    + " rows were read.");
        }
        if (yes(job.path("isFinalized"))) notes.add("Splunk ended the search early, so the result is partial.");
        String errors = said(job, "ERROR", "FATAL");
        if (!errors.isEmpty()) notes.add("Splunk reports an error: " + errors);
        boolean whole = notes.isEmpty();
        String warnings = said(job, "WARN");
        if (!warnings.isEmpty()) notes.add("Splunk warns: " + warnings);
        return new Result(columns, rows, reported, whole, List.copyOf(notes), bytes);
    }

    /** Where each cell of this page's records goes: a page of events may name other columns than the one before. */
    private static int[] columns(List<String> header, List<String> columns, Map<String, Integer> index) throws Failed {
        int[] target = new int[header.size()];
        Map<String, Integer> seen = new HashMap<>();
        for (int i = 0; i < target.length; i++) {
            String name = header.get(i);
            String key = seen.merge(name, 1, Integer::sum) + "\n" + name;
            Integer at = index.get(key);
            if (at == null) {
                if (columns.size() >= MAX_COLUMNS) throw new Failed("TOO_MANY_COLUMNS",
                        "The result has more than 2,000 columns. Name the columns you need with 'table' or 'fields'.");
                at = columns.size();
                columns.add(name);
                index.put(key, at);
            }
            target[i] = at;
        }
        return target;
    }

    /** Deleting never changes what the caller gets: Splunk drops an inactive job by itself. */
    private void delete(String actor, String sid) {
        boolean interrupted = Thread.interrupted();
        try {
            connection.delete(actor, JOBS + "/" + sid + "?output_mode=json", DELETE);
        } catch (InterruptedException again) {
            interrupted = true;
        } catch (RuntimeException ignored) {
            // Nothing to tell: the job expires in Splunk.
        }
        if (interrupted) Thread.currentThread().interrupt();
    }

    private void stopIfOver(CountDownLatch cancel, long end) throws Failed {
        if (cancel.getCount() == 0) throw new Failed("CANCELLED", "Cancelled.");
        if (System.nanoTime() >= end) throw tooLong();
    }

    private Failed tooLong() {
        return new Failed("TOO_LONG", "The search ran longer than " + limits.runtime().toMinutes()
                + " minutes and was ended. Narrow the search or the period.");
    }

    private SplunkConnection.Answer ask(String actor, String path, byte[] form, int maxBytes, long end)
            throws Failed, InterruptedException {
        Duration left = Duration.ofNanos(end - System.nanoTime());
        if (left.toMillis() <= 0) throw tooLong();
        SplunkConnection.Answer answer =
                connection.send(actor, path, form, left.compareTo(REQUEST) < 0 ? left : REQUEST, maxBytes);
        String why = switch (answer.status()) {
            case ANSWERED -> null;
            case NOT_SET_UP -> "Splunk is not set up.";
            case OFF -> "The Splunk connection is switched off.";
            case LOGIN_REFUSED -> "Splunk did not accept the token. Save the token again on the Splunk integration card.";
            case TOKEN_UNREADABLE -> "The stored token could not be read; enter it again.";
            case CERTIFICATE_NOT_ACCEPTED -> "The Splunk certificate is not accepted yet. No token was sent.";
            case CERTIFICATE_CHANGED -> "The Splunk certificate changed. No token was sent.";
            case TLS_REFUSED -> "A secure connection to Splunk could not be set up.";
            case UNREACHABLE -> "Splunk did not answer.";
        };
        if (why != null) throw new Failed(answer.status().name(), why);
        return answer;
    }

    private JsonNode json(SplunkConnection.Answer answer) throws Failed {
        if (answer.truncated()) throw unexpected();
        try {
            JsonNode root = MAPPER.readTree(answer.body());
            if (root == null || !root.isObject()) throw unexpected();
            return root;
        } catch (IOException unreadable) {
            throw unexpected();
        }
    }

    private static Failed unexpected() {
        return new Failed("UNEXPECTED_ANSWER", "Splunk answered, but not in the expected form.");
    }

    /** Splunk's own message when the answer holds one. */
    private Failed refused(SplunkConnection.Answer answer) {
        String said = "";
        try {
            JsonNode root = MAPPER.readTree(answer.body());
            if (root != null) said = said(root, "ERROR", "FATAL", "WARN");
        } catch (IOException notJson) {
            said = "";
        }
        return new Failed("SPLUNK_REFUSED", said.isEmpty()
                ? "Splunk refused the request (status " + answer.httpStatus() + ")." : "Splunk: " + said);
    }

    /** The texts of {@code messages} of the wanted types, without any address, shortened. */
    private String said(JsonNode holder, String... types) {
        Set<String> wanted = Set.of(types);
        List<String> texts = new ArrayList<>();
        JsonNode messages = holder.path("messages");
        if (messages.isArray()) {
            for (JsonNode message : messages) {
                if (wanted.contains(message.path("type").asText("").toUpperCase(Locale.ROOT))) {
                    texts.add(message.path("text").asText(""));
                }
            }
        } else {
            messages.fields().forEachRemaining(entry -> {
                if (!wanted.contains(entry.getKey().toUpperCase(Locale.ROOT))) return;
                for (JsonNode text : entry.getValue()) texts.add(text.asText(""));
            });
        }
        String text = String.join(" ", texts).replaceAll("\\s+", " ").trim();
        text = ADDRESS_PORT.matcher(URL.matcher(text).replaceAll("(address)")).replaceAll("(address)");
        String host = connection.settings().map(s -> s.host()).orElse("");
        if (!host.isEmpty()) text = Pattern.compile(Pattern.quote(host), Pattern.CASE_INSENSITIVE).matcher(text)
                .replaceAll("(address)");
        return text.length() <= MAX_MESSAGE ? text : text.substring(0, MAX_MESSAGE) + "...";
    }

    private static boolean yes(JsonNode value) {
        return value.asBoolean(false) || value.asText("").equals("1");
    }

    private static String megabytes(long bytes) {
        return bytes >= 1024 * 1024 ? bytes / (1024 * 1024) + " MB" : bytes + " bytes";
    }

    private static String encoded(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }
}
