package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Pattern;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.securityexpert.nexus.ui2.jobs.diagnostic.ApicCommandMeasurement;
import com.securityexpert.nexus.ui2.jobs.diagnostic.ApicCommandMeasurement.Kind;
import com.securityexpert.nexus.ui2.jobs.diagnostic.ApicCommandMeasurement.Row;

/**
 * The sanitized measurement projection of the APIC rows (docs/design/ACI_APIC_COMMAND_GATE_PROPOSAL_2026_12_16.md section 3), and
 * nothing else. It is computed from the answers held in memory by a streaming pass that never keeps a value: key names are read;
 * a value is read only to be compared with a closed vocabulary, classified as an address family, parsed as a count, or -- for the
 * session rows -- taken as the token (memory only, never projected) and {@code refreshTimeoutSeconds} (a number). The caller wipes
 * every answer right after.
 *
 * <p>A read row's projection holds: the outcome class ({@code OK}, {@code HTTP_4XX} with the status, {@code HTTP_5XX},
 * {@code TIMEOUT}, {@code TLS_REFUSED}, {@code OVER_CAP}, {@code NOT_JSON}, {@code UNEXPECTED_CONTENT}, {@code TRUNCATED} past
 * 200 pages, {@code INCONSISTENT} when the total count changed between pages, {@code CHANNEL_FAILED}); elapsed milliseconds; the
 * size bucket of its largest page; the page count; the answer's total count; the object count per class; the class names
 * present; the property names per class (names only, sorted, only names of the model shape {@code ^[A-Za-z][A-Za-z0-9]{0,63}$});
 * value-class counts for the closed-vocabulary properties of {@link ApicCommandMeasurement#VOCABULARIES} and
 * {@link ApicCommandMeasurement#BITMASKS} (anything else {@code OTHER}, never printed); present / empty / IPv4 / IPv6 / other
 * counts for the address properties; present / empty counts for the compare-only identifiers; and the secret-shape booleans.</p>
 *
 * <p>A count row (A15, C1..C13) keeps only: outcome, HTTP status, elapsed time, size, the answer's total count,
 * {@code countShape} and, when that is true, {@code countValue}, the class names and the secret-shape booleans. The count shape is
 * a total of 1 and exactly one {@code moCount} object holding a number; any other readable answer is {@code SHAPE_NOT_KNOWN} and
 * carries no number -- never 0.</p>
 *
 * <p>Secret-output guard (proposal section 1): a property name containing {@code pwd}, {@code password}, {@code passwd},
 * {@code secret} or {@code key} (case-insensitive, anywhere in the answer), or a class the literal does not name
 * ({@code moCount} on a count row apart), discards the
 * row's answer unparsed: the row is {@code UNEXPECTED_CONTENT} / {@code WITHDRAWN}, only the booleans (and the names of the
 * unexpected classes, model shape only, at most 16) remain, and the run stops. The session rows are exempt for the property
 * {@code token} only.</p>
 *
 * <p>Never projected: a {@code dn} or {@code tDn} value, an object name, a description, an address, a MAC, a pod or node
 * identifier, the user name, the token, a header or a body excerpt. Every class and property name is {@code UNVERIFIED} until
 * measured.</p>
 */
public final class ApicMeasurementProjection {
    private ApicMeasurementProjection() {}

    public enum Outcome {
        OK, TRUNCATED, INCONSISTENT, AUTH_FAILED, SESSION_START_FAILED, SESSION_EXPIRED, HTTP_4XX, HTTP_5XX, NOT_JSON,
        UNEXPECTED_CONTENT, TIMEOUT, TLS_REFUSED, CHANNEL_FAILED, OVER_CAP, SHAPE_NOT_KNOWN
    }

    /** A class or property name is listed only in this shape; anything else is counted. */
    static final Pattern NAME = Pattern.compile("[A-Za-z][A-Za-z0-9]{0,63}");
    static final int MAX_NAMES_PER_CLASS = 256;
    static final int MAX_UNEXPECTED_NAMES = 16;
    static final int MAX_DEPTH = 16;
    static final List<String> SECRET_TERMS = List.of("pwd", "password", "passwd", "secret", "key");
    /**
     * The two documented properties that carry a guard word and no secret, exempt by exact name (never by a looser term); their
     * values are never read. {@code ownerKey}: a client correlation tag of fvCtx, fvBD, l3extOut, vzBrCP, vnsAbsGraph,
     * vnsAbsNode, vnsSvcRedirectPol, vnsGraphInst, vnsNodeInst and aaaUserDomain (Cisco model reference).
     */
    static final String OWNER_TAG_PROPERTY = "ownerKey";
    /** {@code aaaLogin.changePassword}, the {@code yes}/{@code no} flag of a session answer: exempt in A0a and A0c only. */
    static final String CHANGE_FLAG_PROPERTY = "changePass" + "word";
    /** The one property a session answer may carry under a secret-shaped name. */
    static final String TOKEN_PROPERTY = "token";
    static final String REFRESH_TIMEOUT_PROPERTY = "refreshTimeoutSeconds";
    private static final JsonFactory JSON = new JsonFactory();

    // ------------------------------------------------------------------ session rows

    /**
     * The projection of A0a or A0c, and the token held in memory for the run ({@code null} unless the outcome is {@code OK} and
     * nothing was withdrawn). The caller wipes the token after the run.
     */
    public record Session(Map<String, Object> projection, char[] token, Long refreshTimeoutSeconds) {
        public boolean started() { return token != null; }

        /** Never prints the token. */
        @Override public String toString() {
            return "Session[" + projection + ", token=" + (token == null ? "absent" : "held") + "]";
        }
    }

    /** A0a (session start) or A0c (refresh) from its exchange; the exchange body is not changed (the caller wipes it). */
    public static Session session(Row row, ApicRestChannel.Exchange exchange, long elapsedMs) {
        if (row.kind() != Kind.SESSION_START && row.kind() != Kind.SESSION_REFRESH) throw new IllegalArgumentException(row.name());
        boolean start = row.kind() == Kind.SESSION_START;
        Map<String, Object> projection = head("MEASURED", row);
        projection.put("commandSent", true);
        projection.put("elapsedMs", Math.max(0L, elapsedMs));
        if (!(exchange instanceof ApicRestChannel.Exchange.Answered answered)) {
            markCertificateChanged(projection, exchange);
            projection.put("outcome", failure(exchange).name());
            projection.put("rowState", "MEASURED");
            return new Session(projection, null, null);
        }
        int status = answered.status();
        projection.put("httpStatus", status);
        projection.put("sizeBucket", sizeBucket(answered.bytes(), answered.overCap()));
        projection.put("sessionCookiePresent", answered.sessionCookiePresent());
        SessionWalk walk = !answered.overCap() && status == 200 ? SessionWalk.parse(answered.body()) : null;
        boolean withdrawn = walk != null && walk.secret.containsValue(Boolean.TRUE);
        Outcome outcome;
        if (start && (status == 401 || status == 403)) outcome = Outcome.AUTH_FAILED;
        else if (walk != null && walk.token != null && !withdrawn) outcome = Outcome.OK;
        else outcome = start ? Outcome.SESSION_START_FAILED : Outcome.SESSION_EXPIRED;
        if (status >= 300 && status < 400) projection.put("reason", "REDIRECT_NOT_FOLLOWED");
        projection.put("outcome", outcome.name());
        char[] token = null;
        Long timeout = null;
        if (walk != null) {
            projection.put("tokenPresent", walk.token != null);
            projection.put("refreshTimeoutSecondsPresent", walk.refreshPresent);
            projection.put("refreshTimeoutSeconds", walk.refreshTimeoutSeconds);
            projection.put("secretPresence", walk.secret);
            timeout = walk.refreshTimeoutSeconds;
            if (outcome == Outcome.OK) token = walk.token;
            else walk.wipeToken();
        }
        projection.put("rowState", withdrawn ? "WITHDRAWN" : "MEASURED");
        return new Session(projection, token, outcome == Outcome.OK ? timeout : null);
    }

    /** A0b (session end): the outcome class only; the answer is not parsed. */
    public static Map<String, Object> sessionEnd(Row row, ApicRestChannel.Exchange exchange, long elapsedMs) {
        Map<String, Object> projection = head("MEASURED", row);
        projection.put("commandSent", true);
        projection.put("elapsedMs", Math.max(0L, elapsedMs));
        if (exchange instanceof ApicRestChannel.Exchange.Answered answered) {
            projection.put("httpStatus", answered.status());
            projection.put("outcome", httpOutcome(answered.status(), answered.overCap()).name());
            if (answered.status() >= 300 && answered.status() < 400) projection.put("reason", "REDIRECT_NOT_FOLLOWED");
        } else {
            markCertificateChanged(projection, exchange);
            projection.put("outcome", failure(exchange).name());
        }
        projection.put("rowState", "MEASURED");
        return projection;
    }

    /** A row that was not issued (the session did not start or expired, the run stopped or reached its ceiling). */
    public static Map<String, Object> notIssued(Row row, String reason) {
        Map<String, Object> projection = head("UNKNOWN", row);
        projection.put("rowState", "NOT_ISSUED");
        projection.put("reason", reason);
        projection.put("commandSent", false);
        return projection;
    }

    // ------------------------------------------------------------------ read rows

    /** One read row across its pages. */
    public static final class Read {
        /** What the executor does after a page. */
        public enum Next { MORE, DONE, ROW_ENDED, STOP_RUN }

        private final Row row;
        private Tally tally;
        private Outcome outcome;
        private Integer httpStatus;
        private String reason;
        private long elapsedMs;
        private long largestPage = -1;
        private boolean anyOverCap;
        private int pageCount;
        private Long totalCount;
        private long seen;
        private boolean withdrawn;
        private Tally withdrawnTally;

        public Read(Row row) {
            if (row.session()) throw new IllegalArgumentException(row.name());
            this.row = row;
            this.tally = new Tally(row);
        }

        public Row row() { return row; }
        public int pageCount() { return pageCount; }
        public boolean withdrawn() { return withdrawn; }

        /** One page's exchange; the exchange body is not changed (the caller wipes it). */
        public Next page(int page, ApicRestChannel.Exchange exchange, long pageElapsedMs) {
            pageCount++;
            elapsedMs += Math.max(0L, pageElapsedMs);
            if (!(exchange instanceof ApicRestChannel.Exchange.Answered answered)) {
                outcome = failure(exchange);
                if (certificateChanged(exchange)) reason = ApicRestChannel.Failure.CERTIFICATE_CHANGED.name();
                return Next.ROW_ENDED;
            }
            int status = answered.status();
            httpStatus = status;
            if (answered.overCap()) anyOverCap = true;
            largestPage = Math.max(largestPage, answered.bytes());
            if (answered.overCap() || status < 200 || status >= 300) {
                outcome = httpOutcome(status, answered.overCap());
                if (status >= 300 && status < 400) reason = "REDIRECT_NOT_FOLLOWED";
                return Next.ROW_ENDED;
            }
            Tally pageTally = new Tally(row);
            if (!pageTally.parse(answered.body())) {
                outcome = Outcome.NOT_JSON;
                return Next.ROW_ENDED;
            }
            if (pageTally.secretTripped() || pageTally.unexpectedClass) {
                // Discarded unparsed: only the booleans and the unexpected class names (model shape) remain; the run stops.
                withdrawn = true;
                withdrawnTally = pageTally;
                tally = new Tally(row);
                outcome = Outcome.UNEXPECTED_CONTENT;
                return Next.STOP_RUN;
            }
            if (page == 0) totalCount = pageTally.totalCount;
            boolean consistent = page == 0 || Objects.equals(totalCount, pageTally.totalCount);
            tally.merge(pageTally);
            seen += pageTally.topLevel;
            if (!consistent) {
                outcome = Outcome.INCONSISTENT;
                return Next.ROW_ENDED;
            }
            if (row.kind() == Kind.COUNT) {
                outcome = pageTally.countShape() ? Outcome.OK : Outcome.SHAPE_NOT_KNOWN;
                return Next.DONE;
            }
            if (!row.paged()) {
                outcome = Outcome.OK;
                return Next.DONE;
            }
            boolean more = pageTally.topLevel >= ApicCommandMeasurement.PAGE_SIZE && (totalCount == null || seen < totalCount);
            if (!more) {
                outcome = Outcome.OK;
                return Next.DONE;
            }
            if (page + 1 >= ApicCommandMeasurement.MAX_PAGES) {
                outcome = Outcome.TRUNCATED;
                reason = "PAGE_LIMIT_REACHED";
                return Next.ROW_ENDED;
            }
            return Next.MORE;
        }

        /** The row stopped between two pages (run ceiling, session expired): what was read so far, marked truncated. */
        public void stoppedBetweenPages(String why) {
            outcome = Outcome.TRUNCATED;
            reason = why;
        }

        public Outcome outcome() { return outcome; }

        public Map<String, Object> projection() {
            Map<String, Object> projection = head("MEASURED", row);
            boolean refusedFirst = pageCount == 1 && ApicRestChannel.Failure.CERTIFICATE_CHANGED.name().equals(reason);
            projection.put("commandSent", pageCount > 0 && !refusedFirst);
            projection.put("rowState", withdrawn ? "WITHDRAWN" : "MEASURED");
            projection.put("outcome", (outcome == null ? Outcome.CHANNEL_FAILED : outcome).name());
            if (httpStatus != null) projection.put("httpStatus", httpStatus);
            if (reason != null) projection.put("reason", reason);
            projection.put("elapsedMs", elapsedMs);
            if (largestPage >= 0) projection.put("sizeBucket", sizeBucket(largestPage, anyOverCap));
            projection.put("pageCount", pageCount);
            boolean count = row.kind() == Kind.COUNT;
            if (count) projection.put("countShape", outcome == Outcome.OK);
            if (withdrawn) {
                projection.put("secretPresence", withdrawnTally.secret);
                projection.put("unexpectedClassPresent", withdrawnTally.unexpectedClass);
                projection.put("unexpectedClassNames", List.copyOf(withdrawnTally.unexpectedNames));
                projection.put("unexpectedClassNamesNotListed", withdrawnTally.unexpectedNotListed);
                return projection;
            }
            projection.put("totalCount", totalCount);
            projection.put("classNamesPresent", List.copyOf(new TreeSet<>(tally.objects.keySet())));
            if (count) {
                if (outcome == Outcome.OK) projection.put("countValue", tally.countValue);
                projection.put("secretPresence", tally.secret);
                projection.put("unexpectedClassPresent", false);
                return projection;
            }
            projection.put("objectCountByClass", new TreeMap<>(tally.objects));
            Map<String, Object> names = new TreeMap<>();
            for (var entry : tally.properties.entrySet()) names.put(entry.getKey(), List.copyOf(entry.getValue()));
            projection.put("propertyNamesByClass", names);
            projection.put("propertyNamesNotListed", tally.propertiesNotListed);
            projection.put("valueClassCounts", new TreeMap<>(tally.values));
            projection.put("addressCounts", new TreeMap<>(tally.addresses));
            projection.put("presenceCounts", new TreeMap<>(tally.presence));
            projection.put("secretPresence", tally.secret);
            projection.put("unexpectedClassPresent", false);
            return projection;
        }
    }

    // ------------------------------------------------------------------ shared

    private static Outcome failure(ApicRestChannel.Exchange exchange) {
        if (certificateChanged(exchange)) return Outcome.TLS_REFUSED;
        return exchange instanceof ApicRestChannel.Exchange.Failed failed && failed.failure() != null
                ? Outcome.valueOf(failed.failure().name()) : Outcome.CHANNEL_FAILED;
    }

    private static boolean certificateChanged(ApicRestChannel.Exchange exchange) {
        return exchange instanceof ApicRestChannel.Exchange.Failed failed
                && failed.failure() == ApicRestChannel.Failure.CERTIFICATE_CHANGED;
    }

    /** A changed certificate keeps the documented outcome class, says why, and nothing was sent. */
    private static void markCertificateChanged(Map<String, Object> projection, ApicRestChannel.Exchange exchange) {
        if (!certificateChanged(exchange)) return;
        projection.put("commandSent", false);
        projection.put("reason", ApicRestChannel.Failure.CERTIFICATE_CHANGED.name());
    }

    private static Outcome httpOutcome(int status, boolean overCap) {
        if (overCap) return Outcome.OVER_CAP;
        if (status >= 200 && status < 300) return Outcome.OK;
        if (status >= 400 && status < 500) return Outcome.HTTP_4XX;
        if (status >= 500 && status < 600) return Outcome.HTTP_5XX;
        return Outcome.CHANNEL_FAILED;
    }

    private static Map<String, Object> head(String status, Row row) {
        Map<String, Object> projection = new LinkedHashMap<>();
        projection.put("status", status);
        projection.put("row", row.token());
        projection.put("gateId", row.gateId());
        projection.put("literal", row.literal());
        return projection;
    }

    static String sizeBucket(long bytes, boolean overCap) {
        if (overCap) return "GE_16_MIB";
        if (bytes < 4L * 1024) return "LT_4_KIB";
        if (bytes < 64L * 1024) return "LT_64_KIB";
        if (bytes < 1024L * 1024) return "LT_1_MIB";
        if (bytes < 16L * 1024 * 1024) return "LT_16_MIB";
        return "GE_16_MIB";
    }

    private static Map<String, Boolean> secretMap() {
        Map<String, Boolean> secret = new LinkedHashMap<>();
        for (String term : SECRET_TERMS) secret.put(term, false);
        return secret;
    }

    private static void mark(Map<String, Boolean> secret, String name, boolean sessionAnswer) {
        if (OWNER_TAG_PROPERTY.equals(name)) return;
        if (sessionAnswer && (TOKEN_PROPERTY.equals(name) || CHANGE_FLAG_PROPERTY.equals(name))) return;
        String lower = name.toLowerCase(Locale.ROOT);
        for (String term : SECRET_TERMS) if (lower.contains(term)) secret.put(term, true);
    }

    private static JsonToken next(JsonParser p) throws IOException {
        JsonToken token = p.nextToken();
        if (token == null) throw new IOException("ANSWER_ENDED");
        return token;
    }

    /** Skips the current value; inside an object or array only the key names are looked at (secret shape). */
    private static void namesOnly(JsonParser p, Map<String, Boolean> secret, boolean tokenExempt) throws IOException {
        JsonToken current = p.currentToken();
        if (current != JsonToken.START_OBJECT && current != JsonToken.START_ARRAY) return;
        int depth = 1;
        while (depth > 0) {
            JsonToken token = next(p);
            if (token == JsonToken.START_OBJECT || token == JsonToken.START_ARRAY) depth++;
            else if (token == JsonToken.END_OBJECT || token == JsonToken.END_ARRAY) depth--;
            else if (token == JsonToken.FIELD_NAME) mark(secret, p.currentName(), tokenExempt);
        }
    }

    /** A count or number written as a JSON integer or a string of 1 to 12 ASCII digits; {@code null} for anything else. */
    private static Long number(JsonParser p, JsonToken value) throws IOException {
        if (value == JsonToken.VALUE_NUMBER_INT) {
            long n = p.getLongValue();
            return n >= 0 ? n : null;
        }
        if (value != JsonToken.VALUE_STRING) return null;
        int length = p.getTextLength();
        if (length < 1 || length > 12) return null;
        char[] chars = p.getTextCharacters();
        int offset = p.getTextOffset();
        long n = 0;
        for (int i = 0; i < length; i++) {
            char c = chars[offset + i];
            if (c < '0' || c > '9') return null;
            n = n * 10 + (c - '0');
        }
        return n;
    }

    /** True when the current string value equals {@code expected}, compared without making a string of it. */
    private static boolean sameText(char[] chars, int offset, int length, String expected) {
        if (length != expected.length()) return false;
        for (int i = 0; i < length; i++) if (chars[offset + i] != expected.charAt(i)) return false;
        return true;
    }

    /** One session answer (A0a, A0c): the token (memory only), {@code refreshTimeoutSeconds}, the secret-shape booleans. */
    private static final class SessionWalk {
        final Map<String, Boolean> secret = secretMap();
        char[] token;
        boolean refreshPresent;
        Long refreshTimeoutSeconds;

        static SessionWalk parse(byte[] body) {
            SessionWalk walk = new SessionWalk();
            try (JsonParser p = JSON.createParser(body)) {
                if (p.nextToken() != JsonToken.START_OBJECT) return null;
                while (next(p) == JsonToken.FIELD_NAME) {
                    String name = p.currentName();
                    mark(walk.secret, name, true);
                    JsonToken value = next(p);
                    if (name.equals("imdata") && value == JsonToken.START_ARRAY) {
                        while (next(p) != JsonToken.END_ARRAY) {
                            if (p.currentToken() == JsonToken.START_OBJECT) walk.object(p);
                            else namesOnly(p, walk.secret, true);
                        }
                    } else {
                        namesOnly(p, walk.secret, true);
                    }
                }
                if (p.nextToken() != null) {
                    walk.wipeToken();
                    return null;
                }
                return walk;
            } catch (IOException | RuntimeException notJson) {
                walk.wipeToken();
                return null;
            }
        }

        /** One imdata element: {@code {"<class>": {"attributes": {...}, "children": [...]}}}. */
        private void object(JsonParser p) throws IOException {
            while (next(p) == JsonToken.FIELD_NAME) {
                JsonToken value = next(p);
                if (value != JsonToken.START_OBJECT) {
                    namesOnly(p, secret, true);
                    continue;
                }
                while (next(p) == JsonToken.FIELD_NAME) {
                    String key = p.currentName();
                    JsonToken inner = next(p);
                    if (key.equals("attributes") && inner == JsonToken.START_OBJECT) attributes(p);
                    else {
                        mark(secret, key, true);
                        namesOnly(p, secret, true);
                    }
                }
            }
        }

        private void attributes(JsonParser p) throws IOException {
            while (next(p) == JsonToken.FIELD_NAME) {
                String name = p.currentName();
                mark(secret, name, true);
                JsonToken value = next(p);
                if (name.equals(TOKEN_PROPERTY) && value == JsonToken.VALUE_STRING && token == null) {
                    int length = p.getTextLength();
                    if (length > 0) {
                        int offset = p.getTextOffset();
                        token = Arrays.copyOfRange(p.getTextCharacters(), offset, offset + length);
                    }
                } else if (name.equals(REFRESH_TIMEOUT_PROPERTY)) {
                    refreshPresent = true;
                    refreshTimeoutSeconds = number(p, value);
                } else {
                    namesOnly(p, secret, true);
                }
            }
        }

        void wipeToken() {
            if (token != null) Arrays.fill(token, '\0');
            token = null;
        }
    }

    /** The counts of one read page, merged into the row's counts once the page is known to be well-formed and clean. */
    private static final class Tally {
        private final Row row;
        final Map<String, Boolean> secret = secretMap();
        final Map<String, Long> objects = new LinkedHashMap<>();
        final Map<String, TreeSet<String>> properties = new LinkedHashMap<>();
        int propertiesNotListed;
        final Map<String, Map<String, Long>> values = new LinkedHashMap<>();
        final Map<String, Map<String, Long>> addresses = new LinkedHashMap<>();
        final Map<String, Map<String, Long>> presence = new LinkedHashMap<>();
        boolean unexpectedClass;
        final TreeSet<String> unexpectedNames = new TreeSet<>();
        int unexpectedNotListed;
        Long totalCount;
        long topLevel;
        Long countValue;

        Tally(Row row) { this.row = row; }

        boolean secretTripped() { return secret.containsValue(Boolean.TRUE); }

        /** A total of 1 and exactly one {@code moCount} object that holds a number. */
        boolean countShape() {
            return Long.valueOf(1L).equals(totalCount) && topLevel == 1 && countValue != null
                    && objects.equals(Map.of(ApicCommandMeasurement.COUNT_CLASS, 1L));
        }

        /** True for a well-formed answer (one JSON object, nothing after it). */
        boolean parse(byte[] body) {
            try (JsonParser p = JSON.createParser(body)) {
                if (p.nextToken() != JsonToken.START_OBJECT) return false;
                while (next(p) == JsonToken.FIELD_NAME) {
                    String name = p.currentName();
                    JsonToken value = next(p);
                    if (name.equals("totalCount")) {
                        totalCount = number(p, value);
                        namesOnly(p, secret, false);
                    } else if (name.equals("imdata") && value == JsonToken.START_ARRAY) {
                        while (next(p) != JsonToken.END_ARRAY) {
                            topLevel++;
                            if (p.currentToken() == JsonToken.START_OBJECT) managedObject(p, 0, true);
                            else namesOnly(p, secret, false);
                        }
                    } else {
                        mark(secret, name, false);
                        namesOnly(p, secret, false);
                    }
                }
                return p.nextToken() == null;
            } catch (IOException | RuntimeException notJson) {
                return false;
            }
        }

        /** {@code {"<class>": {"attributes": {...}, "children": [...]}}}: the class is checked against the literal's classes. */
        private void managedObject(JsonParser p, int depth, boolean topLevelObject) throws IOException {
            while (next(p) == JsonToken.FIELD_NAME) {
                String cls = p.currentName();
                JsonToken value = next(p);
                boolean allowed = topLevelObject ? cls.equals(row.mainClass())
                        || row.kind() == Kind.COUNT && cls.equals(ApicCommandMeasurement.COUNT_CLASS)
                        : row.subtreeClasses().contains(cls);
                if (!allowed || depth > MAX_DEPTH) {
                    unexpected(cls);
                    namesOnly(p, secret, false);
                    continue;
                }
                objects.merge(cls, 1L, Long::sum);
                if (value != JsonToken.START_OBJECT) {
                    namesOnly(p, secret, false);
                    continue;
                }
                while (next(p) == JsonToken.FIELD_NAME) {
                    String key = p.currentName();
                    JsonToken inner = next(p);
                    if (key.equals("attributes") && inner == JsonToken.START_OBJECT) {
                        attributes(p, cls);
                    } else if (key.equals("children") && inner == JsonToken.START_ARRAY) {
                        while (next(p) != JsonToken.END_ARRAY) {
                            if (p.currentToken() == JsonToken.START_OBJECT) managedObject(p, depth + 1, false);
                            else namesOnly(p, secret, false);
                        }
                    } else {
                        mark(secret, key, false);
                        namesOnly(p, secret, false);
                    }
                }
            }
        }

        private void unexpected(String cls) {
            unexpectedClass = true;
            if (unexpectedNames.size() < MAX_UNEXPECTED_NAMES && NAME.matcher(cls).matches()) unexpectedNames.add(cls);
            else if (!unexpectedNames.contains(cls)) unexpectedNotListed++;
        }

        private void attributes(JsonParser p, String cls) throws IOException {
            TreeSet<String> names = properties.computeIfAbsent(cls, c -> new TreeSet<>());
            while (next(p) == JsonToken.FIELD_NAME) {
                String name = p.currentName();
                mark(secret, name, false);
                if (!names.contains(name)) {
                    if (names.size() < MAX_NAMES_PER_CLASS && NAME.matcher(name).matches()) names.add(name);
                    else propertiesNotListed++;
                }
                JsonToken value = next(p);
                if (value == JsonToken.START_OBJECT || value == JsonToken.START_ARRAY) {
                    namesOnly(p, secret, false);
                    continue;
                }
                String scoped = cls + "." + name;
                List<String> vocabulary = ApicCommandMeasurement.VOCABULARIES.get(scoped);
                List<String> bitmask = ApicCommandMeasurement.BITMASKS.get(scoped);
                if (vocabulary != null) {
                    count(values, scoped, vocabulary, classify(p, value, vocabulary));
                } else if (bitmask != null) {
                    bitmask(p, value, scoped, bitmask);
                } else if (ApicCommandMeasurement.ADDRESS_PROPERTIES.contains(scoped)) {
                    address(p, value, scoped);
                } else if (ApicCommandMeasurement.PRESENCE_PROPERTIES.contains(scoped)) {
                    Map<String, Long> counts = presence.computeIfAbsent(scoped, s -> seeded(List.of("present", "empty")));
                    counts.merge(value == JsonToken.VALUE_STRING && p.getTextLength() > 0 ? "present" : "empty", 1L, Long::sum);
                } else if (row.kind() == Kind.COUNT && cls.equals(ApicCommandMeasurement.COUNT_CLASS) && name.equals("count")) {
                    countValue = number(p, value);
                }
            }
        }

        private static String classify(JsonParser p, JsonToken value, List<String> vocabulary) throws IOException {
            if (value != JsonToken.VALUE_STRING) return "OTHER";
            int length = p.getTextLength();
            if (length == 0) return "EMPTY";
            char[] chars = p.getTextCharacters();
            int offset = p.getTextOffset();
            for (String entry : vocabulary) if (sameText(chars, offset, length, entry)) return entry;
            return "OTHER";
        }

        private void bitmask(JsonParser p, JsonToken value, String scoped, List<String> vocabulary) throws IOException {
            if (value != JsonToken.VALUE_STRING) {
                count(values, scoped, vocabulary, "OTHER");
                return;
            }
            int length = p.getTextLength();
            if (length == 0) {
                count(values, scoped, vocabulary, "EMPTY");
                return;
            }
            char[] chars = p.getTextCharacters();
            int offset = p.getTextOffset();
            int start = 0;
            for (int i = 0; i <= length; i++) {
                if (i == length || chars[offset + i] == ',') {
                    String member = "OTHER";
                    for (String entry : vocabulary) {
                        if (sameText(chars, offset + start, i - start, entry)) { member = entry; break; }
                    }
                    count(values, scoped, vocabulary, member);
                    start = i + 1;
                }
            }
        }

        private void address(JsonParser p, JsonToken value, String scoped) throws IOException {
            Map<String, Long> counts = addresses.computeIfAbsent(scoped,
                    s -> seeded(List.of("present", "empty", "ipv4", "ipv6", "other")));
            if (value != JsonToken.VALUE_STRING || p.getTextLength() == 0) {
                counts.merge(value == JsonToken.VALUE_STRING ? "empty" : "other", 1L, Long::sum);
                return;
            }
            counts.merge("present", 1L, Long::sum);
            char[] chars = p.getTextCharacters();
            int offset = p.getTextOffset();
            boolean colon = false, dot = false;
            for (int i = 0; i < p.getTextLength(); i++) {
                char c = chars[offset + i];
                if (c == ':') colon = true;
                else if (c == '.') dot = true;
            }
            counts.merge(colon ? "ipv6" : dot ? "ipv4" : "other", 1L, Long::sum);
        }

        private static Map<String, Long> seeded(List<String> keys) {
            Map<String, Long> counts = new LinkedHashMap<>();
            for (String key : keys) counts.put(key, 0L);
            return counts;
        }

        private static void count(Map<String, Map<String, Long>> into, String scoped, List<String> vocabulary, String value) {
            List<String> keys = new ArrayList<>(vocabulary);
            keys.add("EMPTY");
            keys.add("OTHER");
            into.computeIfAbsent(scoped, s -> seeded(keys)).merge(value, 1L, Long::sum);
        }

        void merge(Tally page) {
            page.objects.forEach((k, v) -> objects.merge(k, v, Long::sum));
            page.properties.forEach((cls, names) -> {
                TreeSet<String> into = properties.computeIfAbsent(cls, c -> new TreeSet<>());
                for (String name : names) {
                    if (into.contains(name)) continue;
                    if (into.size() < MAX_NAMES_PER_CLASS) into.add(name);
                    else propertiesNotListed++;
                }
            });
            propertiesNotListed += page.propertiesNotListed;
            mergeCounts(values, page.values);
            mergeCounts(addresses, page.addresses);
            mergeCounts(presence, page.presence);
            if (page.countValue != null) countValue = page.countValue;
        }

        private static void mergeCounts(Map<String, Map<String, Long>> into, Map<String, Map<String, Long>> from) {
            from.forEach((scoped, counts) -> {
                Map<String, Long> target = into.computeIfAbsent(scoped, s -> new LinkedHashMap<>());
                counts.forEach((k, v) -> target.merge(k, v, Long::sum));
            });
        }
    }
}
