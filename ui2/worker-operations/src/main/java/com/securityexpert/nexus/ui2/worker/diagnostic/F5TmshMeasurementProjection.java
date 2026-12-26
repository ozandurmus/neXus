package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpSshMeasurement.Row;

/**
 * The value-free projection of one tmsh row (PO 2026-12-24, PO_DECISION_RECORD_2026_12_24_F5_SSH_MEASUREMENT.md), computed
 * from the answer held in memory and nothing else:
 *
 * <ul>
 *   <li>the outcome {@code OK} / {@code REFUSED} (with the vendor's error class and, when printed, its message code) /
 *       {@code EMPTY} / {@code NOT_COMPLETE} (braces or a quoted text left open) / {@code TIMEOUT} / {@code OVER_LIMIT} /
 *       {@code CHANNEL_FAILED} / {@code NOT_TMSH};</li>
 *   <li>elapsed milliseconds, a size bucket, the line count, the pager prompts answered and the top level object count;</li>
 *   <li>property names one, two and three levels below an object, only in the shape {@code [a-z][a-z0-9-]{0,39}}. A second
 *       level name is taken from a {@code name value} line only: a line that opens a block or stands alone at that depth may be
 *       the name of an object (a profile, a member, a VLAN), so those blocks are only counted. A third level name (a pool
 *       member's property) is taken from a {@code name value} or a block opening line, never from a line standing alone;</li>
 *   <li>yes or no: a {@code %} anywhere, an address with a {@code %} route domain suffix, a partition prefix on a name; how
 *       many partitions occur (a count), and the REST form's secret shape booleans over property names ({@code true} marks the row {@code WITHDRAWN});</li>
 *   <li>for {@code show sys version} the major.minor number;</li>
 *   <li>for the pool, source address pool and translation rows (S8, S9, S10) {@code propertyNames} is instead the
 *       {@link F5TmshShape}: the path of property words at every level, its counts and value classes (PO 2026-12-25 D-5).</li>
 * </ul>
 *
 * No name, address, value, version text or excerpt is ever put into the projection.
 */
public final class F5TmshMeasurementProjection {
    private F5TmshMeasurementProjection() {}

    public enum Outcome { OK, REFUSED, EMPTY, NOT_COMPLETE, TIMEOUT, OVER_LIMIT, CHANNEL_FAILED, NOT_TMSH }

    static final Pattern NAME = Pattern.compile("[a-z][a-z0-9-]{0,39}");
    static final int MAX_NAMES = 512;
    private static final Pattern ERROR = Pattern.compile(
            "(?i)^(?:(syntax error|data input error|unexpected error|error):|([0-9a-f]{8}:[0-9]):)");
    private static final Pattern VERSION = Pattern.compile("(?m)^\\s*Version\\s+([0-9]{1,3}\\.[0-9]{1,3})(?![0-9])");
    private static final Pattern ROUTE_DOMAIN = Pattern.compile(
            "(?:(?<![0-9.])[0-9]{1,3}(?:\\.[0-9]{1,3}){3}|[0-9a-fA-F]{0,4}:[0-9a-fA-F:.]*|\\bany6?|\\bdefault(?:-inet6)?)%[0-9]+");
    private static final Pattern ADDRESS_PREFIX = Pattern.compile("[0-9a-fA-F.:%]*[.:][0-9a-fA-F.:%]*");

    /** A row that was never sent. */
    public static Map<String, Object> notSent(Row row, String reason) {
        Map<String, Object> projection = head("UNKNOWN", row);
        projection.put("rowState", "NOT_SENT");
        projection.put("outcome", Outcome.CHANNEL_FAILED.name());
        projection.put("reason", reason);
        projection.put("commandSent", false);
        return projection;
    }

    /** The projection of one sent row; {@code notTmsh} when the first answer showed that the login shell is not tmsh. */
    static Map<String, Object> project(Row row, F5TmshShell.Answer answer, boolean notTmsh, long elapsedMs) {
        Map<String, Object> projection = head("MEASURED", row);
        String text = answer.text();
        Walk walk = new Walk();
        walk.read(text);
        Outcome outcome;
        if (notTmsh) outcome = Outcome.NOT_TMSH;
        else {
            outcome = switch (answer.kind()) {
                case TIMED_OUT -> Outcome.TIMEOUT;
                case OVER_LIMIT -> Outcome.OVER_LIMIT;
                case SESSION_LOST, NOT_SENT -> Outcome.CHANNEL_FAILED;
                case COMPLETED -> walk.errorClass != null ? Outcome.REFUSED
                        : text.isBlank() ? Outcome.EMPTY
                        : row.braced() && walk.open() ? Outcome.NOT_COMPLETE : Outcome.OK;
            };
        }
        projection.put("outcome", outcome.name());
        projection.put("commandSent", answer.kind() != F5TmshShell.Kind.NOT_SENT);
        projection.put("elapsedMs", Math.max(0L, elapsedMs));
        projection.put("sizeBucket", F5MeasurementProjection.sizeBucket(answer.bytes(), outcome == Outcome.OVER_LIMIT));
        projection.put("lineCount", answer.lines());
        projection.put("pagerPrompts", answer.pages());
        if (outcome == Outcome.REFUSED) {
            projection.put("errorClass", walk.errorClass);
            if (walk.errorCode != null) projection.put("errorCode", walk.errorCode);
        }
        boolean parsed = outcome == Outcome.OK || outcome == Outcome.NOT_COMPLETE;
        if (parsed && row.braced()) {
            projection.put("objectCount", walk.objects);
            if (row == Row.S8 || row == Row.S9 || row == Row.S10) {
                F5TmshShape shape = F5TmshShape.read(text);
                shape.words().forEach(walk::mark);
                projection.put("propertyNames", shape.projection());
            } else {
                Map<String, Object> names = new LinkedHashMap<>();
                names.put("level1", List.copyOf(walk.level1));
                names.put("level2", List.copyOf(walk.level2));
                names.put("level3", List.copyOf(walk.level3));
                names.put("notListed", walk.notListed.size());
                projection.put("propertyNames", names);
                projection.put("level2BlockCount", walk.level2Blocks);
            }
            projection.put("percentPresent", walk.percent);
            projection.put("routeDomainSuffixPresent", walk.routeDomain);
            projection.put("partitionPrefixPresent", walk.partitionPrefix);
            projection.put("partitionCount", walk.partitions.size());
        }
        if (parsed && row.version()) {
            Matcher version = VERSION.matcher(text);
            projection.put("versionMajorMinor", version.find() ? version.group(1) : "NOT_FOUND");
        }
        projection.put("secretPresence", walk.secret);
        projection.put("rowState", walk.secret.containsValue(Boolean.TRUE) ? "WITHDRAWN" : "MEASURED");
        return projection;
    }

    private static Map<String, Object> head(String status, Row row) {
        Map<String, Object> projection = new LinkedHashMap<>();
        projection.put("status", status);
        projection.put("row", row.name());
        projection.put("gateId", row.gateId());
        projection.put("literal", row.literal());
        return projection;
    }

    /** One pass over the brace blocks of an answer. Partition and unlisted names stay in memory; only counts leave. */
    private static final class Walk {
        final TreeSet<String> level1 = new TreeSet<>();
        final TreeSet<String> level2 = new TreeSet<>();
        final TreeSet<String> level3 = new TreeSet<>();
        final Set<String> notListed = new HashSet<>();
        final Set<String> partitions = new HashSet<>();
        final Map<String, Boolean> secret = new LinkedHashMap<>();
        long objects;
        long level2Blocks;
        boolean percent;
        boolean partitionPrefix;
        boolean routeDomain;
        String errorClass;
        String errorCode;
        private int depth;
        private boolean quoted;
        private boolean unbalanced;

        Walk() {
            for (String term : F5MeasurementProjection.SECRET_TERMS) secret.put(term, false);
        }

        boolean open() {
            return depth != 0 || quoted || unbalanced;
        }

        void read(String text) {
            for (String raw : text.split("\n", -1)) line(raw);
        }

        private void line(String raw) {
            String line = raw.strip();
            if (line.indexOf('%') >= 0) percent = true;
            if (ROUTE_DOMAIN.matcher(line).find()) routeDomain = true;
            boolean continuation = quoted;
            int before = depth;
            boolean opens = braces(line);
            if (continuation || line.isEmpty() || line.startsWith("}")) return;
            if (before == 0) {
                Matcher error = ERROR.matcher(line);
                if (errorClass == null && error.find()) {
                    errorCode = error.group(2) == null ? null : error.group(2).toLowerCase(Locale.ROOT);
                    errorClass = line.toLowerCase(Locale.ROOT).contains("access denied") ? "ACCESS_DENIED"
                            : errorCode != null ? "MCPD_ERROR"
                            : error.group(1).toUpperCase(Locale.ROOT).replace(' ', '_');
                }
                if (opens) {
                    objects++;
                    header(line);
                }
                return;
            }
            String[] tokens = line.split("\\s+", 3);
            if (tokens.length > 1 && tokens[0].equals("partition")) partitions.add(tokens[1]);
            for (String token : tokens) pathPartition(token);
            boolean valued = tokens.length > 1 && !tokens[1].startsWith("{") && !tokens[0].endsWith("{");
            if (before == 2 && opens) {
                level2Blocks++;
                int brace = line.indexOf('{');
                prefix(line.substring(0, brace).strip());
            }
            boolean opening = opens && tokens.length > 1 && tokens[1].startsWith("{");
            if (before == 1) {
                mark(tokens[0]);
                list(level1, tokens[0]);
            } else if (valued || (before >= 3 && opening)) {
                mark(tokens[0]);
                if (before == 2) list(level2, tokens[0]);
                else if (before == 3) list(level3, tokens[0]);
            }
        }

        /** {@code auth partition <name> {} names a partition; any other header may carry it as {@code <partition>/<name>}. */
        private void header(String line) {
            String head = line.substring(0, line.indexOf('{')).strip();
            String[] tokens = head.split("\\s+");
            String name = tokens[tokens.length - 1];
            if (head.startsWith("auth partition ")) partitions.add(name);
            else prefix(name);
        }

        /** A {@code <partition>/<name>} object name; an {@code address/length} is not one. */
        private void prefix(String name) {
            if (name.indexOf('/') < 0) return;
            String first = name.startsWith("/") ? name.substring(1) : name;
            int slash = first.indexOf('/');
            if (slash > 0) first = first.substring(0, slash);
            if (!first.isEmpty() && !ADDRESS_PREFIX.matcher(first).matches()) {
                partitions.add(first);
                partitionPrefix = true;
            }
        }

        private void pathPartition(String value) {
            if (!value.startsWith("/")) return;
            int slash = value.indexOf('/', 1);
            if (slash > 1) {
                partitions.add(value.substring(1, slash));
                partitionPrefix = true;
            }
        }

        /** Counts braces outside quoted text; true when the line opens a block (also one closed on the same line). */
        private boolean braces(String line) {
            boolean opens = false;
            for (int i = 0; i < line.length(); i++) {
                char c = line.charAt(i);
                if (c == '\\') i++;
                else if (c == '"') quoted = !quoted;
                else if (!quoted && c == '{') {
                    depth++;
                    opens = true;
                } else if (!quoted && c == '}') {
                    if (depth == 0) unbalanced = true;
                    else depth--;
                }
            }
            return opens;
        }

        private void list(Set<String> names, String token) {
            if (NAME.matcher(token).matches() && (names.contains(token) || names.size() < MAX_NAMES)) names.add(token);
            else notListed.add(token);
        }

        private void mark(String name) {
            String lower = name.toLowerCase(Locale.ROOT);
            for (String term : F5MeasurementProjection.SECRET_TERMS) {
                if (lower.contains(term.toLowerCase(Locale.ROOT))) secret.put(term, true);
            }
        }
    }
}
