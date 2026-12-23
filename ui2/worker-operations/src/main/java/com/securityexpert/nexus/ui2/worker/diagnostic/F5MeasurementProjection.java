package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpCommandMeasurement.Row;

/**
 * The sanitized measurement projection of one F5 BIG-IP row (docs/design/F5_BIGIP_COMMAND_GATE_PROPOSAL_2026_12_16.md section 4),
 * and nothing else. It is computed from the answer held in memory by a streaming pass that never materializes a value: key
 * names are read, scalar values are skipped, and only F0a's {@code token.token} (kept in memory for the run, never projected),
 * {@code token.timeout} (a number) and the class of {@code token.partition} are read as values. The caller wipes the answer right
 * after. The projection holds:
 *
 * <ul>
 *   <li>the outcome class {@code OK} / {@code TRUNCATED} ({@code nextLink} present, not used) / {@code HTTP_4XX} /
 *       {@code HTTP_5XX} (with the three-digit {@code httpStatus}) / {@code NOT_JSON} / {@code QUERY_FORM_REJECTED} (400 on a
 *       {@code $select} row) / {@code TIMEOUT} / {@code TLS_REFUSED} / {@code CHANNEL_FAILED} / {@code OVER_CAP}; for F0a
 *       {@code AUTH_FAILED} (401) and {@code SESSION_START_FAILED} (any other answer without a usable token);</li>
 *   <li>elapsed milliseconds and a size bucket ({@code LT_4_KIB}, {@code LT_64_KIB}, {@code LT_1_MIB}, {@code LT_16_MIB},
 *       {@code GE_16_MIB});</li>
 *   <li>reads: the {@code items} count and whether {@code nextLink} / {@code totalItems} are present; the key names seen at item
 *       level and one level below ({@code parent.child}; F5 pool members one more, {@code membersReference.items.child}) against
 *       the row's documented parse scope: documented names present / absent, undocumented names as a distinct count plus the
 *       name only when every segment matches {@code ^[A-Za-z][A-Za-z0-9-]{0,39}$};</li>
 *   <li>secret-shape booleans: any key name at any depth containing (case-insensitive) {@code pass}, {@code secret},
 *       {@code key}, {@code cert}, {@code community}, {@code token} (outside F0a) or {@code apiAnonymous}. A {@code true}
 *       marks the row {@code WITHDRAWN} (for F0a the token is dropped and the run ends);</li>
 *   <li>F0a only: {@code token.token} / {@code token.timeout} presence, the {@code token.timeout} number and the
 *       {@code token.partition} value class {@code ALL_MARKER} / {@code OTHER} / {@code ABSENT} -- never the value.</li>
 * </ul>
 *
 * Never projected: any address, object name, partition name, VLAN name, user name, token, header or body excerpt. Every field
 * name is {@code UNVERIFIED} until measured (proposal section 2).
 */
public final class F5MeasurementProjection {
    private F5MeasurementProjection() {}

    public enum Outcome {
        OK, TRUNCATED, AUTH_FAILED, SESSION_START_FAILED, HTTP_4XX, HTTP_5XX, NOT_JSON, QUERY_FORM_REJECTED, TIMEOUT, TLS_REFUSED,
        CHANNEL_FAILED, OVER_CAP
    }

    /** An undocumented key name is listed only in this shape (proposal section 4); anything else is counted. */
    static final Pattern NAME = Pattern.compile("[A-Za-z][A-Za-z0-9-]{0,39}");
    static final int MAX_NAMES = 512;
    static final List<String> SECRET_TERMS = List.of("pass", "secret", "key", "cert", "community", "token", "apiAnonymous");
    /** The partition marker of an all-partitions token in the F5-UG161 sample; compared, never stored. */
    static final String ALL_PARTITIONS_MARKER = "[All]";
    private static final JsonFactory JSON = new JsonFactory();

    /**
     * The projection of one row, and for F0a the token held in memory for the run ({@code null} when the session did not start,
     * or for a read row). The caller wipes the token after the run.
     */
    public record Projected(Map<String, Object> projection, char[] token) {
        /** Never prints the token. */
        @Override public String toString() {
            return "Projected[" + projection + ", token=" + (token == null ? "absent" : "held") + "]";
        }
    }

    /** A row that was never sent (the session did not start, the run ceiling was reached, or the job stopped). */
    public static Map<String, Object> notSent(Row row, String reason) {
        Map<String, Object> projection = head("UNKNOWN", row);
        projection.put("rowState", "NOT_SENT");
        projection.put("outcome", Outcome.CHANNEL_FAILED.name());
        projection.put("reason", reason);
        projection.put("commandSent", false);
        return projection;
    }

    /** The projection of one sent row from its exchange; the exchange body is not changed (the caller wipes it). */
    public static Projected project(Row row, F5RestChannel.Exchange exchange, long elapsedMs) {
        Map<String, Object> projection = head("MEASURED", row);
        projection.put("commandSent", true);
        projection.put("elapsedMs", Math.max(0L, elapsedMs));
        if (!(exchange instanceof F5RestChannel.Exchange.Answered answered)) {
            F5RestChannel.Failure failure = exchange instanceof F5RestChannel.Exchange.Failed failed ? failed.failure() : null;
            Outcome outcome = failure == null ? Outcome.CHANNEL_FAILED : failure == F5RestChannel.Failure.CERTIFICATE_CHANGED
                    ? Outcome.TLS_REFUSED : Outcome.valueOf(failure.name());
            if (failure == F5RestChannel.Failure.CERTIFICATE_CHANGED) {
                projection.put("commandSent", false);
                projection.put("reason", failure.name());
            }
            projection.put("outcome", outcome.name());
            projection.put("rowState", "MEASURED");
            return new Projected(projection, null);
        }
        int status = answered.status();
        projection.put("httpStatus", status);
        projection.put("sizeBucket", sizeBucket(answered.bytes(), answered.overCap()));
        Walk walk = null;
        if (!answered.overCap() && status >= 200 && status < 300) walk = Walk.parse(row, answered.body());
        Outcome outcome = row.session() ? sessionOutcome(status, answered.overCap(), walk) : readOutcome(row, status,
                answered.overCap(), walk);
        if (status >= 300 && status < 400) projection.put("reason", "REDIRECT_NOT_FOLLOWED");
        projection.put("outcome", outcome.name());
        char[] token = null;
        boolean withdrawn = false;
        if (walk != null) {
            withdrawn = walk.secret.containsValue(Boolean.TRUE);
            if (row.session()) {
                projection.put("tokenPresent", walk.tokenPresent);
                projection.put("tokenTimeoutPresent", walk.timeoutPresent);
                projection.put("tokenTimeoutSeconds", walk.timeoutSeconds);
                projection.put("tokenPartitionClass", walk.partitionClass);
                if (outcome == Outcome.OK && !withdrawn) token = walk.token;
                else walk.wipeToken();
            } else {
                projection.put("itemsPresent", walk.itemsPresent);
                projection.put("itemCount", walk.itemCount);
                projection.put("nextLinkPresent", walk.nextLink);
                projection.put("totalItemsPresent", walk.totalItems);
                projection.put("keyNames", walk.keyNames(row));
            }
            projection.put("secretPresence", walk.secret);
        }
        projection.put("rowState", withdrawn ? "WITHDRAWN" : "MEASURED");
        return new Projected(projection, token);
    }

    private static Outcome sessionOutcome(int status, boolean overCap, Walk walk) {
        if (status == 401) return Outcome.AUTH_FAILED;
        if (status == 200 && !overCap && walk != null && walk.tokenPresent) return Outcome.OK;
        return Outcome.SESSION_START_FAILED;
    }

    private static Outcome readOutcome(Row row, int status, boolean overCap, Walk walk) {
        if (overCap) return Outcome.OVER_CAP;
        if (status >= 200 && status < 300) {
            if (walk == null) return Outcome.NOT_JSON;
            return walk.nextLink ? Outcome.TRUNCATED : Outcome.OK;
        }
        if (status == 400 && row.select()) return Outcome.QUERY_FORM_REJECTED;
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

    /** One streaming pass over one answer. Values are skipped; only key names (and F0a's three token fields) are read. */
    private static final class Walk {
        private final boolean session;
        private final Set<String> documented;
        private final String expanded;
        final Map<String, Boolean> secret = new LinkedHashMap<>();
        final TreeSet<String> documentedPresent = new TreeSet<>();
        final Set<String> undocumented = new HashSet<>();
        final TreeSet<String> undocumentedListed = new TreeSet<>();
        boolean itemsPresent, nextLink, totalItems;
        long itemCount;
        boolean tokenPresent, timeoutPresent;
        Long timeoutSeconds;
        String partitionClass = "ABSENT";
        char[] token;

        private Walk(Row row) {
            this.session = row.session();
            this.documented = Set.copyOf(row.documentedKeys());
            this.expanded = row.expandedSubcollection().orElse(null);
            for (String term : SECRET_TERMS) if (!(session && term.equals("token"))) secret.put(term, false);
        }

        /** The walk of a well-formed answer (one JSON object, nothing after it); {@code null} for anything else. */
        static Walk parse(Row row, byte[] body) {
            Walk walk = new Walk(row);
            try (JsonParser parser = JSON.createParser(body)) {
                if (parser.nextToken() != JsonToken.START_OBJECT) return null;
                walk.root(parser);
                if (parser.currentToken() != JsonToken.END_OBJECT || parser.nextToken() != null) {
                    walk.wipeToken();
                    return null;
                }
                return walk;
            } catch (IOException | RuntimeException notJson) {
                walk.wipeToken();
                return null;
            }
        }

        void wipeToken() {
            if (token != null) Arrays.fill(token, '\0');
            token = null;
            tokenPresent = false;
        }

        private void root(JsonParser p) throws IOException {
            while (p.nextToken() == JsonToken.FIELD_NAME) {
                String name = p.currentName();
                mark(name);
                JsonToken value = p.nextToken();
                if (session) {
                    if (name.equals("token") && value == JsonToken.START_OBJECT) tokenObject(p);
                    else namesOnly(p);
                } else if (name.equals("items") && value == JsonToken.START_ARRAY) {
                    itemsPresent = true;
                    while (next(p) != JsonToken.END_ARRAY) {
                        itemCount++;
                        if (p.currentToken() == JsonToken.START_OBJECT) item(p);
                        else namesOnly(p);
                    }
                } else {
                    if (name.equals("nextLink")) nextLink = true;
                    if (name.equals("totalItems")) totalItems = true;
                    namesOnly(p);
                }
            }
        }

        /** One collection item: its key names (level 1) and the key names one level below ({@code parent.child}). */
        private void item(JsonParser p) throws IOException {
            while (next(p) == JsonToken.FIELD_NAME) {
                String name = p.currentName();
                mark(name);
                seen(name);
                JsonToken value = next(p);
                if (value == JsonToken.START_OBJECT) {
                    while (next(p) == JsonToken.FIELD_NAME) {
                        String child = p.currentName();
                        mark(child);
                        seen(name + "." + child);
                        JsonToken childValue = next(p);
                        if (name.equals(expanded) && child.equals("items") && childValue == JsonToken.START_ARRAY) {
                            subcollectionItems(p, name + ".items");
                        } else {
                            namesOnly(p);
                        }
                    }
                } else if (value == JsonToken.START_ARRAY) {
                    while (next(p) != JsonToken.END_ARRAY) {
                        if (p.currentToken() == JsonToken.START_OBJECT) {
                            while (next(p) == JsonToken.FIELD_NAME) {
                                String child = p.currentName();
                                mark(child);
                                seen(name + "." + child);
                                next(p);
                                namesOnly(p);
                            }
                        } else {
                            namesOnly(p);
                        }
                    }
                }
            }
        }

        /** The items of the row's one expanded subcollection (F5 pool members): their key names, nothing below. */
        private void subcollectionItems(JsonParser p, String prefix) throws IOException {
            while (next(p) != JsonToken.END_ARRAY) {
                if (p.currentToken() == JsonToken.START_OBJECT) {
                    while (next(p) == JsonToken.FIELD_NAME) {
                        String child = p.currentName();
                        mark(child);
                        seen(prefix + "." + child);
                        next(p);
                        namesOnly(p);
                    }
                } else {
                    namesOnly(p);
                }
            }
        }

        /** F0a's {@code token} object: the token (memory only), the timeout number and the partition class. */
        private void tokenObject(JsonParser p) throws IOException {
            while (next(p) == JsonToken.FIELD_NAME) {
                String name = p.currentName();
                mark(name);
                JsonToken value = next(p);
                if (name.equals("token") && value == JsonToken.VALUE_STRING) {
                    wipeToken();
                    int length = p.getTextLength();
                    if (length > 0) {
                        int offset = p.getTextOffset();
                        token = Arrays.copyOfRange(p.getTextCharacters(), offset, offset + length);
                        tokenPresent = true;
                    }
                } else if (name.equals("timeout")) {
                    timeoutPresent = true;
                    if (value == JsonToken.VALUE_NUMBER_INT) timeoutSeconds = p.getLongValue();
                    else namesOnly(p);
                } else if (name.equals("partition") && value == JsonToken.VALUE_STRING) {
                    partitionClass = isAllMarker(p) ? "ALL_MARKER" : "OTHER";
                } else {
                    namesOnly(p);
                }
            }
        }

        /** Compares the current string with the all-partitions marker without making a string of it. */
        private static boolean isAllMarker(JsonParser p) throws IOException {
            int length = p.getTextLength();
            if (length != ALL_PARTITIONS_MARKER.length()) return false;
            char[] chars = p.getTextCharacters();
            int offset = p.getTextOffset();
            for (int i = 0; i < length; i++) if (chars[offset + i] != ALL_PARTITIONS_MARKER.charAt(i)) return false;
            return true;
        }

        /** Skips the current value; inside an object or array only the key names are looked at (secret shape). */
        private void namesOnly(JsonParser p) throws IOException {
            JsonToken current = p.currentToken();
            if (current != JsonToken.START_OBJECT && current != JsonToken.START_ARRAY) return;
            int depth = 1;
            while (depth > 0) {
                JsonToken token = next(p);
                if (token == JsonToken.START_OBJECT || token == JsonToken.START_ARRAY) depth++;
                else if (token == JsonToken.END_OBJECT || token == JsonToken.END_ARRAY) depth--;
                else if (token == JsonToken.FIELD_NAME) mark(p.currentName());
            }
        }

        private static JsonToken next(JsonParser p) throws IOException {
            JsonToken token = p.nextToken();
            if (token == null) throw new IOException("ANSWER_ENDED");
            return token;
        }

        private void mark(String name) {
            String lower = name.toLowerCase(Locale.ROOT);
            for (String term : SECRET_TERMS) {
                if (session && term.equals("token")) continue;
                if (lower.contains(term.toLowerCase(Locale.ROOT))) secret.put(term, true);
            }
        }

        private void seen(String dotted) {
            if (documented.contains(dotted)) {
                documentedPresent.add(dotted);
                return;
            }
            undocumented.add(dotted);
            if (undocumentedListed.size() < MAX_NAMES && listable(dotted)) undocumentedListed.add(dotted);
        }

        private static boolean listable(String dotted) {
            for (String segment : dotted.split("\\.", -1)) if (!NAME.matcher(segment).matches()) return false;
            return true;
        }

        Map<String, Object> keyNames(Row row) {
            List<String> absent = new ArrayList<>();
            for (String name : row.documentedKeys()) if (!documentedPresent.contains(name)) absent.add(name);
            Map<String, Object> names = new LinkedHashMap<>();
            names.put("documentedPresent", List.copyOf(documentedPresent));
            names.put("documentedAbsent", absent);
            names.put("undocumentedCount", undocumented.size());
            names.put("undocumentedNames", List.copyOf(undocumentedListed));
            names.put("undocumentedNotListed", undocumented.size() - undocumentedListed.size());
            return names;
        }
    }
}
