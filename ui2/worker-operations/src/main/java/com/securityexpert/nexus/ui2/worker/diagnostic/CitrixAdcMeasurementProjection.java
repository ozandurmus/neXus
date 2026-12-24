package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.io.IOException;
import java.util.ArrayList;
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
import com.securityexpert.nexus.ui2.jobs.diagnostic.CitrixAdcCommandMeasurement.Row;

/**
 * The sanitized measurement projection of one Citrix ADC row (docs/design/CITRIX_ADC_COMMAND_GATE_PROPOSAL_2026_12_23.md
 * section 4), and nothing else. It is computed from the answer held in memory by a streaming pass that never materializes a
 * value: only key names and the NITRO {@code errorcode} number are read. The caller wipes the answer right after. The
 * projection holds the outcome class, elapsed milliseconds, the HTTP status, a size bucket, the NITRO error number, for a read
 * the item count and the item key names against the row's documented names, and the secret-shape booleans.
 *
 * <p>The login row says which session form was used ({@link CitrixAdcLoginSession.Form}) and, when none, the bounded names of
 * the cookies set and of the top-level body keys.</p>
 *
 * <p>Never projected: any address, object name, host name, account name, session or cookie value, message text, header or body
 * excerpt. Every field name is {@code UNVERIFIED} until measured.</p>
 */
public final class CitrixAdcMeasurementProjection {
    private CitrixAdcMeasurementProjection() {}

    public enum Outcome {
        OK, AUTH_FAILED, SESSION_START_FAILED, LOGIN_ACCEPTED_NO_SESSION, HTTP_4XX, HTTP_5XX, NOT_JSON, QUERY_FORM_REJECTED, NITRO_ERROR, TIMEOUT,
        TLS_REFUSED, CHANNEL_FAILED, OVER_CAP
    }

    /** An undocumented key name is listed only in this shape; anything else is counted. NITRO names use underscores. */
    static final Pattern NAME = Pattern.compile("_?[A-Za-z][A-Za-z0-9_]{0,63}");
    static final int MAX_NAMES = 512;
    static final List<String> SECRET_TERMS = List.of("pass", "secret", "key", "cert", "community", "token");
    /** A documented yes/no {@code lbvserver} setting ("bypass AAA") whose name happens to contain a term. */
    static final Set<String> NOT_SECRET = Set.of("bypassaaaa");
    private static final JsonFactory JSON = new JsonFactory();

    /** A row that was never sent (no session, the run ceiling was reached, or the job stopped). */
    public static Map<String, Object> notSent(Row row, String reason) {
        Map<String, Object> projection = head("UNKNOWN", row);
        projection.put("rowState", "NOT_SENT");
        projection.put("outcome", Outcome.CHANNEL_FAILED.name());
        projection.put("reason", reason);
        projection.put("commandSent", false);
        return projection;
    }

    /** The projection of one sent row from its exchange; the exchange body is not changed (the caller wipes it). */
    public static Map<String, Object> project(Row row, CitrixAdcRestChannel.Exchange exchange, long elapsedMs) {
        Map<String, Object> projection = head("MEASURED", row);
        projection.put("commandSent", true);
        projection.put("elapsedMs", Math.max(0L, elapsedMs));
        if (!(exchange instanceof CitrixAdcRestChannel.Exchange.Answered answered)) {
            CitrixAdcRestChannel.Failure failure = exchange instanceof CitrixAdcRestChannel.Exchange.Failed failed
                    ? failed.failure() : null;
            boolean changed = failure == CitrixAdcRestChannel.Failure.CERTIFICATE_CHANGED;
            Outcome outcome = failure == null ? Outcome.CHANNEL_FAILED : changed ? Outcome.TLS_REFUSED
                    : Outcome.valueOf(failure.name());
            if (changed) {
                projection.put("commandSent", false);
                projection.put("reason", failure.name());
            }
            projection.put("outcome", outcome.name());
            projection.put("rowState", "MEASURED");
            return projection;
        }
        int status = answered.status();
        projection.put("httpStatus", status);
        projection.put("sizeBucket", F5MeasurementProjection.sizeBucket(answered.bytes(), answered.overCap()));
        Walk walk = answered.overCap() ? null : Walk.parse(row, answered.body());
        if (walk != null && walk.errorCode != null) projection.put("errorCode", walk.errorCode);
        if (status >= 300 && status < 400) projection.put("reason", "REDIRECT_NOT_FOLLOWED");
        boolean withdrawn = false;
        if (row.login()) {
            CitrixAdcLoginSession session = answered.session();
            projection.put("sessionCookiePresent", session.form() == CitrixAdcLoginSession.Form.COOKIE);
            projection.put("sessionForm", session.form().name());
            if (session.form() == CitrixAdcLoginSession.Form.NONE) {
                projection.put("cookieNames", session.cookieNames());
                projection.put("bodyKeyNames", session.bodyKeyNames());
            }
        } else if (row.read() && walk != null && status >= 200 && status < 300) {
            withdrawn = walk.secret.containsValue(Boolean.TRUE);
            projection.put("resourcePresent", walk.resourcePresent);
            projection.put("itemCount", walk.itemCount);
            projection.put("keyNames", walk.keyNames(row));
            projection.put("secretPresence", walk.secret);
        }
        projection.put("outcome", outcome(row, answered, walk).name());
        projection.put("rowState", withdrawn ? "WITHDRAWN" : "MEASURED");
        return projection;
    }

    private static Outcome outcome(Row row, CitrixAdcRestChannel.Exchange.Answered answered, Walk walk) {
        int status = answered.status();
        boolean success = status >= 200 && status < 300;
        boolean nitroError = walk != null && walk.errorCode != null && walk.errorCode != 0;
        if (row.login()) {
            if (status == 401) return Outcome.AUTH_FAILED;
            if (!success || nitroError) return Outcome.SESSION_START_FAILED;
            if (answered.sessionCookie() != null) return Outcome.OK;
            // Error number 0 stated, but no session of either form: not to be mistaken for a refused account.
            return walk != null && walk.errorCode != null ? Outcome.LOGIN_ACCEPTED_NO_SESSION : Outcome.SESSION_START_FAILED;
        }
        if (answered.overCap()) return Outcome.OVER_CAP;
        if (success) {
            // The logout answer may be empty; a read without one JSON object carries nothing.
            if (walk == null && row.read()) return Outcome.NOT_JSON;
            return nitroError ? Outcome.NITRO_ERROR : Outcome.OK;
        }
        if (status == 400 && row.query()) return Outcome.QUERY_FORM_REJECTED;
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

    /** One streaming pass over one answer. Values are skipped; only key names and {@code errorcode} are read. */
    private static final class Walk {
        private final Set<String> documented;
        private final String resource;
        final Map<String, Boolean> secret = new LinkedHashMap<>();
        final TreeSet<String> documentedPresent = new TreeSet<>();
        final Set<String> undocumented = new HashSet<>();
        final TreeSet<String> undocumentedListed = new TreeSet<>();
        boolean resourcePresent;
        long itemCount;
        Long errorCode;

        private Walk(Row row) {
            this.documented = Set.copyOf(row.documentedKeys());
            this.resource = row.resource();
            for (String term : SECRET_TERMS) secret.put(term, false);
        }

        /** The walk of a well-formed answer (one JSON object, nothing after it); {@code null} for anything else. */
        static Walk parse(Row row, byte[] body) {
            Walk walk = new Walk(row);
            try (JsonParser parser = JSON.createParser(body)) {
                if (parser.nextToken() != JsonToken.START_OBJECT) return null;
                walk.root(parser);
                return parser.currentToken() == JsonToken.END_OBJECT && parser.nextToken() == null ? walk : null;
            } catch (IOException | RuntimeException notJson) {
                return null;
            }
        }

        private void root(JsonParser p) throws IOException {
            while (p.nextToken() == JsonToken.FIELD_NAME) {
                String name = p.currentName();
                mark(name);
                JsonToken value = next(p);
                if (name.equals("errorcode") && value == JsonToken.VALUE_NUMBER_INT) {
                    errorCode = p.getLongValue();
                } else if (name.equals(resource) && value == JsonToken.START_ARRAY) {
                    resourcePresent = true;
                    while (next(p) != JsonToken.END_ARRAY) {
                        itemCount++;
                        if (p.currentToken() == JsonToken.START_OBJECT) item(p);
                        else namesOnly(p);
                    }
                } else if (name.equals(resource) && value == JsonToken.START_OBJECT) {
                    resourcePresent = true;
                    itemCount++;
                    item(p);
                } else {
                    namesOnly(p);
                }
            }
        }

        /** One object: its own key names; anything below is looked at for the secret shape only. */
        private void item(JsonParser p) throws IOException {
            while (next(p) == JsonToken.FIELD_NAME) {
                String name = p.currentName();
                mark(name);
                seen(name);
                next(p);
                namesOnly(p);
            }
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
            if (NOT_SECRET.contains(lower)) return;
            for (String term : SECRET_TERMS) if (lower.contains(term)) secret.put(term, true);
        }

        private void seen(String name) {
            if (documented.contains(name)) {
                documentedPresent.add(name);
                return;
            }
            undocumented.add(name);
            if (undocumentedListed.size() < MAX_NAMES && NAME.matcher(name).matches()) undocumentedListed.add(name);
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
