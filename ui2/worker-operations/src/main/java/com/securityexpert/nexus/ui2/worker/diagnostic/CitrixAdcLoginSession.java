package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.securityexpert.nexus.ui2.jobs.diagnostic.CitrixAdcCommandMeasurement;

/**
 * The session a NITRO login answer gave (docs/design/CITRIX_ADC_COMMAND_GATE_PROPOSAL_2026_12_23.md section 2, "Session
 * reuse"): the {@code NITRO_AUTH_TOKEN} cookie; when the answer set none, and only for a 2xx answer with NITRO error number 0,
 * the top-level string {@code sessionid} of the body. No other field, cookie name or error answer gives a session. The value is
 * an opaque secret: it is not decoded or re-encoded, the caller wipes it, and {@link #toString} never prints it.
 *
 * <p>{@code cookieNames} and {@code bodyKeyNames} are filled only when no session was found: names only, bounded in number and
 * shape, never a value.</p>
 */
public record CitrixAdcLoginSession(char[] value, Form form, List<String> cookieNames, List<String> bodyKeyNames) {

    public enum Form { COOKIE, BODY, NONE }

    static final int MAX_NAMES = 16;
    static final int MAX_VALUE_CHARS = 4096;
    private static final String BODY_FIELD = "sessionid";
    private static final JsonFactory JSON = JsonFactory.builder().enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build();

    public static CitrixAdcLoginSession none() {
        return new CitrixAdcLoginSession(null, Form.NONE, List.of(), List.of());
    }

    /** {@code body} is read, not changed; the caller wipes it. An answer over the cap gives no body session. */
    public static CitrixAdcLoginSession find(int status, byte[] body, boolean overCap, List<String> setCookies) {
        String prefix = CitrixAdcCommandMeasurement.SESSION_COOKIE + "=";
        String cookie = null;
        for (String header : setCookies) {
            if (!header.startsWith(prefix)) continue;
            int end = header.indexOf(';');
            if (end < 0) end = header.length();
            if (end > prefix.length()) cookie = header.substring(prefix.length(), end);
        }
        Answer answer = overCap ? Answer.UNREADABLE : Answer.read(body);
        if (cookie != null) {
            answer.wipe();
            // A cookie that cannot be sent back is refused, and the body is not used in its place.
            char[] value = cookie.toCharArray();
            if (safe(value)) return new CitrixAdcLoginSession(value, Form.COOKIE, List.of(), List.of());
            Arrays.fill(value, '\0');
        } else if (status >= 200 && status < 300 && answer.errorCodeZero && answer.sessionId != null && safe(answer.sessionId)) {
            return new CitrixAdcLoginSession(answer.sessionId, Form.BODY, List.of(), List.of());
        }
        answer.wipe();
        return new CitrixAdcLoginSession(null, Form.NONE, cookieNames(setCookies), answer.keys);
    }

    /** Non-empty visible ASCII without the two characters that end a cookie value in a header. */
    private static boolean safe(char[] value) {
        if (value.length == 0 || value.length > MAX_VALUE_CHARS) return false;
        for (char c : value) {
            if (c <= 0x20 || c >= 0x7f || c == ';' || c == ',') return false;
        }
        return true;
    }

    private static List<String> cookieNames(List<String> setCookies) {
        Set<String> names = new LinkedHashSet<>();
        for (String header : setCookies) {
            int equals = header.indexOf('=');
            int attributes = header.indexOf(';');
            // Without a name=value pair the whole header could be a value: nothing of it is kept.
            if (equals <= 0 || (attributes >= 0 && attributes < equals)) continue;
            listed(names, header.substring(0, equals).strip());
        }
        return List.copyOf(names);
    }

    private static void listed(Set<String> names, String name) {
        if (names.size() < MAX_NAMES && CitrixAdcMeasurementProjection.NAME.matcher(name).matches()) names.add(name);
    }

    /** One streaming pass: the top-level key names, {@code errorcode} and {@code sessionid}; nothing for a malformed body. */
    private static final class Answer {
        static final Answer UNREADABLE = new Answer(false, null, List.of());

        final boolean errorCodeZero;
        final char[] sessionId;
        final List<String> keys;

        private Answer(boolean errorCodeZero, char[] sessionId, List<String> keys) {
            this.errorCodeZero = errorCodeZero;
            this.sessionId = sessionId;
            this.keys = keys;
        }

        static Answer read(byte[] body) {
            boolean errorCodeZero = false;
            char[] sessionId = null;
            Set<String> keys = new LinkedHashSet<>();
            boolean complete = false;
            try (JsonParser p = JSON.createParser(body)) {
                if (p.nextToken() != JsonToken.START_OBJECT) return UNREADABLE;
                while (p.nextToken() == JsonToken.FIELD_NAME) {
                    String name = p.currentName();
                    listed(keys, name);
                    JsonToken value = p.nextToken();
                    if (value == null) return UNREADABLE;
                    if (name.equals("errorcode")) {
                        errorCodeZero = value == JsonToken.VALUE_NUMBER_INT && p.getLongValue() == 0;
                    } else if (name.equals(BODY_FIELD) && value == JsonToken.VALUE_STRING) {
                        sessionId = Arrays.copyOfRange(p.getTextCharacters(), p.getTextOffset(),
                                p.getTextOffset() + p.getTextLength());
                    }
                    p.skipChildren();
                }
                complete = p.currentToken() == JsonToken.END_OBJECT && p.nextToken() == null;
                return complete ? new Answer(errorCodeZero, sessionId, List.copyOf(keys)) : UNREADABLE;
            } catch (IOException | RuntimeException notJson) {
                // the parser's message can quote the input: it is dropped here
                return UNREADABLE;
            } finally {
                if (!complete && sessionId != null) Arrays.fill(sessionId, '\0');
            }
        }

        /** Wipes a session id that is not used. */
        void wipe() {
            if (sessionId != null) Arrays.fill(sessionId, '\0');
        }
    }

    /** Never prints the value. */
    @Override public String toString() {
        return "CitrixAdcLoginSession[form=" + form + "]";
    }
}
