package com.securityexpert.nexus.ui2.worker.diagnostic;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.jobs.diagnostic.CitrixAdcCommandMeasurement.Row;
import com.securityexpert.nexus.ui2.worker.diagnostic.CitrixAdcLoginSession.Form;

/** Where a NITRO login answer's session comes from, on synthetic answers only; the value appears in no text. */
class CitrixAdcLoginSessionTest {
    private static final String COOKIE_VALUE = "##" + "CANARY" + Integer.toHexString(0xc00c);
    private static final String BODY_VALUE = "##" + "CANARY" + Integer.toHexString(0xb0d7) + "%2F";
    private static final String OK_BODY = "{\"errorcode\":0,\"sessionid\":\"" + BODY_VALUE + "\"}";
    private static final List<String> COOKIE = List.of("NITRO_AUTH_TOKEN=" + COOKIE_VALUE + "; path=/nitro/v1");

    private static CitrixAdcLoginSession find(int status, String body, List<String> cookies) {
        return CitrixAdcLoginSession.find(status, body.getBytes(StandardCharsets.UTF_8), false, cookies);
    }

    @Test
    void theCookieAloneTheBodyAloneAndTheCookieBeforeTheBody() {
        assertSession(Form.COOKIE, COOKIE_VALUE, find(201, "{\"errorcode\":0}", COOKIE));
        assertSession(Form.BODY, BODY_VALUE, find(201, OK_BODY, List.of()));
        assertSession(Form.COOKIE, COOKIE_VALUE, find(201, OK_BODY, COOKIE));
        assertSession(Form.BODY, BODY_VALUE, find(200, OK_BODY, List.of("NITRO_AUTH_TOKEN=; path=/nitro/v1")));
        // as before: a cookie of a refused start is still returned, so that it is logged out
        assertSession(Form.COOKIE, COOKIE_VALUE, find(201, "{\"errorcode\":354}", COOKIE));
    }

    private static void assertSession(Form form, String value, CitrixAdcLoginSession session) {
        assertEquals(form, session.form());
        assertArrayEquals(value.toCharArray(), session.value());
        assertFalse(session.toString().contains("CANARY"));
    }

    @Test
    void noSessionFromAnErrorAnswerAnotherFieldAnotherCookieOrAMalformedBody() {
        String field = "\"sessionid\":\"" + BODY_VALUE + "\"";
        for (String body : List.of("{\"errorcode\":3816," + field + "}", "{" + field + "}", "{\"errorcode\":\"0\"," + field + "}",
                "{\"errorcode\":0,\"login\":{" + field + "}}", "{\"errorcode\":0,\"login\":[{" + field + "}]}",
                "{\"errorcode\":0,\"sessionId\":\"" + BODY_VALUE + "\"}", "{\"errorcode\":0,\"sessionid\":12}",
                "{\"errorcode\":0,\"sessionid\":\"\"}", "{\"errorcode\":0," + field, "{\"errorcode\":0," + field + "} x",
                "{\"errorcode\":354,\"errorcode\":0," + field + "}", "[{\"errorcode\":0," + field + "}]", "", "not json")) {
            assertNone(find(201, body, List.of()));
        }
        for (int status : new int[] {199, 302, 401, 500}) assertNone(find(status, OK_BODY, List.of()));
        assertNone(find(201, "{\"errorcode\":0}", List.of("nitro_auth_token=" + COOKIE_VALUE, "SESSID=" + COOKIE_VALUE)));
        assertNone(CitrixAdcLoginSession.find(201, OK_BODY.getBytes(StandardCharsets.UTF_8), true, List.of()));
    }

    @Test
    void aHostileValueIsRefusedAndACookieRefusedThatWayIsNotReplacedByTheBody() {
        for (String escaped : List.of("\\r\\nX-Injected: 1", "\\n", "\\u0000", "\\t", ";path=/", ",", " ", "\\u00e9", "\\u007f",
                "x".repeat(CitrixAdcLoginSession.MAX_VALUE_CHARS))) {
            assertNone(find(201, "{\"errorcode\":0,\"sessionid\":\"a" + escaped + "b\"}", List.of()));
        }
        for (String hostile : List.of("a\r\nX-Injected: 1", "a\u0000b", "a b", "a,b")) {
            assertNone(find(201, OK_BODY, List.of("NITRO_AUTH_TOKEN=" + hostile)));
        }
    }

    private static void assertNone(CitrixAdcLoginSession session) {
        assertEquals(Form.NONE, session.form());
        assertNull(session.value());
        assertFalse((session.cookieNames() + " " + session.bodyKeyNames()).contains("CANARY"));
    }

    @Test
    void theStoredLoginRowNamesTheFormAndWhenNoneOnlyBoundedNames() throws Exception {
        List<String> cookies = new ArrayList<>(List.of(COOKIE_VALUE, "path; a=" + COOKIE_VALUE));
        StringBuilder body = new StringBuilder("{\"errorcode\":0,\"" + COOKIE_VALUE + "\":1,\"" + "k".repeat(65) + "\":1");
        for (int i = 0; i < 40; i++) {
            cookies.add("c" + i + "=" + COOKIE_VALUE);
            body.append(",\"f").append(i).append("\":\"").append(COOKIE_VALUE).append('"');
        }
        Map<String, Object> none = project(201, body.append('}').toString(), cookies);
        assertEquals("LOGIN_ACCEPTED_NO_SESSION", none.get("outcome"));
        assertEquals("NONE", none.get("sessionForm"));
        assertEquals(false, none.get("sessionCookiePresent"));
        assertEquals(CitrixAdcLoginSession.MAX_NAMES, ((List<?>) none.get("cookieNames")).size());
        assertEquals(CitrixAdcLoginSession.MAX_NAMES, ((List<?>) none.get("bodyKeyNames")).size());
        assertFalse(new ObjectMapper().writeValueAsString(none).contains("CANARY"));

        Map<String, Object> used = project(201, OK_BODY, List.of());
        assertEquals("OK", used.get("outcome"));
        assertEquals("BODY", used.get("sessionForm"));
        assertFalse(used.containsKey("cookieNames") || used.containsKey("bodyKeyNames"));
        assertFalse(new ObjectMapper().writeValueAsString(used).contains("CANARY"));

        assertEquals("SESSION_START_FAILED", project(201, "", List.of()).get("outcome"));
        assertEquals("SESSION_START_FAILED", project(201, "{\"errorcode\":3816}", List.of()).get("outcome"));
        assertEquals("AUTH_FAILED", project(401, "{\"errorcode\":354}", List.of()).get("outcome"));
    }

    private static Map<String, Object> project(int status, String body, List<String> cookies) {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        var answered = new CitrixAdcRestChannel.Exchange.Answered(status, bytes, bytes.length, false,
                CitrixAdcLoginSession.find(status, bytes, false, cookies));
        assertFalse(answered.toString().contains("CANARY"));
        return CitrixAdcMeasurementProjection.project(Row.N0A, answered, 1L);
    }
}
