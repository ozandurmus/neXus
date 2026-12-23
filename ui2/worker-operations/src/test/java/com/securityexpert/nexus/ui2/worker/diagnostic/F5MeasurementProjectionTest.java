package com.securityexpert.nexus.ui2.worker.diagnostic;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpCommandMeasurement.Row;

/**
 * The F5 BIG-IP measurement projection (proposal section 4) over synthetic answers only (FW-TANGO-04 style names, 192.0.2.x and
 * 198.51.100.x addresses). It proves the projection carries outcome class, duration, size, counts, key names and secret-shape
 * presence -- never a value -- and that only F0a's token leaves the parser, in memory.
 */
class F5MeasurementProjectionTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    /** Synthetic values that must never appear in a projection. */
    private static final List<String> RAW = List.of("FW-TANGO-04", "LB-JULIET-06", "192.0.2.", "198.51.100.", "CANARY",
            "VLAN-BRAVO", "PART-ROMEO", "%7");

    /** A token-shaped value built at runtime (never a literal). */
    private static String syntheticToken() {
        return "CANARY" + "tok" + Integer.toHexString(0x5eed) + "Z";
    }

    private static F5RestChannel.Exchange.Answered answered(int status, String body) {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        return new F5RestChannel.Exchange.Answered(status, bytes, bytes.length, false);
    }

    private static void noValueIn(Map<String, Object> projection) throws Exception {
        String text = JSON.writeValueAsString(projection);
        for (String raw : RAW) assertFalse(text.contains(raw), "the projection holds no value: " + raw);
        for (String key : List.of("entry", "logs", "lines", "messages", "opaque", "raw"))
            assertFalse(projection.containsKey(key), "V151 refuses the raw-body key " + key);
    }

    static final String SELF = "{\"kind\":\"tm:net:self:selfcollectionstate\",\"selfLink\":\"https://localhost/mgmt/tm/net/self\","
            + "\"items\":[{\"name\":\"FW-TANGO-04-self\",\"partition\":\"PART-ROMEO\",\"fullPath\":\"/PART-ROMEO/FW-TANGO-04-self\","
            + "\"address\":\"192.0.2.10%7/24\",\"vlan\":\"/PART-ROMEO/VLAN-BRAVO\",\"floating\":\"disabled\","
            + "\"trafficGroup\":\"/Common/traffic-group-local-only\"},"
            + "{\"name\":\"LB-JULIET-06-float\",\"partition\":\"Common\",\"fullPath\":\"/Common/LB-JULIET-06-float\","
            + "\"address\":\"198.51.100.4/24\",\"vlan\":\"/Common/VLAN-BRAVO\",\"floating\":\"enabled\",\"tmPartition\":\"Common\","
            + "\"trafficGroup\":\"/Common/traffic-group-1\"}]}";

    @Test
    void aSelectRowProjectsCountsAndKeyNamesOnly() throws Exception {
        var projected = F5MeasurementProjection.project(Row.F1, answered(200, SELF), 42);
        Map<String, Object> p = projected.projection();
        noValueIn(p);
        assertNull(projected.token(), "a read row carries no token");
        assertEquals("MEASURED", p.get("status"));
        assertEquals("F1", p.get("row"));
        assertEquals(Row.F1.literal(), p.get("literal"));
        assertEquals("OK", p.get("outcome"));
        assertEquals(200, p.get("httpStatus"));
        assertEquals(42L, p.get("elapsedMs"));
        assertEquals("LT_4_KIB", p.get("sizeBucket"));
        assertEquals(2L, p.get("itemCount"));
        assertEquals(true, p.get("itemsPresent"));
        assertEquals(false, p.get("nextLinkPresent"));
        assertEquals(false, p.get("totalItemsPresent"));
        assertEquals("MEASURED", p.get("rowState"));
        @SuppressWarnings("unchecked") Map<String, Object> names = (Map<String, Object>) p.get("keyNames");
        assertEquals(List.of("address", "floating", "fullPath", "name", "partition", "trafficGroup", "vlan"), names.get("documentedPresent"));
        assertEquals(List.of(), names.get("documentedAbsent"));
        assertEquals(1, names.get("undocumentedCount"), "M-F13: tmPartition seen beside partition");
        assertEquals(List.of("tmPartition"), names.get("undocumentedNames"));
        @SuppressWarnings("unchecked") Map<String, Object> secret = (Map<String, Object>) p.get("secretPresence");
        assertEquals(List.of("pass", "secret", "key", "cert", "community", "token", "apiAnonymous"), List.copyOf(secret.keySet()));
        assertFalse(secret.containsValue(true));
    }

    @Test
    void oneLevelBelowAndTheExpandedPoolMembersAreNamedButNeverValued() throws Exception {
        String pool = "{\"items\":[{\"name\":\"POOL-TANGO\",\"partition\":\"Common\",\"fullPath\":\"/Common/POOL-TANGO\","
                + "\"allowSnat\":\"yes\",\"allowNat\":\"yes\",\"monitor\":\"/Common/http\",\"membersReference\":{\"link\":\"x\","
                + "\"isSubcollection\":true,\"items\":[{\"name\":\"198.51.100.7:443\",\"address\":\"198.51.100.7\","
                + "\"ephemeral\":\"false\",\"state\":\"up\",\"fqdn\":{\"autopopulate\":\"disabled\"},"
                + "\"weird name\":1}]}}],\"totalItems\":1}";
        Map<String, Object> p = F5MeasurementProjection.project(Row.F5, answered(200, pool), 1).projection();
        noValueIn(p);
        assertEquals("OK", p.get("outcome"));
        assertEquals(true, p.get("totalItemsPresent"));
        @SuppressWarnings("unchecked") Map<String, Object> names = (Map<String, Object>) p.get("keyNames");
        @SuppressWarnings("unchecked") List<String> present = (List<String>) names.get("documentedPresent");
        assertTrue(present.containsAll(List.of("membersReference", "membersReference.items", "membersReference.items.name",
                "membersReference.items.address", "membersReference.items.ephemeral", "membersReference.items.fqdn")), present.toString());
        @SuppressWarnings("unchecked") List<String> listed = (List<String>) names.get("undocumentedNames");
        assertTrue(listed.containsAll(List.of("monitor", "membersReference.link", "membersReference.isSubcollection",
                "membersReference.items.state")), listed.toString());
        assertFalse(listed.contains("membersReference.items.fqdn.autopopulate"), "nothing below the member level");
        assertEquals(1, names.get("undocumentedNotListed"), "a name of another shape is counted, never named");
    }

    @Test
    void theStatusAndShapeClassesFollowTheProposal() {
        assertEquals("QUERY_FORM_REJECTED", F5MeasurementProjection.project(Row.F1, answered(400, "{}"), 1).projection().get("outcome"));
        assertEquals("HTTP_4XX", F5MeasurementProjection.project(Row.F4, answered(400, "{}"), 1).projection().get("outcome"),
                "F4 carries no $select: a 400 is a plain 4xx");
        assertEquals("HTTP_4XX", F5MeasurementProjection.project(Row.F1, answered(403, "{}"), 1).projection().get("outcome"));
        assertEquals("HTTP_5XX", F5MeasurementProjection.project(Row.F1, answered(503, "{}"), 1).projection().get("outcome"));
        assertEquals("NOT_JSON", F5MeasurementProjection.project(Row.F1, answered(200, "<html>"), 1).projection().get("outcome"));
        assertEquals("NOT_JSON", F5MeasurementProjection.project(Row.F1, answered(200, "{\"items\":[]} {}"), 1).projection().get("outcome"),
                "one JSON value, nothing after it");
        assertEquals("NOT_JSON", F5MeasurementProjection.project(Row.F1, answered(200, "{\"items\":[{\"name\":"), 1).projection().get("outcome"));
        assertEquals("NOT_JSON", F5MeasurementProjection.project(Row.F1, answered(200, "[]"), 1).projection().get("outcome"));
        assertEquals("TRUNCATED", F5MeasurementProjection.project(Row.F4,
                answered(200, "{\"items\":[],\"nextLink\":\"https://localhost/mgmt/tm/ltm/virtual?$skip=50\"}"), 1).projection().get("outcome"));
        var redirect = F5MeasurementProjection.project(Row.F1, answered(302, ""), 1).projection();
        assertEquals("CHANNEL_FAILED", redirect.get("outcome"));
        assertEquals("REDIRECT_NOT_FOLLOWED", redirect.get("reason"));
        var empty = F5MeasurementProjection.project(Row.F7, answered(200, "{\"kind\":\"x\",\"items\":[]}"), 1).projection();
        assertEquals("OK", empty.get("outcome"), "empty items is a result");
        assertEquals(0L, empty.get("itemCount"));
        var noItems = F5MeasurementProjection.project(Row.F7, answered(200, "{\"kind\":\"x\"}"), 1).projection();
        assertEquals(false, noItems.get("itemsPresent"));
        var over = F5MeasurementProjection.project(Row.F4, new F5RestChannel.Exchange.Answered(200, new byte[0], 16L * 1024 * 1024 + 1, true), 1)
                .projection();
        assertEquals("OVER_CAP", over.get("outcome"));
        assertEquals("GE_16_MIB", over.get("sizeBucket"));
        for (F5RestChannel.Failure failure : F5RestChannel.Failure.values()) {
            var p = F5MeasurementProjection.project(Row.F2, new F5RestChannel.Exchange.Failed(failure), 1).projection();
            boolean changed = failure == F5RestChannel.Failure.CERTIFICATE_CHANGED;
            assertEquals(changed ? "TLS_REFUSED" : failure.name(), p.get("outcome"));
            if (changed) {
                assertEquals("CERTIFICATE_CHANGED", p.get("reason"));
                assertEquals(false, p.get("commandSent"));
            }
            assertFalse(p.containsKey("httpStatus"));
        }
        assertEquals("LT_64_KIB", F5MeasurementProjection.sizeBucket(5000, false));
        assertEquals("LT_1_MIB", F5MeasurementProjection.sizeBucket(70_000, false));
        assertEquals("LT_16_MIB", F5MeasurementProjection.sizeBucket(2_000_000, false));
    }

    @Test
    void aSecretShapedKeyAnywhereWithdrawsTheRow() throws Exception {
        String body = "{\"items\":[{\"name\":\"FW-TANGO-04\",\"profilesReference\":{\"items\":[{\"name\":\"x\",\"deep\":"
                + "{\"serverCert" + "ificate\":\"CANARYvalue\"}}]}}]}";
        Map<String, Object> p = F5MeasurementProjection.project(Row.F4, answered(200, body), 1).projection();
        noValueIn(p);
        assertEquals("WITHDRAWN", p.get("rowState"));
        assertEquals(true, ((Map<?, ?>) p.get("secretPresence")).get("cert"));
        String iRule = "{\"items\":[{\"api" + "Anonymous\":\"when HTTP_REQUEST {}\"}]}";
        Map<String, Object> rule = F5MeasurementProjection.project(Row.F4, answered(200, iRule), 1).projection();
        assertEquals("WITHDRAWN", rule.get("rowState"));
        assertEquals(true, ((Map<?, ?>) rule.get("secretPresence")).get("apiAnonymous"));
        String token = "{\"items\":[],\"auth" + "Token\":\"x\"}";
        assertEquals("WITHDRAWN", F5MeasurementProjection.project(Row.F3, answered(200, token), 1).projection().get("rowState"),
                "a token-shaped key outside F0a withdraws a read row");
    }

    private static String login(String token, String timeout, String partition) {
        return "{\"username\":\"FW-TANGO-04-reader\",\"loginProviderName\":\"tmos\",\"token\":{\"token\":\"" + token + "\","
                + "\"name\":\"" + token + "\",\"userName\":\"FW-TANGO-04-reader\",\"timeout\":" + timeout + ","
                + "\"address\":\"192.0.2.250\",\"partition\":\"" + partition + "\",\"selfLink\":\"https://localhost/x/" + token + "\"},"
                + "\"generation\":0}";
    }

    @Test
    void theSessionStartKeepsTheTokenInMemoryAndProjectsOnlyItsShape() throws Exception {
        String token = syntheticToken();
        var projected = F5MeasurementProjection.project(Row.F0A, answered(200, login(token, "1200", "[All]")), 9);
        Map<String, Object> p = projected.projection();
        assertFalse(JSON.writeValueAsString(p).contains(token), "the token is never projected");
        noValueIn(p);
        assertArrayEquals(token.toCharArray(), projected.token(), "held in memory for the run");
        assertFalse(projected.toString().contains(token));
        assertEquals("OK", p.get("outcome"));
        assertEquals(true, p.get("tokenPresent"));
        assertEquals(true, p.get("tokenTimeoutPresent"));
        assertEquals(1200L, p.get("tokenTimeoutSeconds"));
        assertEquals("ALL_MARKER", p.get("tokenPartitionClass"));
        assertFalse(p.containsKey("keyNames"), "F0a reports no key names");
        assertFalse(((Map<?, ?>) p.get("secretPresence")).containsKey("token"), "token is expected in F0a");
        assertEquals("MEASURED", p.get("rowState"));

        var other = F5MeasurementProjection.project(Row.F0A, answered(200, login(syntheticToken(), "\"28800\"", "PART-ROMEO")), 1);
        assertEquals("OTHER", other.projection().get("tokenPartitionClass"));
        assertNull(other.projection().get("tokenTimeoutSeconds"), "a non-number timeout is present, not read");
        assertEquals(true, other.projection().get("tokenTimeoutPresent"));
        noValueIn(other.projection());
    }

    @Test
    void aFailedSessionStartHoldsNoToken() {
        var refused = F5MeasurementProjection.project(Row.F0A, answered(401, "{\"code\":401}"), 1);
        assertEquals("AUTH_FAILED", refused.projection().get("outcome"));
        assertNull(refused.token());
        for (var exchange : List.of(answered(200, "{\"username\":\"x\"}"), answered(200, "not json"), answered(500, "{}"),
                answered(200, "{\"token\":{\"token\":\"\"}}"), answered(204, ""))) {
            var projected = F5MeasurementProjection.project(Row.F0A, exchange, 1);
            assertEquals("SESSION_START_FAILED", projected.projection().get("outcome"), exchange.toString());
            assertNull(projected.token());
        }
        var timeout = F5MeasurementProjection.project(Row.F0A, new F5RestChannel.Exchange.Failed(F5RestChannel.Failure.TLS_REFUSED), 1);
        assertEquals("TLS_REFUSED", timeout.projection().get("outcome"));
        assertNull(timeout.token());
        String withSecret = "{\"token\":{\"token\":\"" + syntheticToken() + "\"},\"pass" + "word\":\"x\"}";
        var withdrawn = F5MeasurementProjection.project(Row.F0A, answered(200, withSecret), 1);
        assertEquals("WITHDRAWN", withdrawn.projection().get("rowState"));
        assertNull(withdrawn.token(), "a withdrawn session start gives no token");
    }

    @Test
    void notSentCarriesTheReasonOnly() {
        Map<String, Object> p = F5MeasurementProjection.notSent(Row.F4, "AUTH_FAILED");
        assertEquals("UNKNOWN", p.get("status"));
        assertEquals("NOT_SENT", p.get("rowState"));
        assertEquals(false, p.get("commandSent"));
        assertEquals("AUTH_FAILED", p.get("reason"));
    }
}
