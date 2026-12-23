package com.securityexpert.nexus.ui2.worker.diagnostic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.jobs.diagnostic.ApicCommandMeasurement.Row;

/**
 * The APIC section 3 projection on synthetic answers (FW-TANGO-04, 192.0.2.x, 198.51.100.x, 2001:db8::/32): names, counts and
 * closed value classes only; never a dn, tDn, name, address, MAC or token.
 */
class ApicMeasurementProjectionTest {
    private static final ObjectMapper JSON = new ObjectMapper();

    private static ApicRestChannel.Exchange answer(int status, String body) {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        return new ApicRestChannel.Exchange.Answered(status, bytes, bytes.length, false, true);
    }

    private static String stored(Map<String, Object> projection) throws Exception {
        String text = JSON.writeValueAsString(projection);
        for (String raw : List.of("FW-TANGO-04", "192.0.2.", "198.51.100.", "2001:db8", "uni/tn-", "00:00:5E", "CANARY"))
            assertFalse(text.contains(raw), "no value in the projection: " + raw);
        return text;
    }

    @Test
    void aBridgeDomainPageCountsClassesNamesValueClassesAndAddressFamiliesOnly() throws Exception {
        String body = "{\"totalCount\":\"2\",\"imdata\":["
                + "{\"fvBD\":{\"attributes\":{\"dn\":\"uni/tn-FW-TANGO-04/BD-a\",\"unicastRoute\":\"yes\",\"descr\":\"FW-TANGO-04\"},"
                + "\"children\":[{\"fvSubnet\":{\"attributes\":{\"ip\":\"192.0.2.1/24\",\"scope\":\"public,shared\",\"ctrl\":\"\","
                + "\"virtual\":\"false\"}}},{\"fvRsCtx\":{\"attributes\":{\"tDn\":\"uni/tn-FW-TANGO-04/ctx-v\"}}}]}},"
                + "{\"fvBD\":{\"attributes\":{\"dn\":\"uni/tn-FW-TANGO-04/BD-b\",\"unicastRoute\":\"FW-TANGO-04\"},"
                + "\"children\":[{\"fvSubnet\":{\"attributes\":{\"ip\":\"2001:db8::1/64\",\"scope\":\"private,bogus\","
                + "\"ctrl\":\"no-default-gateway,nd\"}}}]}}]}";
        var read = new ApicMeasurementProjection.Read(Row.A2);
        assertEquals(ApicMeasurementProjection.Read.Next.DONE, read.page(0, answer(200, body), 7));
        Map<String, Object> projection = read.projection();
        stored(projection);
        assertEquals("OK", projection.get("outcome"));
        assertEquals("MEASURED", projection.get("rowState"));
        assertEquals(2L, projection.get("totalCount"));
        assertEquals(Map.of("fvBD", 2L, "fvSubnet", 2L, "fvRsCtx", 1L), projection.get("objectCountByClass"));
        assertEquals(List.of("fvBD", "fvRsCtx", "fvSubnet"), projection.get("classNamesPresent"));
        @SuppressWarnings("unchecked")
        Map<String, Object> names = (Map<String, Object>) projection.get("propertyNamesByClass");
        assertEquals(List.of("descr", "dn", "unicastRoute"), names.get("fvBD"));
        assertEquals(List.of("tDn"), names.get("fvRsCtx"));
        @SuppressWarnings("unchecked")
        Map<String, Map<String, Long>> values = (Map<String, Map<String, Long>>) projection.get("valueClassCounts");
        assertEquals(1L, values.get("fvBD.unicastRoute").get("yes"));
        assertEquals(1L, values.get("fvBD.unicastRoute").get("OTHER"), "a value outside the vocabulary is OTHER, never printed");
        assertEquals(1L, values.get("fvSubnet.scope").get("public"));
        assertEquals(1L, values.get("fvSubnet.scope").get("shared"));
        assertEquals(1L, values.get("fvSubnet.scope").get("private"));
        assertEquals(1L, values.get("fvSubnet.scope").get("OTHER"));
        assertEquals(1L, values.get("fvSubnet.ctrl").get("EMPTY"));
        assertEquals(1L, values.get("fvSubnet.ctrl").get("no-default-gateway"));
        assertEquals(1L, values.get("fvSubnet.ctrl").get("nd"));
        assertEquals(1L, values.get("fvSubnet.virtual").get("false"));
        @SuppressWarnings("unchecked")
        Map<String, Map<String, Long>> addresses = (Map<String, Map<String, Long>>) projection.get("addressCounts");
        assertEquals(Map.of("present", 2L, "empty", 0L, "ipv4", 1L, "ipv6", 1L, "other", 0L), addresses.get("fvSubnet.ip"));
        assertEquals(false, projection.get("unexpectedClassPresent"));
        assertEquals("LT_4_KIB", projection.get("sizeBucket"));
        assertEquals(7L, projection.get("elapsedMs"));
    }

    @Test
    void routingModeIsCountedWithCaseAndTheMacIsPresenceOnly() throws Exception {
        String graphs = "{\"totalCount\":\"1\",\"imdata\":[{\"vnsAbsGraph\":{\"attributes\":{\"dn\":\"uni/tn-FW-TANGO-04/AbsGraph-g\"},"
                + "\"children\":[{\"vnsAbsNode\":{\"attributes\":{\"routingMode\":\"Redirect\",\"funcType\":\"GoTo\"}}},"
                + "{\"vnsAbsNode\":{\"attributes\":{\"routingMode\":\"redirect\",\"funcType\":\"GoThrough\"}}},"
                + "{\"vnsAbsNode\":{\"attributes\":{\"routingMode\":\"REDIRECT\"}}}]}}]}";
        var read = new ApicMeasurementProjection.Read(Row.A11);
        read.page(0, answer(200, graphs), 1);
        @SuppressWarnings("unchecked")
        Map<String, Map<String, Long>> values = (Map<String, Map<String, Long>>) read.projection().get("valueClassCounts");
        assertEquals(1L, values.get("vnsAbsNode.routingMode").get("Redirect"));
        assertEquals(1L, values.get("vnsAbsNode.routingMode").get("redirect"));
        assertEquals(1L, values.get("vnsAbsNode.routingMode").get("OTHER"));
        assertEquals(0L, values.get("vnsAbsNode.routingMode").get("unspecified"));

        String pbr = "{\"totalCount\":\"1\",\"imdata\":[{\"vnsSvcRedirectPol\":{\"attributes\":{\"hashingAlgorithm\":\"sip-dip-prototype\","
                + "\"AnycastEnabled\":\"no\"},\"children\":[{\"vnsRedirectDest\":{\"attributes\":{\"ip\":\"198.51.100.7\","
                + "\"mac\":\"00:00:5E:00:53:01\",\"ip2\":\"0.0.0.0\"}}}]}}]}";
        var dest = new ApicMeasurementProjection.Read(Row.A13);
        dest.page(0, answer(200, pbr), 1);
        Map<String, Object> projection = dest.projection();
        String text = stored(projection);
        assertTrue(text.contains("\"vnsRedirectDest.mac\":{\"present\":1,\"empty\":0}"), text);
        @SuppressWarnings("unchecked")
        Map<String, Map<String, Long>> v = (Map<String, Map<String, Long>>) projection.get("valueClassCounts");
        assertEquals(1L, v.get("vnsSvcRedirectPol.AnycastEnabled").get("no"));
        assertEquals(1L, v.get("vnsSvcRedirectPol.hashingAlgorithm").get("sip-dip-prototype"));
    }

    @Test
    void aClassTheLiteralDoesNotNameOrASecretShapedNameWithdrawsTheRow() throws Exception {
        for (String body : List.of(
                "{\"totalCount\":\"1\",\"imdata\":[{\"fvCtx\":{\"attributes\":{\"dn\":\"uni/tn-FW-TANGO-04/ctx-a\"},"
                        + "\"children\":[{\"fvTenant\":{\"attributes\":{}}}]}}]}",
                "{\"totalCount\":\"1\",\"imdata\":[{\"fvCtx\":{\"attributes\":{\"dn\":\"uni/tn-FW-TANGO-04/ctx-a\",\"auth" + "Pwd\":\"x\"}}}]}",
                "{\"totalCount\":\"1\",\"imdata\":[{\"fvCtx\":{\"attributes\":{\"dn\":\"uni/tn-FW-TANGO-04/ctx-a\"},\"extra\":{\"pre"
                        + "SharedKey\":1}}}]}")) {
            var read = new ApicMeasurementProjection.Read(Row.A1);
            assertEquals(ApicMeasurementProjection.Read.Next.STOP_RUN, read.page(0, answer(200, body), 1), body);
            Map<String, Object> projection = read.projection();
            stored(projection);
            assertEquals("UNEXPECTED_CONTENT", projection.get("outcome"));
            assertEquals("WITHDRAWN", projection.get("rowState"));
            assertFalse(projection.containsKey("propertyNamesByClass"), "discarded unparsed");
            assertFalse(projection.containsKey("objectCountByClass"));
        }
        var read = new ApicMeasurementProjection.Read(Row.A1);
        read.page(0, answer(200, "{\"totalCount\":\"1\",\"imdata\":[{\"fvTenant\":{\"attributes\":{}}}]}"), 1);
        assertEquals(List.of("fvTenant"), read.projection().get("unexpectedClassNames"), "the class name, model shape only");
    }

    /** Only the two exact, documented names are exempt; a look-alike still withdraws, and the login flag is session-only. */
    @Test
    void onlyTheExactOwnerTagAndTheSessionLoginFlagPassTheGuard() throws Exception {
        String flag = "changePass" + "word";
        var clean = new ApicMeasurementProjection.Read(Row.A1);
        assertEquals(ApicMeasurementProjection.Read.Next.DONE, clean.page(0, answer(200,
                "{\"totalCount\":\"1\",\"imdata\":[{\"fvCtx\":{\"attributes\":{\"ownerKey\":\"FW-TANGO-04\"}}}]}"), 1));
        stored(clean.projection());
        for (String name : List.of("ownerkey", "ownerKeyId", "apiKey", flag)) {
            var read = new ApicMeasurementProjection.Read(Row.A1);
            assertEquals(ApicMeasurementProjection.Read.Next.STOP_RUN, read.page(0, answer(200,
                    "{\"totalCount\":\"1\",\"imdata\":[{\"fvCtx\":{\"attributes\":{\"" + name + "\":\"x\"}}}]}"), 1), name);
        }
        String login = "{\"imdata\":[{\"aaaLogin\":{\"attributes\":{\"token\":\"abc\",\"%s\":\"no\"}}}]}";
        assertTrue(ApicMeasurementProjection.session(Row.A0A, answer(200, login.formatted(flag)), 1).started());
        assertFalse(ApicMeasurementProjection.session(Row.A0A, answer(200, login.formatted("default" + "Passwd")), 1).started());
    }

    @Test
    void theSessionAnswerKeepsTheTokenInMemoryOnlyAndProjectsTheTimeout() throws Exception {
        String token = "CANARY" + "tok" + "9";
        String body = "{\"totalCount\":\"1\",\"imdata\":[{\"aaaLogin\":{\"attributes\":{\"token\":\"" + token + "\","
                + "\"refreshTimeoutSeconds\":\"300\",\"userName\":\"FW-TANGO-04\"}}}]}";
        var session = ApicMeasurementProjection.session(Row.A0A, answer(200, body), 5);
        assertTrue(session.started());
        assertEquals(token, new String(session.token()));
        assertEquals(300L, session.refreshTimeoutSeconds());
        assertFalse(session.toString().contains(token));
        String text = stored(session.projection());
        assertTrue(text.contains("\"sessionCookiePresent\":true"), text);
        assertEquals("OK", session.projection().get("outcome"));
        assertEquals(true, session.projection().get("tokenPresent"));

        var refused = ApicMeasurementProjection.session(Row.A0A, answer(401, "{}"), 5);
        assertFalse(refused.started());
        assertEquals("AUTH_FAILED", refused.projection().get("outcome"));
        var expired = ApicMeasurementProjection.session(Row.A0C, answer(403, "{}"), 5);
        assertEquals("SESSION_EXPIRED", expired.projection().get("outcome"));
        var noTimeout = ApicMeasurementProjection.session(Row.A0A, answer(200,
                "{\"imdata\":[{\"aaaLogin\":{\"attributes\":{\"token\":\"" + token + "\",\"refreshTimeoutSeconds\":\"ten\"}}}]}"), 5);
        assertTrue(noTimeout.started());
        assertNull(noTimeout.refreshTimeoutSeconds(), "never an assumed timeout");
        assertEquals(true, noTimeout.projection().get("refreshTimeoutSecondsPresent"));
    }

    @Test
    void aTrailingByteOrATruncatedAnswerIsNotJson() {
        for (String body : List.of("{\"imdata\":[]} {}", "{\"imdata\":[", "[]", "")) {
            var read = new ApicMeasurementProjection.Read(Row.A9);
            assertEquals(ApicMeasurementProjection.Read.Next.ROW_ENDED, read.page(0, answer(200, body), 1));
            assertEquals("NOT_JSON", read.projection().get("outcome"));
        }
        var over = new ApicMeasurementProjection.Read(Row.A9);
        over.page(0, new ApicRestChannel.Exchange.Answered(200, new byte[0], 17L * 1024 * 1024, true, false), 1);
        assertEquals("OVER_CAP", over.projection().get("outcome"));
        assertEquals("GE_16_MIB", over.projection().get("sizeBucket"));
        assertEquals("NOT_ISSUED", ApicMeasurementProjection.notIssued(Row.A9, "RUN_CEILING_REACHED").get("rowState"));
        assertEquals("UNKNOWN", ApicMeasurementProjection.notIssued(Row.A9, "RUN_CEILING_REACHED").get("status"));
    }
}
