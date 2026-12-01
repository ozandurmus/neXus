package com.securityexpert.nexus.ui2.service.eventtrigger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import com.securityexpert.nexus.ui2.service.eventtrigger.ParsedPolicyChangeEvent.EventClass;
import com.securityexpert.nexus.ui2.service.eventtrigger.ParsedPolicyChangeEvent.EventOutcome;
import com.securityexpert.nexus.ui2.service.eventtrigger.ParsedPolicyChangeEvent.ParseOutcome;
import com.securityexpert.nexus.ui2.service.eventtrigger.ParsedPolicyChangeEvent.ParseResult;
import com.securityexpert.nexus.ui2.service.eventtrigger.ParsedPolicyChangeEvent.Vendor;

class CpPolicyChangeEventParserTest {

    private static final String SOURCE_ID = "00000000-0000-4000-8000-000000000001";
    private static final String SCOPE_REF = "DOM-ALPHA-01";

    private static PolicyChangeDedupeHasher testHasher(String label) {
        byte[] keyBytes = ("synthetic-test-dedupe-key-" + label).getBytes(StandardCharsets.UTF_8);
        return PolicyChangeDedupeHasher.fromBase64Key(Base64.getEncoder().encodeToString(keyBytes));
    }

    @ParameterizedTest
    @CsvSource({
            "7, POLICY_INSTALLED",
            "8, POLICY_UNINSTALLED",
            "39, POLICY_INSTALLED",
            "40, POLICY_INSTALLED",
            "41, POLICY_INSTALLED"
    })
    void parsesAllowlistedCheckPointOperationsInRfc5424Kv(int opNo, EventClass expectedClass) {
        PolicyChangeDedupeHasher hasher = testHasher("kv-5424");
        CpPolicyChangeEventParser parser = new CpPolicyChangeEventParser(hasher);

        String frame = "<134>1 2026-11-26T14:05:12+03:00 FW-TANGO-04 CheckPoint 4200 - "
                + "[fields@2620 operation=\"Install Security policy\" operation_number=\"" + opNo + "\" "
                + "audit_status=\"Success\" session_name=\"sensitive-session-alpha-42\" "
                + "Device_Name=\"FW-TANGO-04\" host=\"FW-TANGO-04\" dvc=\"FW-BRAVO-02\" "
                + "orig_host=\"FW-CHARLIE-03\" administrator=\"ops_admin_01\" "
                + "client_ip=\"192.0.2.55\" session_description=\"rule update note\"]"
                + "[overwatch@0 opaque_emitter_key=\"cp-domain-alpha\"]";

        ParseResult result = parser.parse(frame, SOURCE_ID, SCOPE_REF);
        assertTrue(result.isParsed());
        assertEquals(ParseOutcome.PARSED, result.outcome());

        ParsedPolicyChangeEvent ev = result.event();
        assertEquals(Vendor.CHECK_POINT, ev.vendor());
        assertEquals(expectedClass, ev.eventClass());
        assertEquals(EventOutcome.SUCCEEDED, ev.eventOutcome());
        assertEquals(opNo, ev.operationNo());
        assertEquals("cp-domain-alpha", ev.opaqueEmitterKey());
        assertNull(ev.opaqueTargetId());
        assertEquals("2026-11-26T14:05:12+03:00", ev.deviceEventTime());
        assertEquals(64, ev.dedupeKey().length());

        String serialized = ev.toString();
        assertFalse(serialized.contains("sensitive-session-alpha-42"));
        assertFalse(serialized.contains("FW-TANGO-04"));
        assertFalse(serialized.contains("FW-BRAVO-02"));
        assertFalse(serialized.contains("FW-CHARLIE-03"));
        assertFalse(serialized.contains("ops_admin_01"));
        assertFalse(serialized.contains("192.0.2.55"));
        assertFalse(serialized.contains("rule update note"));
    }

    @ParameterizedTest
    @CsvSource({
            "7, POLICY_INSTALLED",
            "8, POLICY_UNINSTALLED",
            "39, POLICY_INSTALLED",
            "40, POLICY_INSTALLED",
            "41, POLICY_INSTALLED"
    })
    void parsesAllowlistedCheckPointOperationsInJsonAndRfc3164(int opNo, EventClass expectedClass) {
        PolicyChangeDedupeHasher hasher = testHasher("json-3164");
        CpPolicyChangeEventParser parser = new CpPolicyChangeEventParser(hasher);

        String jsonPayload = "{"
                + "\"operation number\":" + opNo + ","
                + "\"audit_status\":\"Failure\","
                + "\"opaque_emitter_key\":\"cp-domain-beta\","
                + "\"time\":\"2026-11-26T14:20:00Z\","
                + "\"loguid\":\"{11111111-2222-3333-4444-555555555555}\","
                + "\"Device Name\":\"FW-JULIET-06\","
                + "\"HOSTNAME\":\"FW-JULIET-06\","
                + "\"host\":\"FW-JULIET-06\","
                + "\"dvc\":\"FW-JULIET-06\","
                + "\"orig_host\":\"FW-JULIET-06\","
                + "\"administrator\":\"ops_admin_02\","
                + "\"client_ip\":\"198.51.100.10\","
                + "\"session_name\":\"session-never-retained\","
                + "\"session_description\":\"desc-never-retained\""
                + "}";

        ParseResult jsonResult = parser.parse(jsonPayload, SOURCE_ID, SCOPE_REF);
        assertTrue(jsonResult.isParsed());
        ParsedPolicyChangeEvent ev = jsonResult.event();
        assertEquals(Vendor.CHECK_POINT, ev.vendor());
        assertEquals(expectedClass, ev.eventClass());
        assertEquals(EventOutcome.FAILED, ev.eventOutcome());
        assertEquals(opNo, ev.operationNo());
        assertEquals("cp-domain-beta", ev.opaqueEmitterKey());
        assertNull(ev.opaqueTargetId());
        assertEquals("2026-11-26T14:20:00Z", ev.deviceEventTime());
        assertEquals(
                hasher.computeDedupeKey(SOURCE_ID, SCOPE_REF, expectedClass, "{11111111-2222-3333-4444-555555555555}"),
                ev.dedupeKey());

        // RFC 3164 KV fixture with space-separated "operation number" and "Device Name"
        String bsdFrame = "<134>Nov 26 14:05:12 FW-JULIET-06 CheckPoint: "
                + "operation number=\"" + opNo + "\"; Device Name=\"FW-JULIET-06\"; "
                + "host=\"FW-JULIET-06\"; dvc=\"FW-JULIET-06\"; "
                + "session_name=\"bsd-session-token\";";
        ParseResult bsdResult = parser.parse(bsdFrame, SOURCE_ID, SCOPE_REF);
        assertTrue(bsdResult.isParsed());
        assertEquals(expectedClass, bsdResult.event().eventClass());
        assertEquals(EventOutcome.UNKNOWN, bsdResult.event().eventOutcome());
        assertEquals("Nov 26 14:05:12", bsdResult.event().deviceEventTime());
        assertNull(bsdResult.event().opaqueEmitterKey());
        assertNull(bsdResult.event().opaqueTargetId());
        assertFalse(bsdResult.event().toString().contains("FW-JULIET-06"));
        assertFalse(bsdResult.event().toString().contains("bsd-session-token"));
    }

    @Test
    void parsesAllowlistedRelayHeartbeat() {
        CpPolicyChangeEventParser parser = new CpPolicyChangeEventParser(testHasher("hb"));
        String frame = "<134>1 2026-11-26T14:30:00Z FW-TANGO-04 overwatch-relay - HEARTBEAT "
                + "[overwatch@0 message_type=\"HEARTBEAT\" opaque_emitter_key=\"relay-cp-01\"]";

        ParseResult result = parser.parse(frame, SOURCE_ID, SCOPE_REF);
        assertTrue(result.isParsed());
        assertEquals(EventClass.HEARTBEAT, result.event().eventClass());
        assertEquals(EventOutcome.SUCCEEDED, result.event().eventOutcome());
        assertNull(result.event().operationNo());
        assertEquals("relay-cp-01", result.event().opaqueEmitterKey());
        assertNull(result.event().opaqueTargetId());
    }

    @Test
    void dropsTrafficAndNonAllowlistedAuditLogsImmediately() {
        CpPolicyChangeEventParser parser = new CpPolicyChangeEventParser(testHasher("filter"));

        // High-volume firewall traffic log
        String traffic = "<134>1 2026-11-26T14:05:12Z FW-TANGO-04 CheckPoint 4200 - "
                + "[fields@2620 action=\"Accept\" src=\"192.0.2.10\" dst=\"198.51.100.20\" "
                + "proto=\"6\" service=\"443\" product=\"VPN-1 & FireWall-1\"]";
        assertEquals(ParseOutcome.NOT_ALLOWLISTED, parser.parse(traffic, SOURCE_ID, SCOPE_REF).outcome());

        // Non-allowlisted audit operation numbers (including 70 / 17 / 12)
        for (int op : new int[]{1, 12, 17, 70, 390}) {
            String audit = "<134>1 2026-11-26T14:05:12Z FW-TANGO-04 CheckPoint 4200 - "
                    + "[fields@2620 operation_number=\"" + op + "\" audit_status=\"Success\"]";
            ParseResult r = parser.parse(audit, SOURCE_ID, SCOPE_REF);
            assertEquals(ParseOutcome.NOT_ALLOWLISTED, r.outcome(), "op " + op + " must be NOT_ALLOWLISTED");
            assertNull(r.event());
        }

        // Non-allowlisted JSON traffic log
        String jsonTraffic = "{\"action\":\"Drop\",\"src\":\"192.0.2.11\",\"dst\":\"203.0.113.5\"}";
        assertEquals(ParseOutcome.NOT_ALLOWLISTED, parser.parse(jsonTraffic, SOURCE_ID, SCOPE_REF).outcome());

        // Free-text HEARTBEAT inside an ignored field does not bypass allowlist
        String fakeHeartbeat = "{\"action\":\"Accept\",\"session_description\":\"HEARTBEAT mention\"}";
        assertEquals(ParseOutcome.NOT_ALLOWLISTED, parser.parse(fakeHeartbeat, SOURCE_ID, SCOPE_REF).outcome());
    }

    @Test
    void rejectsMalformedHeadersControlCharsAndTokenOverflowsAsUnparsable() {
        CpPolicyChangeEventParser parser = new CpPolicyChangeEventParser(testHasher("malformed"));

        // Malformed headers
        for (String bad : new String[]{
                "",
                "plain text with no syslog or json header",
                "<>1 2026-11-26T14:05:12Z FW-TANGO-04 app - - - operation_number=7",
                "<999>1 2026-11-26T14:05:12Z FW-TANGO-04 app - - - operation_number=7",
                "<134>1 NOT_A_TIMESTAMP FW-TANGO-04 app - - - operation_number=7",
                "<134>1 2026-11-26T14:05:12Z FW-TANGO-04 app - - [unclosed operation_number=\"7\"",
                "<134>BadMonth 99 99:99:99 FW-TANGO-04 operation_number=7",
                "{\"operation_number\":7, broken json"
        }) {
            ParseResult r = parser.parse(bad, SOURCE_ID, SCOPE_REF);
            assertEquals(ParseOutcome.UNPARSABLE, r.outcome(), "expected UNPARSABLE for: " + bad);
            assertNull(r.event());
        }

        // Control char inside opaque_emitter_key (escaped in JSON)
        String ctrlJson = "{\"operation_number\":7,\"opaque_emitter_key\":\"bad\\u0007emitter\"}";
        assertEquals(ParseOutcome.UNPARSABLE, parser.parse(ctrlJson, SOURCE_ID, SCOPE_REF).outcome());

        // Overlong opaque_emitter_key (> 128 chars)
        String longKey = "k".repeat(129);
        String overlongJson = "{\"operation_number\":7,\"opaque_emitter_key\":\"" + longKey + "\"}";
        assertEquals(ParseOutcome.UNPARSABLE, parser.parse(overlongJson, SOURCE_ID, SCOPE_REF).outcome());

        // Oversize frame (> 8192 bytes)
        String oversize = "{\"operation_number\":7,\"session_description\":\"" + "x".repeat(8200) + "\"}";
        assertEquals(ParseOutcome.OVERSIZE, parser.parse(oversize, SOURCE_ID, SCOPE_REF).outcome());
    }

    @Test
    void sessionNameIsHashedWithKeyedHmacAndLengthPrefixedAgainstCollisions() {
        PolicyChangeDedupeHasher hasherA = testHasher("key-a");
        PolicyChangeDedupeHasher hasherB = testHasher("key-b");
        CpPolicyChangeEventParser parserA = new CpPolicyChangeEventParser(hasherA);
        CpPolicyChangeEventParser parserB = new CpPolicyChangeEventParser(hasherB);

        String frame = "{\"operation_number\":7,\"audit_status\":\"Success\","
                + "\"time\":\"2026-11-26T14:05:12Z\",\"session_name\":\"admin_session_secret_token\"}";

        ParseResult resA1 = parserA.parse(frame, SOURCE_ID, SCOPE_REF);
        ParseResult resA2 = parserA.parse(frame, SOURCE_ID, SCOPE_REF);
        ParseResult resB = parserB.parse(frame, SOURCE_ID, SCOPE_REF);

        assertTrue(resA1.isParsed());
        assertEquals(resA1.event().dedupeKey(), resA2.event().dedupeKey());
        // Different keys produce different HMAC digests (proves keyed HMAC, not bare SHA-256).
        assertNotEquals(resA1.event().dedupeKey(), resB.event().dedupeKey());
        assertFalse(resA1.event().toString().contains("admin_session_secret_token"));

        // Boundary collision resistance in PolicyChangeDedupeHasher: ("ab", "c") != ("a", "bc")
        String k1 = hasherA.computeDedupeKey("ab", "c", EventClass.POLICY_INSTALLED, "tok");
        String k2 = hasherA.computeDedupeKey("a", "bc", EventClass.POLICY_INSTALLED, "tok");
        assertNotEquals(k1, k2);

        // Null vs empty string distinct
        String kNull = hasherA.computeDedupeKey("src", null, EventClass.POLICY_INSTALLED, "tok");
        String kEmpty = hasherA.computeDedupeKey("src", "", EventClass.POLICY_INSTALLED, "tok");
        assertNotEquals(kNull, kEmpty);

        // Blank/empty keys rejected fail-closed
        assertThrows(IllegalArgumentException.class, () -> PolicyChangeDedupeHasher.fromBase64Key(""));
        assertThrows(IllegalArgumentException.class, () -> PolicyChangeDedupeHasher.fromBase64Key(null));
    }

    @Test
    void hostnameOnlyFieldsNeverPopulateOpaqueTargetOrEmitter() {
        CpPolicyChangeEventParser parser = new CpPolicyChangeEventParser(testHasher("anti-hostname"));

        String jsonWithOnlyHostnameFields = "{"
                + "\"operation_number\":7,"
                + "\"audit_status\":\"Success\","
                + "\"Device Name\":\"FW-TANGO-04\","
                + "\"HOSTNAME\":\"FW-TANGO-04\","
                + "\"host\":\"FW-TANGO-04\","
                + "\"dvc\":\"FW-TANGO-04\","
                + "\"orig_host\":\"FW-TANGO-04\""
                + "}";

        ParseResult result = parser.parse(jsonWithOnlyHostnameFields, SOURCE_ID, SCOPE_REF);
        assertTrue(result.isParsed());
        ParsedPolicyChangeEvent ev = result.event();
        assertNotNull(ev);
        assertNull(ev.opaqueEmitterKey());
        assertNull(ev.opaqueTargetId());
        assertFalse(ev.toString().contains("FW-TANGO-04"));
    }

    private static final String HDR5424 = "<134>1 2026-11-26T14:05:12+03:00 FW-TANGO-04 CheckPoint 4200 - ";

    private CpPolicyChangeEventParser reviewParser() {
        return new CpPolicyChangeEventParser(testHasher("review-fix"));
    }

    @Test
    void multiplexedDomainsWithSameSessionGetDistinctDedupeKeys() {
        CpPolicyChangeEventParser parser = reviewParser();
        String a = HDR5424 + "[fields@2620 operation_number=\"40\" audit_status=\"Success\" session_name=\"s1\"]"
                + "[overwatch@0 opaque_emitter_key=\"cp-domain-alpha\"]";
        String b = a.replace("cp-domain-alpha", "cp-domain-bravo");
        ParseResult ra = parser.parse(a, SOURCE_ID);
        ParseResult rb = parser.parse(b, SOURCE_ID);
        assertTrue(ra.isParsed());
        assertTrue(rb.isParsed());
        assertNotEquals(ra.event().dedupeKey(), rb.event().dedupeKey());
    }

    @Test
    void malformedStructuredDataElementFailsClosed() {
        CpPolicyChangeEventParser parser = reviewParser();
        String frame = HDR5424 + "[bad@1 malformed][fields@2620 a=\"1\" operation_number=\"7\" audit_status=\"Success\"]";
        assertEquals(ParseOutcome.UNPARSABLE, parser.parse(frame, SOURCE_ID, SCOPE_REF).outcome());
        String frame2 = HDR5424 + "[bad@1 malformed][fields@2620 operation_number=\"7\"]";
        assertEquals(ParseOutcome.UNPARSABLE, parser.parse(frame2, SOURCE_ID, SCOPE_REF).outcome());
    }

    @Test
    void unclosedQuotedKvValueFailsClosed() {
        CpPolicyChangeEventParser parser = reviewParser();
        String frame = "<134>Nov 26 14:05:12 FW-JULIET-06 CheckPoint: operation_number=\"7\"; audit_status=\"Success";
        assertEquals(ParseOutcome.UNPARSABLE, parser.parse(frame, SOURCE_ID, SCOPE_REF).outcome());
    }

    @Test
    void jsonWithSyslogTagOrBomIsParsed() {
        CpPolicyChangeEventParser parser = reviewParser();
        String json = "{\"operation_number\":7,\"audit_status\":\"Success\"}";
        ParseResult tagged = parser.parse("<134>Nov 26 14:05:12 FW-JULIET-06 CheckPoint: " + json, SOURCE_ID, SCOPE_REF);
        assertTrue(tagged.isParsed());
        assertEquals(EventClass.POLICY_INSTALLED, tagged.event().eventClass());
        ParseResult bom = parser.parse(HDR5424 + "- \uFEFF" + json, SOURCE_ID, SCOPE_REF);
        assertTrue(bom.isParsed());
        assertEquals(EventClass.POLICY_INSTALLED, bom.event().eventClass());
    }

    @Test
    void heartbeatWithOperationNumberFailsClosed() {
        CpPolicyChangeEventParser parser = reviewParser();
        String allow = "{\"message_type\":\"HEARTBEAT\",\"operation_number\":7}";
        String other = "{\"message_type\":\"HEARTBEAT\",\"operation_number\":99}";
        assertEquals(ParseOutcome.UNPARSABLE, parser.parse(allow, SOURCE_ID, SCOPE_REF).outcome());
        assertEquals(ParseOutcome.UNPARSABLE, parser.parse(other, SOURCE_ID, SCOPE_REF).outcome());
    }
}
