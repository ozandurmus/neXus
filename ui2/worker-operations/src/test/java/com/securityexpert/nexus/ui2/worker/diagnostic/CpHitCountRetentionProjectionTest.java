package com.securityexpert.nexus.ui2.worker.diagnostic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.worker.diagnostic.CpHitCountRetentionProjection.MessageClass;
import com.securityexpert.nexus.ui2.worker.diagnostic.CpHitCountRetentionProjection.Outcome;
import com.securityexpert.nexus.ui2.worker.diagnostic.CpHitCountRetentionProjection.Retention;

/** The sanitized projection of the one retention measurement: synthetic JSON only, planted canaries never survive. */
class CpHitCountRetentionProjectionTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    /** Canary values planted in sibling sections and in the hit-count object; none may appear in the projection. */
    private static final List<String> CANARIES = List.of("CANARY-USER-01", "CANARY-VALUE-02", "FW-TANGO-04", "192.0.2.77",
            "198.51.100.9", "CANARY-DOMAIN-03", "CANARY-NAME-04", "CANARY-EXTRA-05");

    private static String reply(String hitCount) {
        return "{\"uid\": \"CANARY-VALUE-02\", \"name\": \"CANARY-NAME-04\", \"domain\": {\"name\": \"CANARY-DOMAIN-03\"},"
                + " \"firewall\": {\"x\": 1, \"y\": [{\"z\": \"FW-TANGO-04\"}]}, \"user-accounts\": {\"expiration-date\": \"192.0.2.77\"},"
                + " \"remote-access\": {\"a\": \"198.51.100.9\"}, \"advanced-conf\": {\"b\": \"CANARY-USER-01\"}"
                + (hitCount == null ? "" : ", \"hit-count\": " + hitCount) + "}";
    }

    private static Map<String, Object> project(String answer) {
        return CpHitCountRetentionProjection.project(answer, 0, 12);
    }

    private static void assertNoCanary(Map<String, Object> projection) throws Exception {
        String text = JSON.writeValueAsString(projection);
        for (String canary : CANARIES) assertFalse(text.contains(canary), "the projection holds no value: " + canary);
    }

    @Test
    void aRecognisedAnswerKeepsOnlyTheTwoEnumTokensAndFieldNames() throws Exception {
        Map<String, Object> p = project(reply("{\"enable-hit-count\": true, \"keep-hit-count-data-up-to\": \"6 months\"}"));
        assertEquals("OK", p.get("outcome"));
        assertEquals("MEASURED", p.get("status"));
        assertEquals(true, p.get("hasHitCountObject"));
        assertEquals("TRUE", p.get("enableHitCount"));
        assertEquals("SIX_MONTHS", p.get("retentionBucket"));
        assertEquals(List.of("enable-hit-count", "keep-hit-count-data-up-to"), p.get("hitCountFieldNames"));
        assertEquals(8, p.get("topLevelKeyCount"));
        assertEquals(12L, p.get("elapsedMs"));
        assertEquals("<4KiB", p.get("sizeBucket"));
        assertNoCanary(p);
    }

    @Test
    void siblingSecretShapedKeyNamesAreReportedAsABooleanOnly() throws Exception {
        String answer = "{\"remote-access\": {\"shared-secret\": \"CANARY-VALUE-02\"}, \"hit-count\": {\"enable-hit-count\": true,"
                + " \"keep-hit-count-data-up-to\": \"3 months\"}}";
        Map<String, Object> p = project(answer);
        assertEquals(true, p.get("sensitiveKeyNamePresentOutsideHitCount"));
        assertEquals("THREE_MONTHS", p.get("retentionBucket"));
        assertNoCanary(p);
        assertEquals(false, project(reply("{\"enable-hit-count\": true, \"keep-hit-count-data-up-to\": \"1 year\"}"))
                .get("sensitiveKeyNamePresentOutsideHitCount"));
    }

    @Test
    void theRetentionEnumMapsTheFourDocumentedLiteralsAndEverythingElseIsUnknown() {
        assertEquals(Retention.THREE_MONTHS, Retention.of("3 months"));
        assertEquals(Retention.THREE_MONTHS, Retention.of("3 Months"));
        assertEquals(Retention.SIX_MONTHS, Retention.of("6 MONTHS"));
        assertEquals(Retention.ONE_YEAR, Retention.of("1 year"));
        assertEquals(Retention.TWO_YEARS, Retention.of("2 Years"));
        for (String other : new String[] {null, "", " ", "3months", " 3 months", "3 months ", "4 months", "12 months", "1 years", "90",
                "forever", "3 months;drop"}) {
            assertEquals(Retention.UNKNOWN, Retention.of(other), String.valueOf(other));
        }
    }

    @Test
    void anUnrecognisedRetentionValueIsReportedAsLengthAndShapeOnly() throws Exception {
        Map<String, Object> p = project(reply("{\"enable-hit-count\": true, \"keep-hit-count-data-up-to\": \"CANARY-EXTRA-05 99\"}"));
        assertEquals("UNRECOGNISED_RETENTION_ENUM", p.get("outcome"));
        assertEquals("UNRECOGNISED", p.get("retentionBucket"));
        assertEquals(18, p.get("retentionLength"));
        assertEquals("LOLODSD", p.get("retentionShape"));
        assertNoCanary(p);
        Map<String, Object> number = project(reply("{\"enable-hit-count\": true, \"keep-hit-count-data-up-to\": 90}"));
        assertEquals("UNRECOGNISED", number.get("retentionBucket"));
        assertEquals("NON_STRING", number.get("retentionShape"));
    }

    @Test
    void aMissingRetentionFieldIsMissingNotGuessed() {
        Map<String, Object> p = project(reply("{\"enable-hit-count\": true}"));
        assertEquals("MISSING", p.get("retentionBucket"));
        assertEquals("UNRECOGNISED_RETENTION_ENUM", p.get("outcome"));
    }

    @Test
    void aDisabledHitCountIsACompleteMeasurement() {
        Map<String, Object> p = project(reply("{\"enable-hit-count\": false, \"keep-hit-count-data-up-to\": \"2 years\"}"));
        assertEquals("OK", p.get("outcome"));
        assertEquals("FALSE", p.get("enableHitCount"));
        assertEquals("TWO_YEARS", p.get("retentionBucket"));
        Map<String, Object> noRetention = project(reply("{\"enable-hit-count\": false}"));
        assertEquals("OK", noRetention.get("outcome"));
        assertEquals("MISSING", noRetention.get("retentionBucket"));
    }

    @Test
    void theEnableFlagIsNeverCoerced() {
        assertEquals("NON_BOOLEAN", project(reply("{\"enable-hit-count\": \"true\", \"keep-hit-count-data-up-to\": \"3 months\"}"))
                .get("enableHitCount"));
        assertEquals("NON_BOOLEAN", project(reply("{\"enable-hit-count\": 1, \"keep-hit-count-data-up-to\": \"3 months\"}"))
                .get("enableHitCount"));
        assertEquals("MISSING", project(reply("{\"keep-hit-count-data-up-to\": \"3 months\"}")).get("enableHitCount"));
    }

    @Test
    void aMissingHitCountSectionIsItsOwnOutcome() throws Exception {
        Map<String, Object> p = project(reply(null));
        assertEquals("MISSING_HIT_COUNT_SECTION", p.get("outcome"));
        assertEquals(false, p.get("hasHitCountObject"));
        assertEquals(List.of(), p.get("hitCountFieldNames"));
        assertNoCanary(p);
        assertEquals("MISSING_HIT_COUNT_SECTION", project(reply("\"CANARY-EXTRA-05\"")).get("outcome"), "hit-count is not an object");
    }

    @Test
    void otherFieldsInsideHitCountAreReportedByNameOnlyAndUnsafeNamesAreWithheld() throws Exception {
        Map<String, Object> p = project(reply("{\"enable-hit-count\": true, \"keep-hit-count-data-up-to\": \"3 months\","
                + " \"extra-flag\": \"CANARY-EXTRA-05\", \"api-token\": \"CANARY-VALUE-02\", \"Odd Name 9\": 1}"));
        assertEquals(List.of("enable-hit-count", "extra-flag", "keep-hit-count-data-up-to"), p.get("hitCountFieldNames"));
        assertEquals(2, p.get("hitCountFieldNamesOmitted"));
        assertEquals(true, p.get("sensitiveKeyNamePresentInHitCount"));
        assertNoCanary(p);
    }

    @Test
    void failuresAreClosedOutcomesWithoutDeviceText() throws Exception {
        assertEquals(Outcome.UNSUPPORTED_COMMAND.name(), CpHitCountRetentionProjection
                .project("{\"code\": \"generic_err_command_not_found\", \"message\": \"CANARY-VALUE-02\"}", 1, 5).get("outcome"));
        assertEquals(Outcome.UNSUPPORTED_COMMAND.name(),
                CpHitCountRetentionProjection.project("Unrecognized command: show-global-properties CANARY-VALUE-02", 1, 5).get("outcome"));
        Map<String, Object> refused = CpHitCountRetentionProjection
                .project("{\"code\": \"err_login_failed\", \"message\": \"Authentication to server failed. CANARY-USER-01\"}", 1, 5);
        assertEquals(Outcome.REFUSED.name(), refused.get("outcome"));
        assertEquals("UNKNOWN", refused.get("status"));
        assertNoCanary(refused);
        assertEquals(Outcome.VENDOR_ERROR.name(), CpHitCountRetentionProjection
                .project("{\"code\": \"err_internal\", \"message\": \"TimeRange CANARY-VALUE-02\"}", 1, 5).get("outcome"));
        Map<String, Object> notJson = CpHitCountRetentionProjection.project("<html>CANARY-VALUE-02</html>", 0, 5);
        assertEquals(Outcome.VENDOR_ERROR.name(), notJson.get("outcome"));
        assertNoCanary(notJson);
        assertEquals(Outcome.VENDOR_ERROR.name(), CpHitCountRetentionProjection.project("", 0, 5).get("outcome"));
        assertEquals(Outcome.VENDOR_ERROR.name(), CpHitCountRetentionProjection.project("[1, 2]", 0, 5).get("outcome"));
        assertEquals(Outcome.VENDOR_ERROR.name(), CpHitCountRetentionProjection
                .project(reply("{\"enable-hit-count\": true, \"keep-hit-count-data-up-to\": \"3 months\"}"), 3, 5).get("outcome"),
                "a non-zero exit status is never a measurement");
        assertEquals("TIMEOUT", CpHitCountRetentionProjection.failed(Outcome.TIMEOUT, 30000, 0).get("outcome"));
        assertEquals("TRANSPORT_ERROR", CpHitCountRetentionProjection.failed(Outcome.TRANSPORT_ERROR, 3, 0).get("outcome"));
    }

    @Test
    void theSizeBucketsAreTheProposalOnes() {
        assertEquals("<4KiB", CpHitCountRetentionProjection.sizeBucket(4095));
        assertEquals("<64KiB", CpHitCountRetentionProjection.sizeBucket(4096));
        assertEquals("<256KiB", CpHitCountRetentionProjection.sizeBucket(65536));
        assertEquals(">=256KiB", CpHitCountRetentionProjection.sizeBucket(262144));
    }

    @Test
    void theProjectionPassesTheStoredSummaryChecks() throws Exception {
        for (String answer : new String[] {reply("{\"enable-hit-count\": true, \"keep-hit-count-data-up-to\": \"1 year\"}"), reply(null), "x"}) {
            Map<String, Object> p = project(answer);
            assertTrue(List.of("MEASURED", "UNKNOWN").contains(p.get("status")));
            for (String key : List.of("entry", "logs", "lines", "messages", "opaque", "raw")) assertFalse(p.containsKey(key), key);
        }
    }

    // ---- PO 2026-12-18: the masked failure shape and the hit-count key tree ----

    @SuppressWarnings("unchecked")
    private static Map<String, Object> shape(Map<String, Object> projection) {
        return (Map<String, Object>) projection.get("failureShape");
    }

    private static Map<String, Object> error(String code, String message, int exit) {
        return CpHitCountRetentionProjection.project("{\"code\": " + code + ", \"message\": " + message + "}", exit, 7);
    }

    @Test
    void everyMessageClassIsAClosedTokenAndTheTextIsNeverKept() throws Exception {
        Map<String, MessageClass> cases = new java.util.LinkedHashMap<>();
        cases.put("Domain CANARY-DOMAIN-03 was not found", MessageClass.DOMAIN);
        cases.put("Login to CANARY-NAME-04 failed", MessageClass.LOGIN);
        cases.put("Authentication to server failed. CANARY-USER-01", MessageClass.LOGIN);
        cases.put("Permission denied for CANARY-USER-01", MessageClass.PERMISSION);
        cases.put("Invalid parameter CANARY-VALUE-02", MessageClass.SYNTAX);
        cases.put("Object is locked by CANARY-USER-01", MessageClass.LOCKED);
        cases.put("Object CANARY-VALUE-02 does not exist", MessageClass.NOT_FOUND);
        cases.put("Operation timed out on 192.0.2.77", MessageClass.TIMEOUT);
        cases.put("Something CANARY-EXTRA-05 happened on 198.51.100.9", MessageClass.OTHER);
        for (Map.Entry<String, MessageClass> c : cases.entrySet()) {
            Map<String, Object> p = error("\"generic_error\"", JSON.writeValueAsString(c.getKey()), 1);
            assertEquals("UNKNOWN", p.get("status"), c.getKey());
            Map<String, Object> s = shape(p);
            assertEquals(c.getValue().name(), s.get("messageClass"), c.getKey());
            assertEquals(true, s.get("messagePresent"));
            assertEquals("<64", s.get("messageLengthBucket"));
            assertEquals("generic_error", s.get("code"));
            assertNoCanary(p);
            assertFalse(JSON.writeValueAsString(p).contains(c.getKey()), "the message text never survives: " + c.getKey());
        }
        assertEquals(MessageClass.OTHER, MessageClass.of(null));
        assertEquals(MessageClass.OTHER, MessageClass.of("blocking rule"), "'blocking' is not LOCKED");
    }

    @Test
    void theCodeIsKeptOnlyInTheSafeTokenForm() {
        assertEquals("err_login_failed", shape(error("\"err_login_failed\"", "\"x\"", 1)).get("code"));
        assertEquals("OTHER", shape(error("\"Err_Login\"", "\"x\"", 1)).get("code"), "upper case is not the safe form");
        assertEquals("OTHER", shape(error("\"CANARY-VALUE-02\"", "\"x\"", 1)).get("code"));
        assertEquals("OTHER", shape(error("\"" + "a".repeat(65) + "\"", "\"x\"", 1)).get("code"));
        assertEquals("OTHER", shape(error("\"\"", "\"x\"", 1)).get("code"));
        assertEquals("OTHER", shape(error("404", "\"x\"", 1)).get("code"), "a non-string code is not kept");
        Map<String, Object> noCode = shape(CpHitCountRetentionProjection.project("{\"message\": \"CANARY-VALUE-02\"}", 1, 7));
        assertEquals("MISSING", noCode.get("code"));
        Map<String, Object> noMessage = shape(CpHitCountRetentionProjection.project("{\"code\": \"generic_error\"}", 1, 7));
        assertEquals(false, noMessage.get("messagePresent"));
        assertFalse(noMessage.containsKey("messageClass"));
        Map<String, Object> objectMessage = shape(error("\"generic_error\"", "{\"text\": \"CANARY-VALUE-02\"}", 1));
        assertEquals("OTHER", objectMessage.get("messageClass"));
        assertEquals("OBJECT", objectMessage.get("messageType"));
    }

    @Test
    void theMessageLengthIsABucket() {
        assertEquals("<64", shape(error("\"e\"", "\"" + "m".repeat(63) + "\"", 1)).get("messageLengthBucket"));
        assertEquals("<256", shape(error("\"e\"", "\"" + "m".repeat(64) + "\"", 1)).get("messageLengthBucket"));
        assertEquals("<1024", shape(error("\"e\"", "\"" + "m".repeat(256) + "\"", 1)).get("messageLengthBucket"));
        assertEquals(">=1024", shape(error("\"e\"", "\"" + "m".repeat(1024) + "\"", 1)).get("messageLengthBucket"));
        assertEquals("0", shape(error("\"e\"", "\"\"", 1)).get("messageLengthBucket"));
    }

    @Test
    void topLevelKeyNamesAreSortedAndUnsafeNamesAreCountedOnly() throws Exception {
        Map<String, Object> p = CpHitCountRetentionProjection.project("{\"message\": \"x\", \"code\": \"generic_error\","
                + " \"session-token\": \"CANARY-VALUE-02\", \"Odd Name\": 1, \"CANARY-NAME-04\": 2, \"errors\": []}", 1, 7);
        Map<String, Object> s = shape(p);
        assertEquals(List.of("code", "errors", "message"), s.get("topLevelKeys"));
        assertEquals(3, s.get("topLevelKeysOmitted"));
        assertNoCanary(p);
    }

    @Test
    void theErrorListsAreCountedAndClassifiedWithoutText() throws Exception {
        Map<String, Object> p = CpHitCountRetentionProjection.project("{\"code\": \"generic_err_invalid_parameter\", \"message\": \"x\","
                + " \"errors\": [{\"code\": \"err_domain\", \"message\": \"Domain CANARY-DOMAIN-03 is unknown\"}, \"CANARY-VALUE-02\"],"
                + " \"warnings\": [{\"message\": \"Login session CANARY-USER-01\"}]}", 1, 7);
        @SuppressWarnings("unchecked")
        Map<String, Map<String, Object>> lists = (Map<String, Map<String, Object>>) shape(p).get("errorLists");
        assertEquals(2, lists.get("errors").get("count"));
        assertEquals(List.of(Map.of("code", "err_domain", "messagePresent", true, "messageClass", "DOMAIN", "messageLengthBucket", "<64"),
                Map.of("entryType", "STRING")), lists.get("errors").get("entries"));
        assertEquals(1, lists.get("warnings").get("count"));
        assertFalse(lists.containsKey("blocking-errors"));
        assertNoCanary(p);
    }

    @Test
    void theAnswerFormSaysWhetherTheAnswerWasJsonAtAll() throws Exception {
        assertEquals("EMPTY", shape(CpHitCountRetentionProjection.project("", 1, 1)).get("answerForm"));
        assertEquals("EMPTY", shape(CpHitCountRetentionProjection.project(null, 1, 1)).get("answerForm"));
        assertEquals("JSON_OBJECT", shape(error("\"e\"", "\"x\"", 1)).get("answerForm"));
        assertEquals("JSON_ARRAY", shape(CpHitCountRetentionProjection.project("[1, 2]", 0, 1)).get("answerForm"));
        assertEquals("JSON_SCALAR", shape(CpHitCountRetentionProjection.project("\"CANARY-VALUE-02\"", 0, 1)).get("answerForm"));
        Map<String, Object> text = CpHitCountRetentionProjection.project("mgmt_cli: invalid option CANARY-VALUE-02\nusage: ...", 2, 1);
        assertEquals("NOT_JSON", shape(text).get("answerForm"));
        assertEquals("SYNTAX", shape(text).get("textClass"));
        assertEquals("<64", shape(text).get("textLengthBucket"));
        assertEquals("2-5", shape(text).get("lineCountBucket"));
        assertFalse(shape(text).containsKey("topLevelKeys"));
        assertNoCanary(text);
        Map<String, Object> leading = CpHitCountRetentionProjection.project("Warning: login banner CANARY-USER-01\n"
                + "{\"code\": \"err_login_failed\", \"message\": \"Authentication to server failed. CANARY-NAME-04\"}", 1, 1);
        Map<String, Object> s = shape(leading);
        assertEquals("TEXT_THEN_JSON_OBJECT", s.get("answerForm"));
        assertEquals("LOGIN", s.get("textClass"));
        assertEquals("err_login_failed", s.get("code"));
        assertEquals("LOGIN", s.get("messageClass"));
        assertEquals(List.of("code", "message"), s.get("topLevelKeys"));
        assertNoCanary(leading);
        Map<String, Object> trailing = CpHitCountRetentionProjection.project("{\"code\": \"generic_error\", \"message\": \"x\"}\n"
                + "Session expired at 198.51.100.9", 1, 1);
        assertEquals("JSON_OBJECT_THEN_TEXT", shape(trailing).get("answerForm"));
        assertEquals("OTHER", shape(trailing).get("textClass"));
        assertNoCanary(trailing);
        Map<String, Object> notRead = CpHitCountRetentionProjection.failed(Outcome.TIMEOUT, 30000, 0);
        assertEquals("NOT_READ", shape(notRead).get("answerForm"));
        assertEquals("NO_EXIT_STATUS", shape(notRead).get("exitStatusClass"));
        assertEquals("NOT_READ", shape(CpHitCountRetentionProjection.failed(Outcome.TRANSPORT_ERROR, 3, 0)).get("answerForm"));
    }

    @Test
    void theExitStatusIsAClass() {
        assertEquals("ZERO", CpHitCountRetentionProjection.exitStatusClass(0));
        assertEquals("ONE", CpHitCountRetentionProjection.exitStatusClass(1));
        assertEquals("OTHER_NONZERO", CpHitCountRetentionProjection.exitStatusClass(2));
        assertEquals("OTHER_NONZERO", CpHitCountRetentionProjection.exitStatusClass(127));
        assertEquals("SIGNAL", CpHitCountRetentionProjection.exitStatusClass(130));
        assertEquals("OUT_OF_RANGE", CpHitCountRetentionProjection.exitStatusClass(-1));
        assertEquals("OUT_OF_RANGE", CpHitCountRetentionProjection.exitStatusClass(256));
        assertEquals("ONE", shape(error("\"e\"", "\"x\"", 1)).get("exitStatusClass"));
        Map<String, Object> zeroExitError = error("\"generic_error\"", "\"CANARY-VALUE-02\"", 0);
        assertEquals("VENDOR_ERROR", zeroExitError.get("outcome"), "an error-shaped reply with exit 0 is still a failure");
        assertEquals("ZERO", shape(zeroExitError).get("exitStatusClass"));
    }

    @Test
    void theLiveFirstAttemptShapeGetsAFailureShape() throws Exception {
        // Synthetic stand-in for the 2026-12-17 answer (VENDOR_ERROR, <4KiB): an error-shaped object.
        Map<String, Object> p = CpHitCountRetentionProjection.project(
                "{\"code\": \"generic_err_object_not_found\", \"message\": \"Requested object [CANARY-VALUE-02] not found\"}", 1, 168);
        assertEquals("UNKNOWN", p.get("status"));
        assertEquals("<4KiB", p.get("sizeBucket"));
        Map<String, Object> s = shape(p);
        assertEquals("generic_err_object_not_found", s.get("code"));
        assertEquals("NOT_FOUND", s.get("messageClass"));
        assertNoCanary(p);
    }

    @Test
    void anOkAnswerKeepsTheHitCountKeyTreeAndNoFailureShape() throws Exception {
        Map<String, Object> p = project(reply("{\"enable-hit-count\": true, \"keep-hit-count-data-up-to\": \"6 months\","
                + " \"extra\": {\"inner\": \"CANARY-EXTRA-05\", \"list\": [\"CANARY-VALUE-02\"], \"api-token\": \"CANARY-VALUE-02\","
                + " \"deep\": {\"d3\": {\"d4\": {\"d5\": 1}}}}, \"n\": null, \"num\": 3}"));
        assertEquals("OK", p.get("outcome"));
        assertFalse(p.containsKey("failureShape"));
        @SuppressWarnings("unchecked")
        Map<String, Object> tree = (Map<String, Object>) p.get("hitCountTree");
        assertEquals(List.of("enable-hit-count:BOOLEAN", "extra.deep.d3.d4:OBJECT", "extra.deep.d3:OBJECT", "extra.deep:OBJECT",
                "extra.inner:STRING", "extra.list:ARRAY", "extra:OBJECT", "keep-hit-count-data-up-to:STRING", "n:NULL", "num:NUMBER"),
                tree.get("paths"));
        assertEquals(1, tree.get("omitted"));
        assertNoCanary(p);
    }

    @Test
    void everyNonOkMeasuredOutcomeCarriesAFailureShape() throws Exception {
        Map<String, Object> missing = project(reply(null));
        assertEquals("MISSING_HIT_COUNT_SECTION", missing.get("outcome"));
        assertEquals("JSON_OBJECT", shape(missing).get("answerForm"));
        assertEquals(List.of("advanced-conf", "domain", "firewall", "name", "remote-access", "uid", "user-accounts"),
                shape(missing).get("topLevelKeys"));
        assertEquals("MISSING", shape(missing).get("code"));
        assertNoCanary(missing);
        Map<String, Object> unrecognised = project(reply("{\"enable-hit-count\": true, \"keep-hit-count-data-up-to\": \"CANARY-EXTRA-05\"}"));
        assertEquals("UNRECOGNISED_RETENTION_ENUM", unrecognised.get("outcome"));
        assertTrue(unrecognised.containsKey("failureShape"));
        assertTrue(unrecognised.containsKey("hitCountTree"));
        assertNoCanary(unrecognised);
        Map<String, Object> nonZero = CpHitCountRetentionProjection
                .project(reply("{\"enable-hit-count\": true, \"keep-hit-count-data-up-to\": \"3 months\"}"), 3, 5);
        assertEquals("OTHER_NONZERO", shape(nonZero).get("exitStatusClass"));
        assertTrue(nonZero.containsKey("hitCountTree"));
        assertNoCanary(nonZero);
    }

    @Test
    void theFailureShapeNeverAddsAForbiddenSummaryKey() {
        for (Map<String, Object> p : List.of(error("\"e\"", "\"x\"", 1), CpHitCountRetentionProjection.project("x", 1, 1),
                CpHitCountRetentionProjection.failed(Outcome.TIMEOUT, 1, 0))) {
            for (String key : List.of("entry", "logs", "lines", "messages", "opaque", "raw")) assertFalse(p.containsKey(key), key);
        }
    }
}
