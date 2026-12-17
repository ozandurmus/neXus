package com.securityexpert.nexus.ui2.worker.diagnostic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.ObjectMapper;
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
}
