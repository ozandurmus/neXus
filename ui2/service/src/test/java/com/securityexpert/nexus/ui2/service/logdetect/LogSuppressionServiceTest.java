package com.securityexpert.nexus.ui2.service.logdetect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.CoverageRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogSuppressionRepository.SuppressionRow;

/**
 * Suppression of a finding rule on chosen devices (design section 7.3): the bounds of a suppression, the closed refusals, and
 * the reading of findings under it. The reading derives the state from the suppression row at read time (decision at read
 * time, the {@code atReadTime} tests): an expired or revoked suppression stops holding a finding at the next read, with no job.
 */
class LogSuppressionServiceTest {
    private static final Instant T0 = Instant.parse("2026-11-29T12:00:00Z");
    private static final LocalDate DAY = LocalDate.of(2026, 11, 29);
    private final MutableClock clock = new MutableClock(T0);
    private final InMemoryLogDetectionRepository repo = new InMemoryLogDetectionRepository();
    private final InMemoryLogSuppressionRepository store = new InMemoryLogSuppressionRepository();
    private final LogSuppressionService service = new LogSuppressionService(store, clock);
    private final LogFindingReadService reads = new LogFindingReadService(repo, clock, store);

    LogSuppressionServiceTest() {
        store.now = clock::instant;
        store.findings = repo.findings::values;
        repo.suppressions = store;
    }

    /** A clock the test moves. */
    private static final class MutableClock extends java.time.Clock {
        private Instant now;

        MutableClock(Instant now) {
            this.now = now;
        }

        void advance(Duration d) {
            now = now.plus(d);
        }

        @Override
        public ZoneId getZone() {
            return java.time.ZoneOffset.UTC;
        }

        @Override
        public java.time.Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }

    private static Map<String, Object> body(String ruleKey, List<String> devices, Object days, String reason) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("rule_key", ruleKey);
        m.put("device_ids", devices);
        m.put("days", days);
        m.put("reason", reason);
        return m;
    }

    private static String code(LogFindingReadService.Answer a) {
        return a.isOk() ? "OK" : a.refusal().code();
    }

    private FindingRow put(String idChar, String device, String marker, double weight, String severity) {
        FindingRow f = LogSuppressionRulesTest.layerA(device, marker, weight);
        f = new FindingRow(idChar.repeat(32), f.deviceId(), f.sourceKey(), f.ruleId(), f.ruleVersion(), f.kind(), marker, "", DAY, f.windowStart(),
                f.windowEnd(), severity, f.severityRule(), weight, f.provenance(), 5, 2, 1, 0, 0, 0, 0, false, false, List.of(),
                f.incidentGroup(), f.coverageState(), List.of(), f.maskingRuleSet(), f.markerListVersion(), f.configVersion(), "OPEN", null, null,
                T0, T0);
        repo.findings.put(f.findingId(), f);
        return f;
    }

    private void windows(String device) {
        repo.coverage.put(device, new CoverageRow(device, "cp_messages", "job-" + device, DAY, "EVALUATED", "R", 30));
    }

    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> list(String state) {
        return (List<Map<String, Object>>) reads.findings(null, null, state, 7, 100).body().get("findings");
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> chipOf(String device) {
        for (Map<String, Object> c : (List<Map<String, Object>>) reads.chips().body().get("chips")) {
            if (device.equals(c.get("device_id"))) return c;
        }
        throw new AssertionError("no chip for " + device);
    }

    private String create(String key, List<String> devices, int days) {
        var a = service.create("actor-synthetic", body(key, devices, days, "known noise, reviewed"));
        assertTrue(a.isOk(), code(a));
        @SuppressWarnings("unchecked")
        var s = (Map<String, Object>) a.body().get("suppression");
        return (String) s.get("suppression_id");
    }

    // ------------------------------------------------------------ the record and its bounds

    @Test
    void createsAMarkerSuppressionWithActorReasonAndExpiryOfTheGivenDays() {
        var a = service.create("actor-synthetic", body("hw.edac.ce", List.of("FW-TANGO-04", "FW-JULIET-06"), 30, "  known noise  "));
        assertTrue(a.isOk());
        @SuppressWarnings("unchecked")
        var s = (Map<String, Object>) a.body().get("suppression");
        assertEquals("MARKER", s.get("rule_kind"));
        assertEquals("hw.edac.ce", s.get("rule_key"));
        assertEquals(List.of("FW-TANGO-04", "FW-JULIET-06"), s.get("device_ids"));
        assertEquals("known noise", s.get("reason"), "stripped");
        assertEquals("ACTIVE", s.get("state"));
        assertEquals(T0.toString(), s.get("created_at"));
        assertEquals(T0.plus(Duration.ofDays(30)).toString(), s.get("expires_at"));
        assertEquals(List.of("actor-synthetic|SUPPRESS|" + s.get("suppression_id")), store.audit);
    }

    @Test
    void aTemplateIdMakesATemplateSuppression() {
        var a = service.create("actor-synthetic", body(LogSuppressionRulesTest.TEMPLATE, List.of("FW-TANGO-04"), 1, "noise"));
        assertTrue(a.isOk());
        @SuppressWarnings("unchecked")
        var s = (Map<String, Object>) a.body().get("suppression");
        assertEquals("TEMPLATE", s.get("rule_kind"));
    }

    @Test
    void theExpiryIsAtMostNinetyDaysAndAtLeastOneWholeDay() {
        assertEquals("OK", code(service.create("a", body("hw.edac.ce", List.of("FW-TANGO-04"), 90, "r"))));
        assertEquals("OK", code(service.create("a", body("hw.edac.ce", List.of("FW-TANGO-04"), 1, "r"))));
        assertEquals("SUPPRESSION_DAYS_INVALID", code(service.create("a", body("hw.edac.ce", List.of("FW-TANGO-04"), 91, "r"))));
        assertEquals("SUPPRESSION_DAYS_INVALID", code(service.create("a", body("hw.edac.ce", List.of("FW-TANGO-04"), 0, "r"))));
        assertEquals("SUPPRESSION_DAYS_INVALID", code(service.create("a", body("hw.edac.ce", List.of("FW-TANGO-04"), -3, "r"))));
        assertEquals("SUPPRESSION_DAYS_INVALID", code(service.create("a", body("hw.edac.ce", List.of("FW-TANGO-04"), 1.5, "r"))));
        assertEquals("SUPPRESSION_DAYS_INVALID", code(service.create("a", body("hw.edac.ce", List.of("FW-TANGO-04"), "30", "r"))));
        assertEquals("SUPPRESSION_DAYS_INVALID", code(service.create("a", body("hw.edac.ce", List.of("FW-TANGO-04"), null, "r"))), "the expiry is required");
    }

    @Test
    void aDeviceListHoldsOneToTwentyDevices() {
        List<String> twenty = new ArrayList<>();
        for (int i = 0; i < 20; i++) twenty.add("FW-TANGO-" + i);
        assertEquals("OK", code(service.create("a", body("hw.edac.ce", twenty, 5, "r"))));
        List<String> twentyOne = new ArrayList<>(twenty);
        twentyOne.add("FW-TANGO-20");
        assertEquals("SUPPRESSION_DEVICES_TOO_MANY", code(service.create("a", body("hw.edac.ce", twentyOne, 5, "r"))));
        assertEquals("SUPPRESSION_DEVICES_INVALID", code(service.create("a", body("hw.edac.ce", List.of(), 5, "r"))));
        assertEquals("SUPPRESSION_DEVICES_INVALID", code(service.create("a", body("hw.edac.ce", null, 5, "r"))));
        assertEquals("SUPPRESSION_DEVICES_INVALID", code(service.create("a", body("hw.edac.ce", List.of("bad id with spaces"), 5, "r"))));
        assertEquals("OK", code(service.create("a", body("hw.edac.ce", List.of("FW-TANGO-04", "FW-TANGO-04"), 5, "r"))), "a repeated id is one device");
        assertEquals(List.of("FW-TANGO-04"), store.rows.get(store.rows.size() - 1).deviceIds());
    }

    @Test
    void aReasonOfOneToFiveHundredCharactersIsRequired() {
        assertEquals("OK", code(service.create("a", body("hw.edac.ce", List.of("FW-TANGO-04"), 5, "x".repeat(500)))));
        assertEquals("SUPPRESSION_REASON_INVALID", code(service.create("a", body("hw.edac.ce", List.of("FW-TANGO-04"), 5, "x".repeat(501)))));
        assertEquals("SUPPRESSION_REASON_INVALID", code(service.create("a", body("hw.edac.ce", List.of("FW-TANGO-04"), 5, "   "))));
        assertEquals("SUPPRESSION_REASON_INVALID", code(service.create("a", body("hw.edac.ce", List.of("FW-TANGO-04"), 5, null))));
    }

    @Test
    void aMarkerWithSeverityWeightOneIsRefusedWithAClosedCode() {
        var a = service.create("a", body("hw.edac.ue", List.of("FW-TANGO-04"), 5, "r"));
        assertEquals("MARKER_NOT_SUPPRESSIBLE", code(a));
        assertEquals(409, a.refusal().status());
        assertFalse(a.refusal().message().contains("hw.edac.ue"), "no echo of the input");
        assertEquals("MARKER_NOT_SUPPRESSIBLE", code(service.create("a", body("kern.panic", List.of("FW-TANGO-04"), 5, "r"))));
        assertTrue(store.rows.isEmpty());
    }

    @Test
    void anUnknownScopeIsRefusedAndDevicesStaysTheDefault() {
        var withScope = body("hw.edac.ce", List.of("FW-TANGO-04"), 5, "r");
        withScope.put("scope", "GALAXY");
        var a = service.create("a", withScope);
        assertEquals("SCOPE_NOT_SUPPORTED", code(a));
        assertEquals(400, a.refusal().status());
        withScope.put("scope", "DEVICES");
        assertEquals("OK", code(service.create("a", withScope)));
        var unknown = body("hw.edac.ce", List.of("FW-TANGO-04"), 5, "r");
        unknown.put("cohort", true);
        assertEquals("SUPPRESSION_INVALID", code(service.create("a", unknown)), "a field that is no part of a suppression");
        var mixed = body("hw.edac.ce", List.of("FW-TANGO-04"), 5, "r");
        mixed.put("vendor", "check_point");
        assertEquals("SUPPRESSION_INVALID", code(service.create("a", mixed)), "cohort words belong to the cohort scope only");
    }

    private Map<String, Object> cohortBody(String key, String vendor, String source, int days) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("rule_key", key);
        m.put("scope", "COHORT");
        m.put("vendor", vendor);
        m.put("source_key", source);
        m.put("days", days);
        m.put("reason", "known noise on the whole vendor");
        return m;
    }

    @Test
    void aCohortSuppressionIsCreatedWithTheVendorAndSourceWordsAndNoDevices() {
        store.cohortSizes.put("check_point|cp_messages", 3);
        var a = service.create("actor-synthetic", cohortBody("hw.edac.ce", "check_point", "cp_messages", 30));
        assertTrue(a.isOk(), code(a));
        @SuppressWarnings("unchecked")
        var s = (Map<String, Object>) a.body().get("suppression");
        assertEquals("COHORT", s.get("scope"));
        assertEquals(List.of(), s.get("device_ids"));
        assertEquals("check_point", s.get("cohort_vendor"));
        assertEquals("cp_messages", s.get("cohort_source_key"));
        assertEquals("Cohort: Check Point, source cp messages", s.get("cohort_label"));
        assertEquals("ACTIVE", s.get("state"));
        assertEquals(T0.plus(Duration.ofDays(30)).toString(), s.get("expires_at"));
        assertEquals(List.of("actor-synthetic|SUPPRESS|" + s.get("suppression_id")), store.audit);
        var list = service.list(false);
        @SuppressWarnings("unchecked")
        var rows = (List<Map<String, Object>>) list.body().get("suppressions");
        assertEquals("COHORT", rows.get(0).get("scope"));
        assertFalse(rows.get(0).toString().contains("FW-"), "a cohort row names no device");
    }

    @Test
    void aCohortSuppressionKeepsTheRuleReasonAndExpiryRules() {
        store.cohortSizes.put("check_point|cp_messages", 3);
        assertEquals("MARKER_NOT_SUPPRESSIBLE", code(service.create("a", cohortBody("hw.edac.ue", "check_point", "cp_messages", 5))),
                "an S = 1.0 marker cannot be suppressed for the cohort either");
        assertEquals("SUPPRESSION_DAYS_INVALID", code(service.create("a", cohortBody("hw.edac.ce", "check_point", "cp_messages", 91))));
        assertEquals("SUPPRESSION_DAYS_INVALID", code(service.create("a", cohortBody("hw.edac.ce", "check_point", "cp_messages", 0))));
        var noReason = cohortBody("hw.edac.ce", "check_point", "cp_messages", 5);
        noReason.put("reason", "  ");
        assertEquals("SUPPRESSION_REASON_INVALID", code(service.create("a", noReason)));
        assertEquals("SUPPRESSION_RULE_KEY_INVALID", code(service.create("a", cohortBody("Bad Key", "check_point", "cp_messages", 5))));
        assertTrue(store.rows.isEmpty());
    }

    @Test
    void anInvalidOrEmptyCohortIsRefusedWithoutEchoingTheInput() {
        store.cohortSizes.put("check_point|cp_messages", 3);
        for (String[] bad : new String[][] {{"Check Point", "cp_messages"}, {"check_point", "cp messages"}, {"x", "cp_messages"},
                {"check_point", "9bad"}, {"check_point; drop", "cp_messages"}}) {
            var a = service.create("a", cohortBody("hw.edac.ce", bad[0], bad[1], 5));
            assertEquals("SUPPRESSION_COHORT_INVALID", code(a), String.join("|", bad));
            assertFalse(a.refusal().message().contains("drop"));
        }
        var missing = cohortBody("hw.edac.ce", "check_point", "cp_messages", 5);
        missing.remove("source_key");
        assertEquals("SUPPRESSION_COHORT_INVALID", code(service.create("a", missing)));
        var a = service.create("a", cohortBody("hw.edac.ce", "palo_alto", "cp_messages", 5));
        assertEquals("SUPPRESSION_COHORT_EMPTY", code(a), "no stored device of that vendor has coverage of that source");
        assertEquals(409, a.refusal().status());
        var withDevices = cohortBody("hw.edac.ce", "check_point", "cp_messages", 5);
        withDevices.put("device_ids", List.of("FW-TANGO-04"));
        assertEquals("SUPPRESSION_INVALID", code(service.create("a", withDevices)));
        assertTrue(store.rows.isEmpty());
    }

    @Test
    void aCohortSuppressionHoldsSameVendorSameSourceFindingsAndOnlyThose() {
        store.vendors.put("FW-TANGO-04", "check_point");
        store.vendors.put("FW-JULIET-06", "check_point");
        store.vendors.put("FW-BRAVO-02", "palo_alto");
        store.cohortSizes.put("check_point|cp_messages", 2);
        FindingRow same = put("1", "FW-TANGO-04", "hw.edac.ce", 0.8, "ATTENTION");
        FindingRow joinedLater = put("2", "FW-JULIET-06", "hw.edac.ce", 0.8, "ATTENTION");
        FindingRow otherVendor = put("3", "FW-BRAVO-02", "hw.edac.ce", 0.8, "ATTENTION");
        FindingRow unknownVendor = put("4", "FW-ECHO-09", "hw.edac.ce", 0.8, "ATTENTION");
        FindingRow otherMarker = put("5", "FW-TANGO-04", "hw.mce", 0.8, "ATTENTION");
        assertEquals("OK", code(service.create("a", cohortBody("hw.edac.ce", "check_point", "cp_messages", 14))));
        assertTrue(store.holds(same));
        assertTrue(store.holds(joinedLater));
        assertFalse(store.holds(otherVendor), "another vendor");
        assertFalse(store.holds(unknownVendor), "a device with no stored vendor stays visible (fail closed)");
        assertFalse(store.holds(otherMarker), "another rule");
        var sameState = list("SUPPRESSED").stream().map(m -> m.get("finding_id")).toList();
        assertEquals(java.util.Set.of(same.findingId(), joinedLater.findingId()), new java.util.HashSet<>(sameState));
    }

    @Test
    void theCohortPreviewNamesTheStoredVendorAndHowManyDevicesItHasToday() {
        store.vendors.put("FW-TANGO-04", "check_point");
        store.cohortSizes.put("check_point|cp_messages", 7);
        @SuppressWarnings("unchecked")
        var preview = (Map<String, Object>) service.list(false, "FW-TANGO-04", "cp_messages").body().get("cohort_preview");
        assertEquals(true, preview.get("available"));
        assertEquals("Check Point", preview.get("vendor_words"));
        assertEquals(7, preview.get("devices"));
        assertFalse(preview.toString().contains("FW-TANGO-04"), "the device is never echoed");
        @SuppressWarnings("unchecked")
        var unknown = (Map<String, Object>) service.list(false, "FW-ECHO-09", "cp_messages").body().get("cohort_preview");
        assertEquals(false, unknown.get("available"), "no stored vendor, no cohort");
        assertEquals("SUPPRESSION_DEVICES_INVALID", code(service.list(false, "bad id!", "cp_messages")));
        assertEquals("SUPPRESSION_COHORT_INVALID", code(service.list(false, "FW-TANGO-04", "Bad Source")));
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> sourcePreview(String sourceKey) {
        return (Map<String, Object>) service.list(false, null, sourceKey).body().get("cohort_preview");
    }

    @Test
    void theSourceOnlyPreviewReadsTheOneStoredVendorOfTheSource() {
        store.sourceVendors.put("cp_messages", Map.of("check_point", 4));
        var preview = sourcePreview("cp_messages");
        assertEquals(true, preview.get("available"));
        assertEquals("check_point", preview.get("vendor"));
        assertEquals("Check Point", preview.get("vendor_words"));
        assertEquals("cp_messages", preview.get("source_key"));
        assertEquals("cp messages", preview.get("source_words"));
        assertEquals(4, preview.get("devices"));
        assertTrue(preview.containsKey("counts"));
    }

    @Test
    void theSourceOnlyPreviewIsUnavailableWhenNoVendorIsStored() {
        var preview = sourcePreview("cp_messages");
        assertEquals(false, preview.get("available"));
        assertFalse(preview.containsKey("vendor"), "no vendor is guessed");
        assertTrue(String.valueOf(preview.get("note")).contains("No vendor is stored"));
    }

    @Test
    void theSourceOnlyPreviewIsUnavailableWhenSeveralVendorsAreStoredAndNamesNoFirstFoundVendor() {
        var vendors = new LinkedHashMap<String, Integer>();
        vendors.put("check_point", 3);
        vendors.put("palo_alto", 1);
        store.sourceVendors.put("cp_messages", vendors);
        var preview = sourcePreview("cp_messages");
        assertEquals(false, preview.get("available"));
        assertFalse(preview.containsKey("vendor"), "never the first-found vendor");
        assertTrue(String.valueOf(preview.get("note")).contains("more than one vendor"));
    }

    @Test
    void theSourceOnlyPreviewRefusesAnInvalidSourceKeyAndTheDeviceFormIsUnchanged() {
        assertEquals("SUPPRESSION_COHORT_INVALID", code(service.list(false, null, "Bad Source")));
        assertEquals("SUPPRESSION_COHORT_INVALID", code(service.list(false, "FW-TANGO-04", null)), "a device without a source key stays refused");
        assertEquals("SUPPRESSION_DEVICES_INVALID", code(service.list(false, "bad id!", "cp_messages")));
        assertFalse(service.list(false, null, null).body().containsKey("cohort_preview"), "no cohort words, no preview");
        store.vendors.put("FW-TANGO-04", "check_point");
        store.cohortSizes.put("check_point|cp_messages", 2);
        store.sourceVendors.put("cp_messages", Map.of("palo_alto", 9));
        @SuppressWarnings("unchecked")
        var device = (Map<String, Object>) service.list(false, "FW-TANGO-04", "cp_messages").body().get("cohort_preview");
        assertEquals("check_point", device.get("vendor"), "the device variant still reads the device's own vendor");
        assertEquals(2, device.get("devices"));
    }

    @Test
    void aMalformedRuleKeyOrNoSessionIsRefusedWithoutEchoingTheInput() {
        var a = service.create("a", body("Not A Key; drop table", List.of("FW-TANGO-04"), 5, "r"));
        assertEquals("SUPPRESSION_RULE_KEY_INVALID", code(a));
        assertFalse(a.refusal().message().contains("drop"));
        assertEquals("SUPPRESSION_NOT_PERMITTED", code(service.create(null, body("hw.edac.ce", List.of("FW-TANGO-04"), 5, "r"))));
        assertEquals("SUPPRESSION_INVALID", code(service.create("a", null)));
    }

    // ------------------------------------------------------------ a scenario card as the rule (design 7.3, 2026-12-13)

    @Test
    void aDerivedCardIdIsAcceptedAsAMarkerKindRuleOnDevicesAndOnTheCohort() {
        store.cohortSizes.put("check_point|cp_messages", 3);
        for (String card : List.of("card.memory.dimm", "card.disk")) {
            var a = service.create("actor-synthetic", body(card, List.of("FW-TANGO-04"), 30, "known noise"));
            assertTrue(a.isOk(), card + " " + code(a));
            @SuppressWarnings("unchecked")
            var s = (Map<String, Object>) a.body().get("suppression");
            assertEquals("MARKER", s.get("rule_kind"), "stored as a marker-kind rule: no migration");
            assertEquals(card, s.get("rule_key"));
            assertEquals("DEVICES", s.get("scope"));
            assertEquals(T0.plus(Duration.ofDays(30)).toString(), s.get("expires_at"));
            assertEquals("OK", code(service.create("actor-synthetic", cohortBody(card, "check_point", "cp_messages", 30))), card + " cohort");
        }
        assertEquals(4, store.rows.size());
        assertEquals(4, store.audit.size(), "each create is audited once");
    }

    @Test
    void aCardIdThatIsNotDerivedIsRefusedWithAClosedCodeAndWords() {
        store.cohortSizes.put("check_point|cp_messages", 3);
        for (String key : List.of("card.reboot.unexpected", "card.unknown", "card.", "card.memory.dimm2")) {
            var a = service.create("a", body(key, List.of("FW-TANGO-04"), 5, "r"));
            assertEquals("CARD_NOT_DERIVED", code(a), key);
            assertEquals(400, a.refusal().status());
            assertEquals("This scenario card is not derived yet, so there is nothing to suppress.", a.refusal().message());
            assertFalse(a.refusal().message().contains(key), "no echo of the input");
            assertEquals("CARD_NOT_DERIVED", code(service.create("a", cohortBody(key, "check_point", "cp_messages", 5))), key + " cohort");
        }
        assertTrue(store.rows.isEmpty());
        assertTrue(store.audit.isEmpty());
    }

    @Test
    void aCardSuppressionKeepsTheExpiryReasonAndDeviceRules() {
        assertEquals("OK", code(service.create("a", body("card.memory.dimm", List.of("FW-TANGO-04"), 90, "r"))));
        assertEquals("SUPPRESSION_DAYS_INVALID", code(service.create("a", body("card.memory.dimm", List.of("FW-TANGO-04"), 91, "r"))));
        assertEquals("SUPPRESSION_DAYS_INVALID", code(service.create("a", body("card.disk", List.of("FW-TANGO-04"), 0, "r"))));
        assertEquals("SUPPRESSION_REASON_INVALID", code(service.create("a", body("card.disk", List.of("FW-TANGO-04"), 5, "  "))));
        assertEquals("SUPPRESSION_DEVICES_INVALID", code(service.create("a", body("card.disk", List.of(), 5, "r"))));
        assertEquals("SUPPRESSION_NOT_PERMITTED", code(service.create(null, body("card.disk", List.of("FW-TANGO-04"), 5, "r"))));
        assertEquals(1, store.rows.size());
    }

    // ------------------------------------------------------------ the reading

    @Test
    void aSuppressedFindingIsStillCreatedAndCountedButOutOfTheChipAndTheBudget() {
        FindingRow f = put("a", "FW-TANGO-04", "hw.edac.ce", 0.8, "ATTENTION");
        put("b", "FW-TANGO-04", "hw.mce", 0.8, "ATTENTION");
        windows("FW-TANGO-04");
        assertEquals(2, chipOf("FW-TANGO-04").get("count"));
        assertEquals(2, ((Number) ((Map<?, ?>) reads.budget().body()).get("max_fleet_day")).intValue());

        create("hw.edac.ce", List.of("FW-TANGO-04"), 14);

        assertEquals(1, chipOf("FW-TANGO-04").get("count"), "the chip no longer counts the suppressed finding");
        assertEquals(1, ((Number) reads.budget().body().get("max_fleet_day")).intValue(), "nor does the open budget");
        assertTrue(repo.findings.containsKey(f.findingId()), "nothing is dropped: the finding is still stored");
        assertEquals(2, list(null).size(), "all findings are still listed without a state filter");
        var suppressed = list("SUPPRESSED");
        assertEquals(1, suppressed.size());
        assertEquals(f.findingId(), suppressed.get(0).get("finding_id"));
        assertEquals("SUPPRESSED", suppressed.get(0).get("review_state"));
        assertEquals(1, list("OPEN").size());
    }

    @Test
    @SuppressWarnings("unchecked")
    void aSuppressedFindingNamesItsSuppressionReasonAndExpiry() {
        FindingRow f = put("a", "FW-TANGO-04", "hw.edac.ce", 0.8, "ATTENTION");
        put("b", "FW-TANGO-04", "hw.mce", 0.8, "ATTENTION");
        String id = create("hw.edac.ce", List.of("FW-TANGO-04"), 14);
        var m = (Map<String, Object>) list("SUPPRESSED").get(0).get("suppression");
        assertEquals(id, m.get("suppression_id"));
        assertEquals("known noise, reviewed", m.get("reason"));
        assertEquals(T0.plus(Duration.ofDays(14)).toString(), m.get("expires_at"));
        assertEquals(false, m.get("acknowledged"));
        assertNull(list("OPEN").get(0).get("suppression"), "an open finding carries no suppression");
        var one = (Map<String, Object>) reads.finding(f.findingId()).body().get("finding");
        assertEquals("SUPPRESSED", one.get("review_state"));
        assertEquals(id, ((Map<String, Object>) one.get("suppression")).get("suppression_id"));
    }

    @Test
    void aFindingRaisedBeforeAndOneRaisedAfterTheSuppressionBothReadSuppressed() {
        put("a", "FW-TANGO-04", "hw.edac.ce", 0.8, "ATTENTION");
        create("hw.edac.ce", List.of("FW-TANGO-04"), 14);
        FindingRow later = put("c", "FW-TANGO-04", "hw.edac.ce", 0.8, "ATTENTION");
        repo.findings.put(later.findingId(), later);
        assertEquals(2, list("SUPPRESSED").size());
        assertEquals(0, list("OPEN").size());
    }

    @Test
    void anotherDeviceAndAnotherMarkerAreNotHeld() {
        put("a", "FW-BRAVO-02", "hw.edac.ce", 0.8, "ATTENTION");
        put("b", "FW-TANGO-04", "hw.mce", 0.8, "ATTENTION");
        create("hw.edac.ce", List.of("FW-TANGO-04"), 14);
        assertEquals(0, list("SUPPRESSED").size());
        assertEquals(2, list("OPEN").size());
    }

    @Test
    void atReadTimeAnExpiredSuppressionStopsHoldingTheFindingWithNoJob() {
        put("a", "FW-TANGO-04", "hw.edac.ce", 0.8, "ATTENTION");
        create("hw.edac.ce", List.of("FW-TANGO-04"), 3);
        assertEquals(1, list("SUPPRESSED").size());
        clock.advance(Duration.ofDays(3).minusSeconds(1));
        assertEquals(1, list("SUPPRESSED").size(), "one second before the expiry");
        clock.advance(Duration.ofSeconds(1));
        assertEquals(0, list("SUPPRESSED").size(), "at the expiry instant the next read is open again");
        assertEquals(1, list("OPEN").size());
    }

    @Test
    void atReadTimeARevokedSuppressionStopsHoldingTheFindingAtOnce() {
        put("a", "FW-TANGO-04", "hw.edac.ce", 0.8, "ATTENTION");
        windows("FW-TANGO-04");
        String id = create("hw.edac.ce", List.of("FW-TANGO-04"), 30);
        assertEquals(0, chipOf("FW-TANGO-04").get("count"));
        var r = service.revoke("actor-synthetic", id, "no longer noise");
        assertTrue(r.isOk(), code(r));
        assertEquals(1, chipOf("FW-TANGO-04").get("count"), "the chip counts the finding again on the next read");
        assertEquals(0, list("SUPPRESSED").size());
        @SuppressWarnings("unchecked")
        var s = (Map<String, Object>) r.body().get("suppression");
        assertEquals("REVOKED", s.get("state"));
        assertEquals("no longer noise", s.get("revoke_reason"));
        assertTrue(store.audit.contains("actor-synthetic|UNSUPPRESS|" + id));
    }

    @Test
    void acknowledgeAndSuppressAreIndependent() {
        FindingRow f = put("a", "FW-TANGO-04", "hw.edac.ce", 0.8, "ATTENTION");
        // suppress, then acknowledge: still reads suppressed, and the suppression object knows it was acknowledged too
        String id = create("hw.edac.ce", List.of("FW-TANGO-04"), 30);
        assertTrue(reads.acknowledge("actor-synthetic", f.findingId(), "seen").isOk());
        var held = list("SUPPRESSED");
        assertEquals(1, held.size());
        @SuppressWarnings("unchecked")
        var m = (Map<String, Object>) held.get(0).get("suppression");
        assertEquals(true, m.get("acknowledged"));
        // revoking the suppression leaves the acknowledgement as it was
        assertTrue(service.revoke("actor-synthetic", id, "done").isOk());
        assertEquals("ACKNOWLEDGED", list(null).get(0).get("review_state"));
        // acknowledging does not create a suppression, and a suppression does not acknowledge
        assertEquals(0, store.list(false, clock.instant()).size());
        FindingRow g = put("b", "FW-TANGO-04", "hw.mce", 0.8, "ATTENTION");
        create("hw.mce", List.of("FW-TANGO-04"), 30);
        assertEquals("OPEN", repo.findings.get(g.findingId()).reviewState(), "the stored review state is untouched by a suppression");
    }

    @Test
    void aTemplateSuppressionHoldsLayerBFindingsOfThatTemplateOnly() {
        FindingRow b = LogSuppressionRulesTest.layerB("FW-TANGO-04", LogSuppressionRulesTest.TEMPLATE);
        repo.findings.put(b.findingId(), b);
        put("a", "FW-TANGO-04", "hw.edac.ce", 0.8, "ATTENTION");
        create(LogSuppressionRulesTest.TEMPLATE, List.of("FW-TANGO-04"), 7);
        var suppressed = list("SUPPRESSED");
        assertEquals(1, suppressed.size());
        assertEquals("B", suppressed.get(0).get("layer"));
        assertEquals(1, list("OPEN").size());
    }

    @Test
    void aFindingCriticalByAWeightOneMarkerIsNeverReadSuppressedEvenWithAForcedRow() {
        FindingRow f = put("a", "FW-TANGO-04", "hw.edac.ue", 1.0, "CRITICAL");
        windows("FW-TANGO-04");
        store.rows.add(LogSuppressionRulesTest.suppression("MARKER", "hw.edac.ue", List.of("FW-TANGO-04"), T0.plus(Duration.ofDays(5)), null));
        assertEquals(0, list("SUPPRESSED").size());
        assertEquals("OPEN", list(null).get(0).get("review_state"));
        assertEquals("CRITICAL", chipOf("FW-TANGO-04").get("severity"));
        assertEquals(f.findingId(), list("OPEN").get(0).get("finding_id"));
    }

    // ------------------------------------------------------------ listing and revoking

    @Test
    void theListShowsActiveSuppressionsAndWithIncludeExpiredTheOthersWithTheirState() {
        String active = create("hw.edac.ce", List.of("FW-TANGO-04"), 30);
        String shortOne = create("hw.mce", List.of("FW-TANGO-04"), 1);
        String revoked = create("kern.oops", List.of("FW-TANGO-04"), 30);
        service.revoke("a", revoked, "done");
        clock.advance(Duration.ofDays(2));
        @SuppressWarnings("unchecked")
        var activeOnly = (List<Map<String, Object>>) service.list(false).body().get("suppressions");
        assertEquals(List.of(active), activeOnly.stream().map(m -> m.get("suppression_id")).toList());
        @SuppressWarnings("unchecked")
        var all = (List<Map<String, Object>>) service.list(true).body().get("suppressions");
        Map<Object, Object> states = new LinkedHashMap<>();
        for (var m : all) states.put(m.get("suppression_id"), m.get("state"));
        assertEquals(Map.of(active, "ACTIVE", shortOne, "EXPIRED", revoked, "REVOKED"), states);
    }

    @Test
    void revokingNeedsAReasonAndAnExistingNeverRevokedSuppression() {
        String id = create("hw.edac.ce", List.of("FW-TANGO-04"), 30);
        assertEquals("SUPPRESSION_REASON_INVALID", code(service.revoke("a", id, " ")));
        assertEquals("SUPPRESSION_REASON_INVALID", code(service.revoke("a", id, "x".repeat(501))));
        assertEquals("SUPPRESSION_ID_INVALID", code(service.revoke("a", "nope", "r")));
        var missing = service.revoke("a", "11111111-1111-1111-1111-111111111111", "r");
        assertEquals("SUPPRESSION_NOT_FOUND", code(missing));
        assertEquals(404, missing.refusal().status());
        assertEquals("OK", code(service.revoke("a", id, "r")));
        var again = service.revoke("a", id, "r");
        assertEquals("SUPPRESSION_ALREADY_REVOKED", code(again));
        assertEquals(409, again.refusal().status());
        assertEquals("SUPPRESSION_NOT_PERMITTED", code(service.revoke(null, id, "r")));
    }
}
