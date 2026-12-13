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
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Pointer;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogSuppressionRepository.SuppressionRow;

/**
 * A suppression of a scenario card id (design section 7.3, note of 2026-12-13): the card is still derived and counted, reads
 * SUPPRESSED with the suppression that holds it, and a card raised by a severity-weight-1.0 finding is never held. Synthetic
 * devices and rows only; the clock is injected.
 */
class LogCardSuppressionTest {
    private static final Instant T0 = Instant.parse("2026-11-24T12:00:00Z");
    private static final LocalDate DAY = LocalDate.of(2026, 11, 24);
    private static final String TANGO = "FW-TANGO-04";
    private static final String JULIET = "FW-JULIET-06";
    private static final String BRAVO = "FW-BRAVO-02";
    private final MutableClock clock = new MutableClock(T0);
    private final InMemoryLogDetectionRepository repo = new InMemoryLogDetectionRepository();
    private final InMemoryLogSuppressionRepository store = new InMemoryLogSuppressionRepository();
    private final LogSuppressionService service = new LogSuppressionService(store, clock);
    private final LogFindingReadService reads = new LogFindingReadService(repo, clock, store);
    private int seq;

    LogCardSuppressionTest() {
        store.now = clock::instant;
        store.findings = repo.findings::values;
        repo.suppressions = store;
    }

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

    private FindingRow put(String device, String source, String marker, String token, long lines, int peak, double weight, String review) {
        String id = String.format("%032x", ++seq);
        FindingRow f = new FindingRow(id, device, source, "layer-a-severity", "p1-1", "MARKER", marker, token, DAY, DAY.atTime(1, 0),
                DAY.atTime(3, 0), weight >= 1.0 ? "CRITICAL" : "ATTENTION", "WEIGHT", weight, "PROVISIONAL", lines, peak, 30, 0, 0, 0, 0, false,
                false, List.of(), "0123456789abcdef", "EVALUATED", List.of(new Pointer("c1", 1, 2)), "logmask-v8", "markers-p1-2",
                "p1-config-1", review, null, null, T0, T0);
        repo.findings.put(id, f);
        repo.coverage.put(device + source, new CoverageRow(device, source, "job-" + device, DAY, "EVALUATED", "R", 30));
        return f;
    }

    /** Twelve CE lines on one slot token: the memory card is raised at the default threshold of 10. */
    private FindingRow ce(String device) {
        return put(device, "cp_messages", "hw.edac.ce", "DIMM_A1", 12, 2, 0.8, "OPEN");
    }

    private FindingRow ue(String device) {
        return put(device, "cp_messages", "hw.edac.ue", "DIMM_A1", 1, 1, 1.0, "OPEN");
    }

    private static Map<String, Object> deviceBody(String ruleKey, List<String> devices, int days) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("rule_key", ruleKey);
        m.put("device_ids", devices);
        m.put("days", days);
        m.put("reason", "known noisy slot, reviewed");
        return m;
    }

    private static Map<String, Object> cohortBody(String ruleKey, String vendor, String source, int days) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("rule_key", ruleKey);
        m.put("scope", "COHORT");
        m.put("vendor", vendor);
        m.put("source_key", source);
        m.put("days", days);
        m.put("reason", "known noisy slot on the cohort");
        return m;
    }

    @SuppressWarnings("unchecked")
    private String created(LogFindingReadService.Answer a) {
        assertTrue(a.isOk(), a.isOk() ? "" : a.refusal().code());
        return (String) ((Map<String, Object>) a.body().get("suppression")).get("suppression_id");
    }

    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> cards(String device) {
        return (List<Map<String, Object>>) reads.findings(device, null, null, 7, 100).body().get("cards");
    }

    private Map<String, Object> card(String device, String cardId) {
        return cards(device).stream().filter(c -> cardId.equals(c.get("card_id"))).findFirst().orElseThrow();
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> suppressionOf(Map<String, Object> card) {
        return (Map<String, Object>) card.get("suppression");
    }

    // ------------------------------------------------------------ device scope

    @Test
    void aDeviceSuppressionOfTheDimmCardReadsSuppressedWithItsReasonAndExpiryAndTheCardIsStillDerived() {
        FindingRow f = ce(TANGO);
        String id = created(service.create("actor-synthetic", deviceBody("card.memory.dimm", List.of(TANGO), 14)));
        Map<String, Object> c = card(TANGO, "card.memory.dimm");
        assertEquals("SUPPRESSED", c.get("review_state"));
        assertEquals("RAISED", c.get("state"), "still derived");
        assertEquals("ATTENTION", c.get("severity"), "still counted at its severity");
        assertEquals(List.of(f.findingId()), c.get("finding_ids"));
        Map<String, Object> s = suppressionOf(c);
        assertEquals(id, s.get("suppression_id"));
        assertEquals("known noisy slot, reviewed", s.get("reason"));
        assertEquals(T0.plus(Duration.ofDays(14)).toString(), s.get("expires_at"));
        assertEquals(false, s.get("acknowledged"));
        assertEquals(false, c.get("suppression_not_applied"));
        assertNull(c.get("suppression_note"));
        // the finding itself is not suppressed by a card suppression
        @SuppressWarnings("unchecked")
        var findings = (List<Map<String, Object>>) reads.findings(TANGO, null, null, 7, 100).body().get("findings");
        assertEquals("OPEN", findings.get(0).get("review_state"));
    }

    @Test
    void aDeviceSuppressionOfTheDiskCardHoldsACardRaisedByIoErrorsOnly() {
        put(TANGO, "cp_messages", "io.error", "sda", 8, 4, 0.8, "OPEN");
        ce(TANGO);
        created(service.create("actor-synthetic", deviceBody("card.disk", List.of(TANGO), 30)));
        assertEquals("SUPPRESSED", card(TANGO, "card.disk").get("review_state"));
        assertEquals("OPEN", card(TANGO, "card.memory.dimm").get("review_state"), "another card id names another card");
    }

    @Test
    void theDetailRouteReadsTheCardTheSameWay() {
        FindingRow f = ce(TANGO);
        created(service.create("actor-synthetic", deviceBody("card.memory.dimm", List.of(TANGO), 14)));
        @SuppressWarnings("unchecked")
        var cards = (List<Map<String, Object>>) reads.finding(f.findingId()).body().get("cards");
        assertEquals("SUPPRESSED", cards.get(0).get("review_state"));
        assertTrue(suppressionOf(cards.get(0)).get("reason").toString().startsWith("known noisy slot"));
    }

    @Test
    void aCardSuppressionNamesNoOtherDevicesCard() {
        ce(TANGO);
        ce(JULIET);
        created(service.create("actor-synthetic", deviceBody("card.memory.dimm", List.of(TANGO), 14)));
        assertEquals("SUPPRESSED", card(TANGO, "card.memory.dimm").get("review_state"));
        Map<String, Object> other = card(JULIET, "card.memory.dimm");
        assertEquals("OPEN", other.get("review_state"));
        assertNull(other.get("suppression"));
        assertEquals(false, other.get("suppression_not_applied"));
    }

    // ------------------------------------------------------------ cohort scope

    @Test
    void aCohortSuppressionHoldsTheCardOfADeviceOfThatVendorAndSourceOnly() {
        store.vendors.put(TANGO, "check_point");
        store.vendors.put(JULIET, "check_point");
        store.vendors.put(BRAVO, "palo_alto");
        store.cohortSizes.put("check_point|cp_messages", 2);
        ce(TANGO);
        ce(JULIET);
        ce(BRAVO);
        ce("FW-ECHO-09"); // no stored vendor
        FindingRow otherSource = put("FW-KILO-11", "gaia_audit", "hw.edac.ce", "DIMM_A1", 12, 2, 0.8, "OPEN");
        store.vendors.put(otherSource.deviceId(), "check_point");
        String id = created(service.create("actor-synthetic", cohortBody("card.memory.dimm", "check_point", "cp_messages", 30)));
        assertEquals("SUPPRESSED", card(TANGO, "card.memory.dimm").get("review_state"));
        assertEquals(id, suppressionOf(card(TANGO, "card.memory.dimm")).get("suppression_id"));
        assertEquals("SUPPRESSED", card(JULIET, "card.memory.dimm").get("review_state"), "a device of the cohort");
        assertEquals("OPEN", card(BRAVO, "card.memory.dimm").get("review_state"), "another vendor");
        assertEquals("OPEN", card("FW-ECHO-09", "card.memory.dimm").get("review_state"), "no stored vendor: the card stays visible");
        assertEquals("OPEN", card("FW-KILO-11", "card.memory.dimm").get("review_state"), "another log source");
    }

    @Test
    void aCohortSuppressionDoesNotHoldACardAlsoRaisedFromAnotherSource() {
        store.vendors.put(TANGO, "check_point");
        store.cohortSizes.put("check_point|cp_messages", 1);
        ce(TANGO);
        put(TANGO, "gaia_audit", "hw.edac.ce", "DIMM_B2", 11, 2, 0.8, "OPEN");
        created(service.create("actor-synthetic", cohortBody("card.memory.dimm", "check_point", "cp_messages", 30)));
        assertEquals("OPEN", card(TANGO, "card.memory.dimm").get("review_state"), "fail closed: part of the raise is outside the cohort");
    }

    // ------------------------------------------------------------ dates

    @Test
    void anExpiredSuppressionLeavesTheCardRaisedAtTheNextReadWithNoJob() {
        ce(TANGO);
        created(service.create("actor-synthetic", deviceBody("card.memory.dimm", List.of(TANGO), 1)));
        assertEquals("SUPPRESSED", card(TANGO, "card.memory.dimm").get("review_state"));
        clock.advance(Duration.ofHours(23));
        assertEquals("SUPPRESSED", card(TANGO, "card.memory.dimm").get("review_state"), "not yet expired");
        clock.advance(Duration.ofHours(1));
        Map<String, Object> c = card(TANGO, "card.memory.dimm");
        assertEquals("OPEN", c.get("review_state"), "the expiry instant itself is expired");
        assertEquals("RAISED", c.get("state"));
        assertNull(c.get("suppression"));
    }

    @Test
    void aRevokedSuppressionLeavesTheCardRaisedAtOnce() {
        ce(TANGO);
        String id = created(service.create("actor-synthetic", deviceBody("card.memory.dimm", List.of(TANGO), 30)));
        assertEquals("SUPPRESSED", card(TANGO, "card.memory.dimm").get("review_state"));
        assertTrue(service.revoke("actor-synthetic", id, "reopened").isOk());
        assertEquals("OPEN", card(TANGO, "card.memory.dimm").get("review_state"));
        assertNull(card(TANGO, "card.memory.dimm").get("suppression"));
    }

    // ------------------------------------------------------------ S = 1.0

    @Test
    void aDimmCardRaisedByAnUncorrectedErrorIsNeverSuppressedAndSaysWhy() {
        ue(TANGO);
        ce(TANGO);
        created(service.create("actor-synthetic", deviceBody("card.memory.dimm", List.of(TANGO), 30)));
        Map<String, Object> c = card(TANGO, "card.memory.dimm");
        assertEquals("OPEN", c.get("review_state"), "it keeps the review state of its findings");
        assertNull(c.get("suppression"));
        assertEquals(true, c.get("suppression_not_applied"));
        assertEquals("A suppression exists for this card, but a marker with severity weight 1.0 raised it; it can be acknowledged, not suppressed.",
                c.get("suppression_note"));
        assertEquals("RAISED", c.get("state"));
    }

    @Test
    void aDiskCardRaisedByAReadOnlyFilesystemIsNeverSuppressedButOneRaisedByIoErrorsIs() {
        put(TANGO, "cp_messages", "fs.readonly", "sda1", 2, 2, 1.0, "OPEN");
        put(JULIET, "cp_messages", "io.error", "sda", 8, 4, 0.8, "OPEN");
        created(service.create("actor-synthetic", deviceBody("card.disk", List.of(TANGO, JULIET), 30)));
        Map<String, Object> ro = card(TANGO, "card.disk");
        assertEquals("OPEN", ro.get("review_state"));
        assertEquals(true, ro.get("suppression_not_applied"));
        assertNull(ro.get("suppression"));
        assertEquals("SUPPRESSED", card(JULIET, "card.disk").get("review_state"));
        assertEquals(false, card(JULIET, "card.disk").get("suppression_not_applied"));
    }

    @Test
    void theWeightOneRuleIsDecidedPerCardNotPerDevice() {
        // a UE row exists only as context on another device-day: this day's card is raised by CE lines alone
        FindingRow other = put(TANGO, "cp_messages", "hw.edac.ue", "DIMM_A1", 1, 1, 1.0, "OPEN");
        repo.findings.put(other.findingId(), new FindingRow(other.findingId(), other.deviceId(), other.sourceKey(), other.ruleId(), other.ruleVersion(),
                other.kind(), other.markerId(), other.keyToken(), DAY.minusDays(2), DAY.minusDays(2).atTime(1, 0), DAY.minusDays(2).atTime(2, 0),
                other.severity(), other.severityRule(), 1.0, other.provenance(), 1, 1, 30, 0, 0, 0, 0, false, false, List.of(), other.incidentGroup(),
                "EVALUATED", List.of(), other.maskingRuleSet(), other.markerListVersion(), other.configVersion(), "OPEN", null, null, T0, T0));
        ce(TANGO);
        created(service.create("actor-synthetic", deviceBody("card.memory.dimm", List.of(TANGO), 30)));
        List<Map<String, Object>> cards = cards(TANGO);
        Map<String, Object> today = cards.stream().filter(c -> DAY.toString().equals(c.get("window_day"))).findFirst().orElseThrow();
        assertEquals("SUPPRESSED", today.get("review_state"), "the card of the day raised by CE lines is held");
        Map<String, Object> earlier = cards.stream().filter(c -> DAY.minusDays(2).toString().equals(c.get("window_day"))).findFirst().orElseThrow();
        assertEquals("OPEN", earlier.get("review_state"), "the card of the day a UE raised is not");
        assertEquals(true, earlier.get("suppression_not_applied"));
    }

    // ------------------------------------------------------------ finding suppression stays as it was

    @Test
    void aFindingSuppressionOfTheCeMarkerAloneStillGivesTheCardTheWorstFindingStateAndNoSuppressionObject() {
        ce(TANGO);
        created(service.create("actor-synthetic", deviceBody("hw.edac.ce", List.of(TANGO), 30)));
        Map<String, Object> c = card(TANGO, "card.memory.dimm");
        assertEquals("SUPPRESSED", c.get("review_state"), "the card keeps the state of its worst underlying finding");
        assertNull(c.get("suppression"), "no card suppression holds it");
        assertEquals(false, c.get("suppression_not_applied"));
        assertEquals("RAISED", c.get("state"), "the card is never hidden");
    }

    @Test
    void anAcknowledgedUnderlyingFindingIsReportedOnTheCardSuppression() {
        put(TANGO, "cp_messages", "hw.edac.ce", "DIMM_A1", 12, 2, 0.8, "ACKNOWLEDGED");
        created(service.create("actor-synthetic", deviceBody("card.memory.dimm", List.of(TANGO), 30)));
        Map<String, Object> c = card(TANGO, "card.memory.dimm");
        assertEquals("SUPPRESSED", c.get("review_state"));
        assertEquals(true, suppressionOf(c).get("acknowledged"));
    }

    // ------------------------------------------------------------ a read that fails

    @Test
    void aFailedSuppressionReadLeavesEveryCardAsDerived() {
        ce(TANGO);
        InMemoryLogSuppressionRepository failing = new InMemoryLogSuppressionRepository() {
            @Override
            public List<SuppressionRow> list(boolean includeInactive, Instant at) {
                throw new IllegalStateException("suppression read failed");
            }
        };
        LogFindingReadService blind = new LogFindingReadService(repo, clock, failing);
        @SuppressWarnings("unchecked")
        var cards = (List<Map<String, Object>>) blind.findings(TANGO, null, null, 7, 100).body().get("cards");
        assertEquals(1, cards.size());
        assertEquals("OPEN", cards.get(0).get("review_state"));
    }

    // ------------------------------------------------------------ the pure step

    @Test
    void aNotEvaluatedCardIsNeverChangedByASuppression() {
        List<FindingRow> rows = new ArrayList<>();
        FindingRow gap = put(TANGO, "cp_messages", "hw.edac.ce", "DIMM_A1", 12, 2, 0.8, "OPEN");
        rows.add(new FindingRow(gap.findingId(), gap.deviceId(), gap.sourceKey(), gap.ruleId(), gap.ruleVersion(), gap.kind(), gap.markerId(),
                gap.keyToken(), DAY, gap.windowStart(), gap.windowEnd(), gap.severity(), gap.severityRule(), gap.severityWeight(), gap.provenance(),
                gap.eventCount(), gap.peakBucketCount(), 30, 0, 0, 0, 0, false, false, List.of(), gap.incidentGroup(), "GAP", List.of(),
                gap.maskingRuleSet(), gap.markerListVersion(), gap.configVersion(), "OPEN", null, null, T0, T0));
        var derived = LogScenarioCards.derive(rows, LogScenarioCards.Lookups.NONE);
        assertEquals("NOT_EVALUATED", derived.get(0).state());
        SuppressionRow s = SuppressionRow.cohort("00000000-0000-0000-0000-000000000009", "MARKER", "card.memory.dimm", "check_point",
                "cp_messages", "r", "actor-synthetic", T0, T0.plusSeconds(3600), null, null, null);
        SuppressionRow dev = new SuppressionRow("00000000-0000-0000-0000-000000000008", "MARKER", "card.memory.dimm", List.of(TANGO), "r",
                "actor-synthetic", T0, T0.plusSeconds(3600), null, null, null);
        var applied = LogCardSuppressions.apply(derived, rows, List.of(s, dev), d -> "check_point", T0);
        assertEquals(derived, applied);
        assertFalse(applied.get(0).suppressionNotApplied());
    }

    @Test
    void whenTwoSuppressionsHoldACardTheLatestExpiryIsNamed() {
        FindingRow f = ce(TANGO);
        SuppressionRow soon = new SuppressionRow("00000000-0000-0000-0000-00000000000a", "MARKER", "card.memory.dimm", List.of(TANGO), "short",
                "actor-synthetic", T0, T0.plusSeconds(3600), null, null, null);
        SuppressionRow later = new SuppressionRow("00000000-0000-0000-0000-00000000000b", "MARKER", "card.memory.dimm", List.of(TANGO), "long",
                "actor-synthetic", T0, T0.plusSeconds(7200), null, null, null);
        var derived = LogScenarioCards.derive(List.of(f), LogScenarioCards.Lookups.NONE);
        var applied = LogCardSuppressions.apply(derived, List.of(f), List.of(soon, later), d -> null, T0);
        assertEquals("long", applied.get(0).suppression().get("reason"));
    }
}
