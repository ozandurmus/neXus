package com.securityexpert.nexus.ui2.service.logdetect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Pointer;
import com.securityexpert.nexus.ui2.service.logdetect.LogScenarioCards.Card;
import com.securityexpert.nexus.ui2.service.logdetect.LogScenarioCards.Lookups;

/** Layer C, card.memory.dimm and card.disk (design section 5): synthetic rows only. */
class LogScenarioCardsTest {
    private static final LocalDate DAY = LocalDate.of(2026, 11, 24);
    private static final String DEVICE = "FW-TANGO-04";
    private int seq;

    private FindingRow row(String device, String marker, String token, long lines, int peak, String coverage, String review) {
        String id = String.format("%032x", ++seq);
        return new FindingRow(id, device, "cp_messages", "layer-a-severity", "p1-1", "MARKER", marker, token, DAY, DAY.atTime(1, 0),
                DAY.atTime(3, 0), "ATTENTION", "WEIGHT_AT_LEAST_0_5", 0.8, "PROVISIONAL", lines, peak, 30, 0, 0, 0, 0, false, false, List.of(),
                "0123456789abcdef", coverage, List.of(new Pointer("c1", 1, 2)), "logmask-v8", "markers-p1-1", "p1-config-1", review, null, null,
                Instant.EPOCH, Instant.EPOCH);
    }

    private FindingRow row(String marker, String token, long lines) {
        return row(DEVICE, marker, token, lines, 1, "EVALUATED", "OPEN");
    }

    private FindingRow row(String device, String marker, String token, long lines) {
        return row(device, marker, token, lines, 1, "EVALUATED", "OPEN");
    }

    private static List<Card> cards(List<FindingRow> rows) {
        return LogScenarioCards.derive(rows, Lookups.NONE);
    }

    private static String value(Card c, String labelStart) {
        return c.evidence().stream().filter(l -> l.label().startsWith(labelStart)).findFirst().orElseThrow().value();
    }

    @Test
    void nineCorrectedErrorsGiveNoCard() {
        assertTrue(cards(List.of(row("hw.edac.ce", "DIMM_A1", 9))).isEmpty());
    }

    @Test
    void tenCorrectedErrorsOnOneTokenGiveAnAttentionCard() {
        FindingRow ce = row("hw.edac.ce", "DIMM_A1", 10);
        List<Card> out = cards(List.of(ce));
        assertEquals(1, out.size());
        Card c = out.get(0);
        assertEquals("card.memory.dimm", c.cardId());
        assertEquals("ATTENTION", c.severity());
        assertEquals(LogScenarioCards.RULE_CE, c.severityRule());
        assertEquals("RAISED", c.state());
        assertEquals("PROVISIONAL", c.provenance());
        assertTrue(c.labels().isEmpty(), "no cap label: the rule never wanted CRITICAL");
        assertEquals(List.of(ce.findingId()), c.findingIds());
        assertEquals("10", value(c, "CE lines (hw.edac.ce) on slot DIMM_A1"));
        assertEquals("5.00", value(c, "CE per hour on slot DIMM_A1"), "10 lines over a 2 h row window");
        assertEquals("2026-11-24T01:00", value(c, "First CE time"));
        assertEquals("2026-11-24T03:00", value(c, "Last CE time"));
        assertEquals(LogScenarioCards.DIMM_ACTION, c.actionText());
        assertEquals("peer: see the finding detail", value(c, "Peer member"), "the list route does not read the peer");
        assertEquals("reboot corroboration not evaluated", value(c, "card.reboot.unexpected"));
    }

    @Test
    void tenCorrectedErrorsSpreadOverTwoTokensGiveNoCard() {
        assertTrue(cards(List.of(row("hw.edac.ce", "DIMM_A1", 5), row("hw.edac.ce", "DIMM_B2", 5))).isEmpty());
    }

    @Test
    void aZeroLengthRowWindowGivesNoRateNeverADivisionByZero() {
        FindingRow r = row("hw.edac.ce", "DIMM_A1", 12);
        FindingRow zero = new FindingRow(r.findingId(), r.deviceId(), r.sourceKey(), r.ruleId(), r.ruleVersion(), r.kind(), r.markerId(),
                r.keyToken(), r.windowDay(), r.windowStart(), r.windowStart(), r.severity(), r.severityRule(), r.severityWeight(),
                r.provenance(), r.eventCount(), r.peakBucketCount(), r.historyDays(), r.baselineDays(), r.presenceDays(), r.cohortDevices(),
                r.prevalenceDevices(), r.chronic(), r.fleetBackground(), r.labels(), r.incidentGroup(), r.coverageState(), r.pointers(),
                r.maskingRuleSet(), r.markerListVersion(), r.configVersion(), r.reviewState(), null, null, Instant.EPOCH, Instant.EPOCH);
        assertTrue(value(cards(List.of(zero)).get(0), "CE per hour on slot DIMM_A1").startsWith("not computed"));
    }

    @Test
    void anyUncorrectedErrorGivesACardCappedToAttentionWithTheRuleKept() {
        List<Card> out = cards(List.of(row("hw.edac.ue", "DIMM_A1", 1)));
        assertEquals(1, out.size());
        Card c = out.get(0);
        assertEquals("ATTENTION", c.severity(), "a PROVISIONAL card is capped at ATTENTION (design 5, 7.1)");
        assertEquals(List.of("PROVISIONAL_CAP"), c.labels());
        assertEquals(LogScenarioCards.RULE_UE, c.severityRule(), "the rule that wanted CRITICAL stays named");
        assertEquals("1", value(c, "UE lines"));
    }

    @Test
    void withTheProvenanceConstantSwitchedTheUncorrectedBranchGivesCritical() {
        List<FindingRow> rows = List.of(row("hw.edac.ue", "DIMM_A1", 1));
        Card c = LogScenarioCards.derive(rows, Lookups.NONE, LogProvenance.VENDOR_DOC, LogScenarioCards.DISK_PROVENANCE).get(0);
        assertEquals("CRITICAL", c.severity());
        assertEquals("VENDOR_DOC", c.provenance());
        assertTrue(c.labels().isEmpty());
        assertEquals(LogScenarioCards.RULE_UE, c.severityRule());
        Card d = LogScenarioCards.derive(List.of(row("fs.readonly", "sda1", 1)), Lookups.NONE, LogProvenance.PROVISIONAL, LogProvenance.MEASURED).get(0);
        assertEquals("CRITICAL", d.severity());
    }

    @Test
    void theStoredConstantsArePROVISIONAL() {
        assertEquals(LogProvenance.PROVISIONAL, LogScenarioCards.DIMM_PROVENANCE);
        assertEquals(LogProvenance.PROVISIONAL, LogScenarioCards.DISK_PROVENANCE);
    }

    @Test
    void machineCheckOomAndBootCountsAreContextOnlyAndUeZeroIsPrintedAsZero() {
        FindingRow mce = row("hw.mce", "", 4);
        FindingRow oom = row("kern.oom", "", 2);
        Lookups lookups = new Lookups((d, day) -> Optional.of(new LogScenarioCards.Reboots(2, false)), null);
        List<Card> out = LogScenarioCards.derive(List.of(row("hw.edac.ce", "DIMM_A1", 12), mce, oom, row("hw.mce", "X", 1)), lookups);
        assertEquals(1, out.size(), "context rows alone never make a card");
        Card c = out.get(0);
        assertEquals("ATTENTION", c.severity());
        assertEquals("0", value(c, "UE lines"));
        assertEquals("5", value(c, "Machine check lines"), "both stored hw.mce rows of the device-day");
        assertEquals("2", value(c, "OOM-kill lines"));
        assertEquals("2", value(c, "Reboots"));
        assertEquals(4, c.findingIds().size(), "the card names every finding it reads");
        assertTrue(cards(List.of(mce, oom)).isEmpty());
    }

    @Test
    void aFailedRebootReadIsNotReadNeverZero() {
        Lookups lookups = new Lookups((d, day) -> {
            throw new IllegalStateException("db");
        }, null);
        List<FindingRow> rows = List.of(row("hw.edac.ce", "DIMM_A1", 12));
        assertEquals("not read", value(LogScenarioCards.derive(rows, lookups).get(0), "Reboots"));
        assertEquals("not read", value(LogScenarioCards.derive(rows, Lookups.NONE).get(0), "Reboots"));
    }

    @Test
    void theCappedAnchorReadSaysOrMore() {
        Lookups lookups = new Lookups((d, day) -> Optional.of(new LogScenarioCards.Reboots(3, true)), null);
        assertTrue(value(LogScenarioCards.derive(List.of(row("hw.edac.ce", "DIMM_A1", 12)), lookups).get(0), "Reboots").startsWith("3 or more"));
    }

    @Test
    void thePeerAnswerOfTheDetailRouteIsCarriedAndAnUnknownStaysUnknown() {
        List<FindingRow> rows = List.of(row("hw.edac.ce", "DIMM_A1", 12));
        Card count = LogScenarioCards.derive(rows, new Lookups(null, r -> Optional.of(Map.of("state", "COUNT", "lines", 7L)))).get(0);
        assertTrue(value(count, "Peer member").contains("7"));
        assertTrue(value(count, "Peer member").contains("not corroboration"));
        Card unknown = LogScenarioCards.derive(rows, new Lookups(null, r -> Optional.of(Map.of("state", "UNKNOWN", "reason", "PEER_NOT_INDEXED")))).get(0);
        assertEquals("peer: UNKNOWN (PEER_NOT_INDEXED)", value(unknown, "Peer member"));
        Card failed = LogScenarioCards.derive(rows, new Lookups(null, r -> {
            throw new IllegalStateException("x");
        })).get(0);
        assertEquals("peer: UNKNOWN (PEER_READ_FAILED)", value(failed, "Peer member"));
        Card none = LogScenarioCards.derive(rows, new Lookups(null, r -> Optional.empty())).get(0);
        assertEquals("peer: the device is not a cluster member", value(none, "Peer member"));
    }

    @Test
    void aGapIsNotEvaluatedWithItsReasonNeverNoProblem() {
        List<Card> out = cards(List.of(row(DEVICE, "hw.edac.ce", "DIMM_A1", 40, 5, "GAP", "OPEN")));
        assertEquals(1, out.size());
        Card c = out.get(0);
        assertEquals("NOT_EVALUATED", c.state());
        assertNull(c.severity());
        assertNull(c.actionText());
        assertEquals("COVERAGE_GAP", c.reason());
        assertEquals("card not evaluated: GAP", c.evidence().get(0).value());
        for (String word : List.of("NOT_COLLECTED", "UNPARSED_HIGH")) {
            Card o = cards(List.of(row(DEVICE, "fs.readonly", "sda1", 1, 1, word, "OPEN"))).get(0);
            assertEquals("NOT_EVALUATED", o.state());
            assertEquals("COVERAGE_" + word, o.reason());
        }
        // A window that was not evaluated may hide lines: even a count under the threshold says so.
        assertEquals("NOT_EVALUATED", cards(List.of(row(DEVICE, "hw.edac.ce", "DIMM_A1", 3, 1, "GAP", "OPEN"))).get(0).state());
        // The layer A history states are evaluated for layer A (LogCoverage.evaluated): the card is raised.
        assertEquals("RAISED", cards(List.of(row(DEVICE, "hw.edac.ce", "DIMM_A1", 12, 1, "BASELINE_LEARNING", "OPEN"))).get(0).state());
    }

    @Test
    void aSuppressedOrAcknowledgedUnderlyingFindingKeepsItsStateOnTheCard() {
        assertEquals("SUPPRESSED", cards(List.of(row(DEVICE, "hw.edac.ce", "DIMM_A1", 12, 1, "EVALUATED", "SUPPRESSED"))).get(0).reviewState());
        assertEquals("ACKNOWLEDGED", cards(List.of(row(DEVICE, "fs.readonly", "sda1", 1, 1, "EVALUATED", "ACKNOWLEDGED"))).get(0).reviewState());
        assertEquals("SUPPRESSED", cards(List.of(row(DEVICE, "hw.edac.ce", "DIMM_A1", 12, 1, "GAP", "SUPPRESSED"))).get(0).reviewState());
    }

    @Test
    void aReadOnlyFilesystemGivesADiskCardCappedToAttention() {
        FindingRow ro = row("fs.readonly", "sda1", 1);
        List<Card> out = cards(List.of(ro));
        assertEquals(1, out.size());
        Card c = out.get(0);
        assertEquals("card.disk", c.cardId());
        assertEquals("ATTENTION", c.severity());
        assertEquals(List.of("PROVISIONAL_CAP"), c.labels());
        assertEquals(LogScenarioCards.RULE_FS_READONLY, c.severityRule());
        assertEquals("1", value(c, "Read-only filesystem lines"));
        assertEquals("disk context not read", value(c, "Disk context"));
        assertEquals(LogScenarioCards.DISK_ACTION, c.actionText());
        assertEquals(List.of(ro.findingId()), c.findingIds());
    }

    /** The stored bucket is one device-local hour (LogEvidenceExtractor header comment, design 3.4 rule 1): peak 3 proves 3 in 1 h. */
    @Test
    void ioErrorPeakOfTwoGivesNoCardAndThreeGivesOne() {
        assertTrue(cards(List.of(row(DEVICE, "io.error", "sda", 50, 2, "EVALUATED", "OPEN"))).isEmpty(), "50 lines spread over hours prove nothing");
        List<Card> out = cards(List.of(row(DEVICE, "io.error", "sda", 3, 3, "EVALUATED", "OPEN")));
        assertEquals(1, out.size());
        assertEquals("ATTENTION", out.get(0).severity());
        assertEquals(LogScenarioCards.RULE_IO_ERROR, out.get(0).severityRule());
        assertTrue(out.get(0).labels().isEmpty());
        assertEquals("3 (most in one device-local hour: 3)", value(out.get(0), "io.error lines, device token sda"));
    }

    @Test
    void twoDevicesNeverMix() {
        List<Card> out = cards(List.of(row("FW-TANGO-04", "hw.edac.ce", "DIMM_A1", 6), row("FW-JULIET-06", "hw.edac.ce", "DIMM_A1", 6),
                row("FW-JULIET-06", "hw.edac.ue", "DIMM_A1", 1)));
        assertEquals(1, out.size(), "6 + 6 CE lines of two devices are not 12");
        assertEquals("FW-JULIET-06", out.get(0).deviceId());
        assertEquals("6", value(out.get(0), "CE lines (hw.edac.ce) on slot DIMM_A1"));
    }

    @Test
    void orderIsDeterministicAndIndependentOfTheRowOrder() {
        List<FindingRow> rows = new ArrayList<>(List.of(row("hw.edac.ce", "DIMM_A1", 12), row("hw.edac.ce", "DIMM_B2", 3),
                row("hw.edac.ue", "DIMM_A1", 1), row("hw.mce", "", 2), row("fs.readonly", "sda1", 1), row("io.error", "sda", 9),
                row("FW-JULIET-06", "hw.edac.ce", "DIMM_C3", 11, 1, "EVALUATED", "OPEN")));
        List<Map<String, Object>> baseline = maps(cards(rows));
        assertEquals(List.of("FW-JULIET-06", "FW-TANGO-04", "FW-TANGO-04"), baseline.stream().map(m -> (String) m.get("device_id")).toList());
        assertEquals(List.of("card.memory.dimm", "card.disk"), baseline.subList(1, 3).stream().map(m -> (String) m.get("card_id")).toList());
        for (int seed = 0; seed < 20; seed++) {
            List<FindingRow> shuffled = new ArrayList<>(rows);
            Collections.shuffle(shuffled, new Random(seed));
            assertEquals(baseline, maps(cards(shuffled)));
        }
    }

    @Test
    void theCardMapUsesTheNeighbourFieldNamesAndCarriesNoRawText() {
        Map<String, Object> m = cards(List.of(row("hw.edac.ce", "DIMM_A1", 12))).get(0).toMap();
        assertEquals(List.of("card_id", "name", "device_id", "window_day", "state", "severity", "severity_rule", "provenance", "labels",
                "evidence", "action_text", "finding_ids", "review_state", "reason", "suppression", "suppression_not_applied", "suppression_note"),
                List.copyOf(m.keySet()));
        assertFalse(m.toString().contains("raw"));
        assertEquals("2026-11-24", m.get("window_day"));
    }

    private static List<Map<String, Object>> maps(List<Card> cards) {
        return cards.stream().map(Card::toMap).toList();
    }

    // ------------------------------------------------------------ operator thresholds (V384)

    private static List<Card> cards(List<FindingRow> rows, LogScenarioCards.Thresholds thresholds) {
        return LogScenarioCards.derive(rows, Lookups.NONE, thresholds);
    }

    @Test
    void nineCorrectedErrorsRaiseNothingAtTheDefaultAndAttentionAtAThresholdOfFive() {
        List<FindingRow> rows = List.of(row("hw.edac.ce", "DIMM_A1", 9));
        assertTrue(cards(rows, LogScenarioCards.Thresholds.DEFAULTS).isEmpty());
        List<Card> out = cards(rows, new LogScenarioCards.Thresholds(5, 3));
        assertEquals(1, out.size());
        Card c = out.get(0);
        assertEquals("ATTENTION", c.severity());
        assertEquals(LogScenarioCards.RULE_CE_THRESHOLD, c.severityRule());
        assertEquals(List.of(LogScenarioCards.THRESHOLD_CHANGED_LABEL), c.labels());
        assertEquals("threshold 5", value(c, "Threshold: CE lines"));
    }

    @Test
    void aCorrectedErrorCountExactlyAtTheThresholdRaisesAndOneBelowDoesNot() {
        LogScenarioCards.Thresholds t = new LogScenarioCards.Thresholds(7, 3);
        assertEquals(1, cards(List.of(row("hw.edac.ce", "DIMM_A1", 7)), t).size());
        assertTrue(cards(List.of(row("hw.edac.ce", "DIMM_A1", 6)), t).isEmpty());
        assertTrue(cards(List.of(row("hw.edac.ce", "DIMM_A1", 10)), new LogScenarioCards.Thresholds(11, 3)).isEmpty(),
                "a raised threshold hides what the default raised");
    }

    @Test
    void anUncorrectedErrorAndAReadOnlyFilesystemRaiseAtAnyThreshold() {
        for (LogScenarioCards.Thresholds t : List.of(new LogScenarioCards.Thresholds(1000, 100), new LogScenarioCards.Thresholds(2, 1))) {
            Card ue = cards(List.of(row("hw.edac.ue", "DIMM_A1", 1)), t).get(0);
            assertEquals(LogScenarioCards.RULE_UE, ue.severityRule());
            Card ro = cards(List.of(row("fs.readonly", "sda1", 1)), t).get(0);
            assertEquals(LogScenarioCards.RULE_FS_READONLY, ro.severityRule());
        }
    }

    @Test
    void twoIoErrorsInOneHourRaiseNothingAtTheDefaultAndRaiseAtTwo() {
        List<FindingRow> rows = List.of(row(DEVICE, "io.error", "sda", 2, 2, "EVALUATED", "OPEN"));
        assertTrue(cards(rows, LogScenarioCards.Thresholds.DEFAULTS).isEmpty());
        Card c = cards(rows, new LogScenarioCards.Thresholds(10, 2)).get(0);
        assertEquals("card.disk", c.cardId());
        assertEquals(LogScenarioCards.RULE_IO_ERROR_THRESHOLD, c.severityRule());
        assertEquals(List.of(LogScenarioCards.THRESHOLD_CHANGED_LABEL), c.labels());
        assertEquals("threshold 2", value(c, "Threshold: io.error"));
    }

    @Test
    void theNewRuleWordAndTheLabelAppearOnlyAtANonDefaultThreshold() {
        Card ce = cards(List.of(row("hw.edac.ce", "DIMM_A1", 10)), LogScenarioCards.Thresholds.DEFAULTS).get(0);
        assertEquals(LogScenarioCards.RULE_CE, ce.severityRule());
        assertTrue(ce.labels().isEmpty());
        assertEquals("threshold 10", value(ce, "Threshold: CE lines"));
        Card io = cards(List.of(row(DEVICE, "io.error", "sda", 3, 3, "EVALUATED", "OPEN")), LogScenarioCards.Thresholds.DEFAULTS).get(0);
        assertEquals(LogScenarioCards.RULE_IO_ERROR, io.severityRule());
        assertTrue(io.labels().isEmpty());
        assertEquals("threshold 3", value(io, "Threshold: io.error"));
        assertTrue(cards(List.of(row("hw.edac.ce", "DIMM_A1", 10)), new LogScenarioCards.Thresholds(10, 4)).get(0).labels().isEmpty(),
                "a changed io threshold leaves the memory card as the default");
    }

    @Test
    void theCapLabelAndTheThresholdLabelTravelTogetherAndTheCapStillHolds() {
        Card c = cards(List.of(row("fs.readonly", "sda1", 1)), new LogScenarioCards.Thresholds(10, 5)).get(0);
        assertEquals("ATTENTION", c.severity(), "the PROVISIONAL cap holds at any threshold");
        assertEquals(List.of(LogScenarioCards.CAP_LABEL, LogScenarioCards.THRESHOLD_CHANGED_LABEL), c.labels());
    }

    @Test
    void theOldAndTheNewRuleWordsAreBothInTheClosedList() {
        assertTrue(LogScenarioCards.RULE_WORDS.containsAll(List.of(LogScenarioCards.RULE_CE, LogScenarioCards.RULE_CE_THRESHOLD,
                LogScenarioCards.RULE_IO_ERROR, LogScenarioCards.RULE_IO_ERROR_THRESHOLD, LogScenarioCards.RULE_UE,
                LogScenarioCards.RULE_FS_READONLY)));
        assertEquals("CE_AT_LEAST_10_ON_ONE_SLOT_IN_24H", LogScenarioCards.RULE_CE, "the stored word of the default is unchanged");
        assertEquals("IO_ERROR_AT_LEAST_3_IN_1H", LogScenarioCards.RULE_IO_ERROR);
    }

    @Test
    void aNullThresholdSetIsTheDefaultsAndTheTuningMapsToThresholds() {
        assertEquals(1, LogScenarioCards.derive(List.of(row("hw.edac.ce", "DIMM_A1", 10)), Lookups.NONE, null).size());
        assertEquals(new LogScenarioCards.Thresholds(10, 3), LogScenarioCards.Thresholds.of(null));
        assertEquals(new LogScenarioCards.Thresholds(5, 2), LogScenarioCards.Thresholds.of(
                new com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Tuning(3, 1, 5, 20, 1, 500, 5, 2)));
    }

    // ------------------------------------------------------------ the card as a suppression sees it (design 7.3, 2026-12-13)

    @Test
    void aRaisedCardNamesTheFindingsItsRaiseRestsOnAndNotTheContextRows() {
        FindingRow ce = row("hw.edac.ce", "DIMM_A1", 12);
        FindingRow low = row("hw.edac.ce", "DIMM_B2", 3);
        FindingRow mce = row("hw.mce", "", 4);
        Card c = cards(List.of(ce, low, mce)).get(0);
        assertEquals(List.of(ce.findingId()), c.triggerIds(), "only the CE row at or above the threshold raised the card");
        assertTrue(c.findingIds().containsAll(List.of(ce.findingId(), low.findingId(), mce.findingId())));
        assertEquals(c.triggerIds(), c.raisedBy());
        assertNull(c.suppression());
        assertFalse(c.suppressionNotApplied());
        assertEquals(List.of("card.memory.dimm", "card.disk"), LogScenarioCards.derivedCardIds());
    }

    @Test
    void aCardBuiltWithoutTriggerIdsReadsAllItsFindingsAsTheRaise() {
        Card c = new Card("card.disk", "Disk", DEVICE, DAY, "ATTENTION", "IO_ERROR_AT_LEAST_3_IN_1H", "PROVISIONAL", List.of(), List.of(), null,
                List.of("f-1", "f-2"), "RAISED", null, "OPEN");
        assertEquals(List.of("f-1", "f-2"), c.raisedBy());
    }

    @Test
    void theCardMapAlwaysCarriesTheSuppressionFieldsAndTheNotAppliedSentenceOnlyWhenItApplies() {
        Card plain = cards(List.of(row("hw.edac.ce", "DIMM_A1", 12))).get(0);
        Map<String, Object> m = plain.toMap();
        assertTrue(m.containsKey("suppression") && m.get("suppression") == null);
        assertEquals(false, m.get("suppression_not_applied"));
        assertNull(m.get("suppression_note"));
        Map<String, Object> notApplied = plain.withSuppressionNotApplied().toMap();
        assertEquals(true, notApplied.get("suppression_not_applied"));
        assertEquals(LogCardSuppressions.NOT_APPLIED_NOTE, notApplied.get("suppression_note"));
        assertEquals("OPEN", notApplied.get("review_state"), "the review state of the findings is kept");
        Card held = plain.suppressedBy(Map.of("suppression_id", "s-1", "reason", "r", "expires_at", "2026-12-01T00:00:00Z", "acknowledged", false));
        assertEquals("SUPPRESSED", held.toMap().get("review_state"));
        assertEquals("RAISED", held.state(), "the card is still derived");
        assertEquals(plain.findingIds(), held.findingIds());
    }
}
