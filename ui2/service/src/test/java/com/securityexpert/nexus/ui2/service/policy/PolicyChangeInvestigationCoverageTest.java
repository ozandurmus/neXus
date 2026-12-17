package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.PolicyChangeInvestigation.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeActorRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeInvestigationAccessRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeRepository.InvestigationRead;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeRepository.InvestigationRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeRepository.LedgerEntry;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeRepository.LedgerRead;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.Test;

/**
 * Slice 2 part 1 of POLICY_CHANGE_INVESTIGATION_CONTRACT_2026_12_16.md (FROZEN): the completeness statement from the capture
 * ledger (section 10.1), the coverage panel and its statement wording per state (section 11), and the masked projection of the new
 * coverage keys. Every evaluation takes the range as a parameter; no clock is read. Synthetic values only.
 */
class PolicyChangeInvestigationCoverageTest {
    private static final Instant START = Instant.parse("2026-06-01T00:00:00Z"), END = Instant.parse("2026-06-02T00:00:00Z");
    private static final String UUID_A = "uuid:11111111-0000-4000-8000-0000000000a1";
    private static long ids = 1;

    private static LedgerEntry diffed(String collected, String previous) {
        return new LedgerEntry(ids++, collected, previous, DIFFED, List.of(), 1, 0, 0, List.of());
    }

    private static LedgerEntry skipped(String collected, String... reasons) {
        return new LedgerEntry(ids++, collected, null, SKIPPED_FAILURES, List.of(reasons), 0, 0, 0, List.of());
    }

    private static LedgerRead ledger(String ledgerStart, LedgerEntry... entries) {
        return new LedgerRead(ledgerStart, DIFFED, List.of(entries), false);
    }

    private static final String EARLY = "2026-05-01T00:00:00.000000Z";

    // ---------------------------------------------------------------- section 10.1 rule

    @Test void anUnbrokenDiffedChainSpanningTheRangeIsComplete() {
        var c = ledgerCoverage(ledger(EARLY,
            diffed("2026-06-01T06:00:00.000000Z", "2026-05-31T18:00:00.000000Z"),
            diffed("2026-06-01T18:00:00.000000Z", "2026-06-01T06:00:00.000000Z"),
            diffed("2026-06-02T06:00:00.000000Z", "2026-06-01T18:00:00.000000Z")), START, END);
        assertEquals(COMPLETE, c.completeness());
        assertEquals(List.of(), c.reasons());
        assertEquals(3L, c.skipsAndAmbiguousKeys().get("captures"));
        assertEquals(0L, c.skipsAndAmbiguousKeys().get("skippedCaptures"));
        assertEquals(START.toString(), c.skipsAndAmbiguousKeys().get("coveredFrom"));
        // a baseline collected exactly at the start still spans it; the capture exactly at the end closes it
        assertEquals(COMPLETE, ledgerCoverage(ledger(EARLY,
            diffed("2026-06-01T06:00:00.000000Z", "2026-06-01T00:00:00.000000Z"),
            diffed("2026-06-02T00:00:00.000000Z", "2026-06-01T06:00:00.000000Z")), START, END).completeness());
    }

    @Test void aBrokenChainIsIncomplete() {
        var gap = ledgerCoverage(ledger(EARLY,
            diffed("2026-06-01T06:00:00.000000Z", "2026-05-31T18:00:00.000000Z"),
            diffed("2026-06-01T18:00:00.000000Z", "2026-06-01T05:00:00.000000Z"),
            diffed("2026-06-02T06:00:00.000000Z", "2026-06-01T18:00:00.000000Z")), START, END);
        assertEquals(INCOMPLETE, gap.completeness());
        assertEquals(List.of(CHAIN_BROKEN), gap.reasons());
        var lateBaseline = ledgerCoverage(ledger(EARLY,
            diffed("2026-06-01T06:00:00.000000Z", "2026-06-01T01:00:00.000000Z"),
            diffed("2026-06-02T06:00:00.000000Z", "2026-06-01T06:00:00.000000Z")), START, END);
        assertEquals(List.of(CHAIN_BROKEN), lateBaseline.reasons(), "the first capture must be diffed against a baseline at or before the start");
        var unknown = ledgerCoverage(ledger(EARLY,
            diffed("2026-06-01T06:00:00.000000Z", null),
            diffed("2026-06-02T06:00:00.000000Z", "2026-06-01T06:00:00.000000Z")), START, END);
        assertEquals(List.of(BASELINE_TIME_UNKNOWN), unknown.reasons());
        var open = ledgerCoverage(ledger(EARLY,
            diffed("2026-06-01T06:00:00.000000Z", "2026-05-31T18:00:00.000000Z")), START, END);
        assertEquals(List.of(NO_CAPTURE_AT_OR_AFTER_RANGE_END), open.reasons(), "the range end is not observed yet");
        assertEquals(INCOMPLETE, ledgerCoverage(ledger(EARLY), START, END).completeness());
    }

    @Test void aSkippedCaptureIsIncompleteAndCountedWithItsReasons() {
        var c = ledgerCoverage(ledger(EARLY,
            diffed("2026-06-01T06:00:00.000000Z", "2026-05-31T18:00:00.000000Z"),
            skipped("2026-06-01T12:00:00.000000Z", "COLLECTION_PENDING"),
            skipped("2026-06-01T15:00:00.000000Z", "COLLECTION_PENDING", "TIMEOUT"),
            // a skip writes no baseline: the next capture is diffed against the last written one, which is no chain break
            diffed("2026-06-02T06:00:00.000000Z", "2026-06-01T06:00:00.000000Z")), START, END);
        assertEquals(INCOMPLETE, c.completeness());
        assertEquals(List.of(SKIPPED_CAPTURE), c.reasons());
        assertEquals(2L, c.skipsAndAmbiguousKeys().get("skippedCaptures"));
        assertEquals(Map.of("COLLECTION_PENDING", 2L, "TIMEOUT", 1L), c.skipsAndAmbiguousKeys().get("skipReasons"));
    }

    @Test void anAmbiguousKeyOrAnUncomparedNatPartIsIncomplete() {
        var ambiguous = ledgerCoverage(ledger(EARLY,
            new LedgerEntry(ids++, "2026-06-01T06:00:00.000000Z", "2026-05-31T18:00:00.000000Z", DIFFED, List.of(), 0, 2, 3, List.of(UUID_A)),
            diffed("2026-06-02T06:00:00.000000Z", "2026-06-01T06:00:00.000000Z")), START, END);
        assertEquals(List.of(AMBIGUOUS_KEYS), ambiguous.reasons());
        assertEquals(1L, ambiguous.skipsAndAmbiguousKeys().get("capturesWithAmbiguousKeys"));
        assertEquals(3L, ambiguous.skipsAndAmbiguousKeys().get("ambiguousKeysMax"));
        assertEquals(List.of(UUID_A), ambiguous.skipsAndAmbiguousKeys().get("ambiguousUuidKeys"));
        var nat = ledgerCoverage(ledger(EARLY,
            new LedgerEntry(ids++, "2026-06-01T06:00:00.000000Z", "2026-05-31T18:00:00.000000Z", DIFFED,
                List.of(NAT_PART_NOT_COMPARED, "VENDOR_NAME_NOT_UNIQUE"), 1, 0, 0, List.of()),
            diffed("2026-06-02T06:00:00.000000Z", "2026-06-01T06:00:00.000000Z")), START, END);
        assertEquals(List.of(NAT_PART_NOT_COMPARED), nat.reasons());
        // an advisory reason alone (hit counters) does not make a capture incomplete
        var advisory = ledgerCoverage(ledger(EARLY,
            new LedgerEntry(ids++, "2026-06-01T06:00:00.000000Z", "2026-05-31T18:00:00.000000Z", DIFFED,
                List.of("POLICY_HITS_UNAVAILABLE"), 1, 0, 0, List.of()),
            diffed("2026-06-02T06:00:00.000000Z", "2026-06-01T06:00:00.000000Z")), START, END);
        assertEquals(COMPLETE, advisory.completeness());
    }

    @Test void aFirstCaptureInsideTheRangeIsIncomplete() {
        var c = ledgerCoverage(new LedgerRead(EARLY, FIRST_CAPTURE, List.of(
            new LedgerEntry(ids++, "2026-06-01T06:00:00.000000Z", null, FIRST_CAPTURE, List.of(), 4, 0, 0, List.of()),
            diffed("2026-06-02T06:00:00.000000Z", "2026-06-01T06:00:00.000000Z")), false), START, END);
        assertEquals(List.of(FIRST_CAPTURE_IN_RANGE), c.reasons());
    }

    @Test void rangesBeforeTheLedgerAreNotProven() {
        var none = ledgerCoverage(new LedgerRead(null, null, List.of(), false), START, END);
        assertEquals(NOT_PROVEN, none.completeness());
        assertEquals(List.of(LEDGER_NOT_STARTED), none.reasons());
        assertNull(none.skipsAndAmbiguousKeys());
        assertEquals(NOT_PROVEN, ledgerCoverage(null, START, END).completeness());
        // the ledger starts inside the range: NOT_PROVEN, with the facts of the part it covers
        var partial = ledgerCoverage(ledger("2026-06-01T12:00:00.000000Z",
            diffed("2026-06-01T12:00:00.000000Z", "2026-05-31T18:00:00.000000Z"),
            diffed("2026-06-02T06:00:00.000000Z", "2026-06-01T12:00:00.000000Z")), START, END);
        assertEquals(NOT_PROVEN, partial.completeness());
        assertEquals(List.of(RANGE_BEFORE_LEDGER), partial.reasons());
        assertEquals("2026-06-01T12:00:00Z", partial.skipsAndAmbiguousKeys().get("coveredFrom"));
        // the ledger starts after the range: nothing covered
        assertNull(ledgerCoverage(ledger("2026-06-05T00:00:00.000000Z",
            diffed("2026-06-05T00:00:00.000000Z", "2026-05-31T18:00:00.000000Z")), START, END).skipsAndAmbiguousKeys());
        // a read that hit its limit proves nothing
        var limited = ledgerCoverage(new LedgerRead(EARLY, DIFFED, List.of(diffed("2026-06-01T06:00:00.000000Z", "2026-05-31T18:00:00.000000Z")), true),
            START, END);
        assertEquals(NOT_PROVEN, limited.completeness());
        assertEquals(List.of(LEDGER_READ_LIMIT), limited.reasons());
    }

    @Test void theStatementWordingPerState() {
        assertEquals(NO_CHANGES_COMPLETE, statement(COMPLETE, true, true, true));
        assertEquals(NO_RECORDED_CHANGES_COMPLETENESS_NOT_PROVEN, statement(COMPLETE, false, true, true), "snapshot misses rules");
        assertEquals(NO_RECORDED_CHANGES_COMPLETENESS_NOT_PROVEN, statement(COMPLETE, true, true, false), "rows exist but are filtered out");
        assertEquals(NO_RECORDED_CHANGES_COMPLETENESS_NOT_PROVEN, statement(INCOMPLETE, true, true, true));
        assertEquals(NO_RECORDED_CHANGES_COMPLETENESS_NOT_PROVEN, statement(NOT_PROVEN, true, true, true));
        assertEquals(RECORDED_CHANGES_COMPLETE, statement(COMPLETE, true, false, false));
        assertEquals(RECORDED_CHANGES_COMPLETENESS_NOT_PROVEN, statement(INCOMPLETE, true, false, false));
        assertEquals(COMPLETE, weakest(List.of(COMPLETE, COMPLETE)));
        assertEquals(NOT_PROVEN, weakest(List.of(COMPLETE, NOT_PROVEN)));
        assertEquals(NOT_PROVEN, weakest(List.of(COMPLETE, "UNSUPPORTED")), "UNSUPPORTED is never complete");
        assertEquals(INCOMPLETE, weakest(List.of(NOT_PROVEN, INCOMPLETE, COMPLETE)));
    }

    // ---------------------------------------------------------------- the coverage panel through the service

    private final PolicyChangeRepository history = mock(PolicyChangeRepository.class);
    private final TopologyNamePseudonymizer names = new TopologyNamePseudonymizer(new byte[32]);
    private final SubnetPreservingIpMasker ips = new SubnetPreservingIpMasker(new byte[32]);
    private final PolicyChangeInvestigationService service = new PolicyChangeInvestigationService(history, mock(PolicyChangeActorRepository.class),
        mock(PolicyChangeInvestigationAccessRepository.class), new ObjectMapper(), names, ips, new byte[32]);

    private static PolicyChangeRepository.Coverage cp(String id, boolean gapped, List<String> reasons, String captureOutcome) {
        return new PolicyChangeRepository.Coverage(id, "{\"vendor\":\"CP\",\"name\":\"POLICY-SYN-A\",\"sourceId\":\"src-1\",\"containerId\":\"dom-1\"}",
            "2026-06-02T06:00:00.000000Z", gapped, reasons, "2026-05-01T00:00:00.000000Z", "2026-06-01T06:00:00.000000Z", 0, captureOutcome);
    }

    private static LedgerRead complete() {
        return ledger(EARLY, diffed("2026-06-01T06:00:00.000000Z", "2026-05-31T18:00:00.000000Z"),
            diffed("2026-06-02T06:00:00.000000Z", "2026-06-01T06:00:00.000000Z"));
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> coverage(List<String> policies) {
        var request = PolicyChangeInvestigation.parse("2026-06-01T00:00", "2026-06-02T00:00", "UTC", policies, List.of(), null, null, null, null, null, false);
        return (Map<String, Object>) service.run(request).body().get("coverage");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> policy(Map<String, Object> coverage, int index) {
        return ((List<Map<String, Object>>) coverage.get("policies")).get(index);
    }

    @Test void aCompleteRangeWithoutRowsSaysNoChangesAndNothingElseDoes() {
        when(history.coverage(any(), any(), any())).thenReturn(Map.of("p-cp", cp("p-cp", false, List.of("POLICY_HITS_UNAVAILABLE"), DIFFED)));
        when(history.ledger(any(), any(), any())).thenReturn(Map.of("p-cp", complete()));
        when(history.investigationRows(any(), any(), any(), any(), anyBoolean(), anyInt())).thenReturn(new InvestigationRead(List.of(), 0, 0));
        var c = coverage(List.of("p-cp"));
        assertEquals(COMPLETE, c.get("completeness"));
        assertEquals(NO_CHANGES_COMPLETE, c.get("statement"));
        assertEquals(COMPLETE, policy(c, 0).get("completeness"));
        assertEquals("CAPTURING", policy(c, 0).get("historyCapture"), "an advisory failure no longer blocks capture (PCI-Q4)");
        assertTrue(policy(c, 0).get("skipsAndAmbiguousKeys") instanceof Map);

        // an UNSUPPORTED policy in scope: never "no changes"
        var withUnsupported = coverage(List.of("p-cp", "p-asa"));
        assertEquals("UNSUPPORTED", policy(withUnsupported, 1).get("completeness"));
        assertEquals(NOT_PROVEN, withUnsupported.get("completeness"));
        assertEquals(NO_RECORDED_CHANGES_COMPLETENESS_NOT_PROVEN, withUnsupported.get("statement"));
        var onlyUnsupported = coverage(List.of("p-asa"));
        assertNotEquals(NO_CHANGES_COMPLETE, onlyUnsupported.get("statement"));

        // the last snapshot misses rules: complete ledger, still no "no changes"
        when(history.coverage(any(), any(), any())).thenReturn(Map.of("p-cp", cp("p-cp", true, List.of("COLLECTION_PENDING"), SKIPPED_FAILURES)));
        var gapped = coverage(List.of("p-cp"));
        assertEquals(NO_RECORDED_CHANGES_COMPLETENESS_NOT_PROVEN, gapped.get("statement"));
        assertEquals("HISTORY_NOT_CAPTURED", policy(gapped, 0).get("historyCapture"));

        // a skipped capture in the range
        when(history.coverage(any(), any(), any())).thenReturn(Map.of("p-cp", cp("p-cp", false, List.of(), DIFFED)));
        when(history.ledger(any(), any(), any())).thenReturn(Map.of("p-cp", ledger(EARLY,
            diffed("2026-06-01T06:00:00.000000Z", "2026-05-31T18:00:00.000000Z"), skipped("2026-06-01T09:00:00.000000Z", "TIMEOUT"),
            diffed("2026-06-02T06:00:00.000000Z", "2026-06-01T06:00:00.000000Z"))));
        var skip = coverage(List.of("p-cp"));
        assertEquals(INCOMPLETE, skip.get("completeness"));
        assertEquals(List.of(SKIPPED_CAPTURE), policy(skip, 0).get("completenessReasons"));
        assertEquals(NO_RECORDED_CHANGES_COMPLETENESS_NOT_PROVEN, skip.get("statement"));

        // before the ledger existed (no ledger rows read): the slice 1 wording
        when(history.ledger(any(), any(), any())).thenReturn(Map.of());
        var preLedger = coverage(List.of("p-cp"));
        assertEquals(NOT_PROVEN, preLedger.get("completeness"));
        assertEquals(NOT_PROVEN, policy(preLedger, 0).get("skipsAndAmbiguousKeys"));
        assertEquals(NO_RECORDED_CHANGES_COMPLETENESS_NOT_PROVEN, preLedger.get("statement"));
    }

    @Test void aRowWithALedgerBoundIsPlacedExactlyAndRecordedChangesInACompleteRangeSaySo() {
        when(history.coverage(any(), any(), any())).thenReturn(Map.of("p-cp", cp("p-cp", false, List.of(), DIFFED)));
        when(history.ledger(any(), any(), any())).thenReturn(Map.of("p-cp", complete()));
        var row = new InvestigationRow(40, "p-cp", "rule-40", UUID_A, false, "removed", false, "2026-06-01T06:00:00.000000Z", null, null, null,
            "[{\"field\":\"action\",\"before\":\"Accept\",\"after\":null}]", "2026-05-30T06:00:00.000000Z", null, "2026-05-31T18:00:00.000000Z");
        when(history.investigationRows(any(), any(), any(), any(), anyBoolean(), anyInt())).thenReturn(new InvestigationRead(List.of(row), 1, 0));
        var request = PolicyChangeInvestigation.parse("2026-06-01T00:00", "2026-06-02T00:00", "UTC", List.of("p-cp"), List.of(), null, null, null, null, null, false);
        var body = service.run(request).body();
        @SuppressWarnings("unchecked") var out = ((List<Map<String, Object>>) body.get("rows")).get(0);
        assertEquals(LOWER_BOUND_EXACT, out.get("lowerBoundBasis"));
        @SuppressWarnings("unchecked") var window = (Map<String, Object>) out.get("eventWindow");
        assertEquals("2026-05-31T18:00:00Z", window.get("after"));
        @SuppressWarnings("unchecked") var c = (Map<String, Object>) body.get("coverage");
        assertEquals(RECORDED_CHANGES_COMPLETE, c.get("statement"));
        // the masked projection keeps the exact bound word
        String masked = service.respond(service.run(request), true).body().toString();
        assertTrue(masked.contains(LOWER_BOUND_EXACT));
    }

    // ---------------------------------------------------------------- the masked projection of the new keys

    @Test void theNewCoverageKeysAreClosedWordsNumbersAndOpaqueUuidKeys() {
        Map<String, Object> facts = new LinkedHashMap<>();
        facts.put("coveredFrom", "2026-06-01T00:00:00Z");
        facts.put("captures", 4L);
        facts.put("skippedCaptures", 1L);
        facts.put("skipReasons", Map.of("TIMEOUT", 1L, "free text from edge-syn-host-01", 2L));
        facts.put("capturesWithAmbiguousKeys", 1L);
        facts.put("ambiguousKeysMax", 2L);
        facts.put("ambiguousUuidKeys", List.of(UUID_A, "name:[\"Shared\",\"Layer\",\"RULE-SYN-SECRETNAME\"]"));
        facts.put("ambiguousUuidKeysMore", 0L);
        facts.put("ledgerReadLimited", false);
        facts.put("debugNote", "192.0.2.44");
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("policyId", "p-cp");
        p.put("status", "READ");
        p.put("completeness", COMPLETE);
        p.put("completenessReasons", List.of(SKIPPED_CAPTURE, "SOMETHING_NEW"));
        p.put("skipsAndAmbiguousKeys", facts);
        Map<String, Object> other = new LinkedHashMap<>();
        other.put("skipsAndAmbiguousKeys", "edge-syn-host-01");
        other.put("completeness", "UNSUPPORTED");
        Map<String, Object> coverage = new LinkedHashMap<>();
        coverage.put("completeness", COMPLETE);
        coverage.put("statement", NO_CHANGES_COMPLETE);
        coverage.put("policies", List.of(p, other));
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("lowerBoundBasis", LOWER_BOUND_EXACT);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("coverage", coverage);
        body.put("rows", List.of(row));

        var masked = PolicyChangeInvestigationPrivacy.mask(body, names, ips);
        @SuppressWarnings("unchecked") var mc = (Map<String, Object>) masked.get("coverage");
        assertEquals(COMPLETE, mc.get("completeness"));
        assertEquals(NO_CHANGES_COMPLETE, mc.get("statement"));
        var mp = policy(mc, 0);
        assertEquals(COMPLETE, mp.get("completeness"));
        assertEquals(List.of(SKIPPED_CAPTURE, "UNKNOWN"), mp.get("completenessReasons"));
        @SuppressWarnings("unchecked") var mf = (Map<String, Object>) mp.get("skipsAndAmbiguousKeys");
        assertEquals(4L, mf.get("captures"));
        assertEquals("2026-06-01T00:00:00Z", mf.get("coveredFrom"));
        assertEquals(Map.of("TIMEOUT", 1L, "UNKNOWN", 2L), mf.get("skipReasons"), "a reason that is not a code word is counted, never shown");
        @SuppressWarnings("unchecked") var keys = (List<String>) mf.get("ambiguousUuidKeys");
        assertEquals(UUID_A, keys.get(0), "a uuid: key is an opaque id and passes");
        assertFalse(keys.get(1).contains("RULE-SYN-SECRETNAME"), "a name key would carry a rule name: pseudonym");
        assertFalse(mf.containsKey("debugNote"), "an unregistered key is withheld");
        assertEquals("UNKNOWN", policy(mc, 1).get("skipsAndAmbiguousKeys"), "a string other than NOT_PROVEN is never passed");
        assertEquals("UNSUPPORTED", policy(mc, 1).get("completeness"));
        String text = masked.toString();
        assertFalse(text.contains("edge-syn-host-01") || text.contains("192.0.2.44"));
        @SuppressWarnings("unchecked") var mr = ((List<Map<String, Object>>) masked.get("rows")).get(0);
        assertEquals(LOWER_BOUND_EXACT, mr.get("lowerBoundBasis"));
    }
}
