package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.service.policy.PolicyInsightsObservedNarrower.CellFacts;
import com.securityexpert.nexus.ui2.service.policy.PolicyInsightsObservedNarrower.CellState;
import com.securityexpert.nexus.ui2.service.policy.PolicyInsightsObservedNarrower.Candidate;
import com.securityexpert.nexus.ui2.service.policy.PolicyInsightsObservedNarrower.Dimension;
import com.securityexpert.nexus.ui2.service.policy.PolicyInsightsObservedNarrower.Kind;
import com.securityexpert.nexus.ui2.service.policy.PolicyInsightsObservedNarrower.LedgerState;
import com.securityexpert.nexus.ui2.service.policy.PolicyInsightsObservedNarrower.Range;
import com.securityexpert.nexus.ui2.service.policy.PolicyInsightsObservedNarrower.RuleFacts;

/**
 * I14 "Observed narrower" decisions (amendment section 12, ROU-L9; design 6.2) over synthetic ranges: 192.0.2.0/24 and
 * 198.51.100.0/24. The facts are what the caller holds; nothing here reads a store or a clock.
 */
class PolicyInsightsObservedNarrowerTest {
    static long ip(String a) {
        long out = 0;
        for (String p : a.split("\\.")) out = (out << 8) | Integer.parseInt(p);
        return out;
    }
    static Range host(String a) { return new Range(ip(a), ip(a)); }
    static Range block(String first, String last) { return new Range(ip(first), ip(last)); }

    static CellFacts source(boolean any, List<Range> content, List<Range> observed, int days, boolean tooDiverse, List<Candidate> candidates) {
        return new CellFacts(Dimension.SOURCE, true, any, content, 1, observed, days, tooDiverse, candidates);
    }
    static CellFacts quiet(Dimension dimension) {
        // A cell that equals what was observed: nothing to narrow, never a reason for the rule.
        return new CellFacts(dimension, true, false, List.of(new Range(5, 5)), 1, List.of(new Range(5, 5)), 40, false, List.of());
    }
    static RuleFacts rule(String level, LedgerState state, CellFacts... cells) {
        return new RuleFacts("rule-key-1", level, state, List.of(cells));
    }
    static RuleFacts highSource(CellFacts source) {
        return rule("High", LedgerState.LOGGED, source, quiet(Dimension.DESTINATION), quiet(Dimension.SERVICE));
    }
    static final List<Range> WIDE = List.of(block("192.0.2.0", "192.0.2.255"));

    @Test void aHighRuleWithEnoughDaysGivesI14WithTheContractWordingAndTheWindowSentence() {
        var result = PolicyInsightsObservedNarrower.evaluate(highSource(source(false, WIDE, List.of(host("192.0.2.8"), host("192.0.2.10")), 41, false, List.of())));
        assertEquals(Kind.FINDING, result.kind());
        var finding = result.finding();
        assertEquals("I14", finding.type());
        assertEquals("SUPPORTED", finding.grade(), "never PROVEN");
        assertEquals("Not seen in the covered period. This is not proof that the object is unused.", finding.evidence());
        assertEquals("Observed on 41 days of the last 90.", finding.window());
        assertEquals(41, finding.observedDays()); assertEquals(90, finding.windowDays());
        var cell = finding.cells().get(0);
        assertEquals(CellState.NARROWABLE, cell.state());
        assertEquals(List.of("192.0.2.8/32", "192.0.2.10/32"), cell.entries());
        assertEquals(2, cell.narrowToEntries()); assertEquals(2, cell.observedEntries()); assertEquals(1, cell.currentEntries());
        assertEquals(CellState.NOT_BROADER, finding.cells().get(1).state());
        assertTrue(PolicyInsightsObservedNarrower.isWindowSentence(finding.window()));
        assertFalse(PolicyInsightsObservedNarrower.isWindowSentence("Observed on 41 days of the last 91."));
    }

    @Test void anAnyCellNarrowsToTheObservedValuesNeverBeyond() {
        var result = PolicyInsightsObservedNarrower.evaluate(highSource(source(true, List.of(), List.of(host("198.51.100.8")), 30, false, List.of())));
        assertEquals(Kind.FINDING, result.kind());
        assertEquals(List.of("198.51.100.8/32"), result.finding().cells().get(0).entries());
    }

    @Test void underThirtyDaysIsUnderObservationAndNoInsight() {
        var at29 = PolicyInsightsObservedNarrower.evaluate(highSource(source(false, WIDE, List.of(host("192.0.2.8")), 29, false, List.of())));
        assertEquals(Kind.UNDER_OBSERVATION, at29.kind()); assertNull(at29.finding());
        assertEquals(Kind.FINDING, PolicyInsightsObservedNarrower.evaluate(highSource(source(false, WIDE, List.of(host("192.0.2.8")), 30, false, List.of()))).kind());
    }

    @Test void theMinimumDaysIsAParameterTheDefaultStaysThirty() {
        var facts = highSource(source(false, WIDE, List.of(host("192.0.2.8")), 20, false, List.of()));
        assertEquals(30, PolicyInsightsObservedNarrower.MIN_VALUE_SET_DAYS);
        assertEquals(Kind.UNDER_OBSERVATION, PolicyInsightsObservedNarrower.evaluate(facts).kind());
        assertEquals(Kind.FINDING, PolicyInsightsObservedNarrower.evaluate(facts, 20).kind(), "lowered to 20, a rule with 20 days gets a proposal");
        assertEquals(Kind.UNDER_OBSERVATION, PolicyInsightsObservedNarrower.evaluate(facts, 21).kind());
    }

    @Test void aTooDiverseSetInTheWindowMakesTheCellUnknownWithNoProposal() {
        var result = PolicyInsightsObservedNarrower.evaluate(highSource(source(false, WIDE, List.of(host("192.0.2.8")), 60, true, List.of())));
        assertEquals(Kind.TOO_DIVERSE, result.kind());
        assertNull(result.finding());
    }

    @Test void aRuleThatIsNotHighGivesNothing() {
        for (String level : List.of("Low", "Medium", "Unknown")) {
            var facts = rule(level, LedgerState.LOGGED, source(false, WIDE, List.of(host("192.0.2.8")), 60, false, List.of()));
            assertEquals(Kind.NONE, PolicyInsightsObservedNarrower.evaluate(facts).kind(), level);
        }
    }

    @Test void aRuleThatIsNotLoggedOrNotAuditableGivesNothing() {
        for (LedgerState state : List.of(LedgerState.NOT_LOGGED, LedgerState.LOG_UNKNOWN, LedgerState.ASA, LedgerState.UNKNOWN, LedgerState.NOT_AUDITABLE)) {
            var facts = rule("High", state, source(false, WIDE, List.of(host("192.0.2.8")), 60, false, List.of()));
            assertEquals(Kind.NONE, PolicyInsightsObservedNarrower.evaluate(facts).kind(), state.name());
        }
    }

    @Test void theProposalNeverContainsAnAddressOutsideTheCell() {
        // An older, wider cell was observed on an address the cell no longer holds: that address is dropped.
        var cell = List.of(block("192.0.2.0", "192.0.2.15"));
        var result = PolicyInsightsObservedNarrower.evaluate(highSource(source(false, cell, List.of(host("192.0.2.8"), host("203.0.113.9")), 40, false, List.of())));
        assertEquals(Kind.FINDING, result.kind());
        assertEquals(List.of("192.0.2.8/32"), result.finding().cells().get(0).entries());
        // Nothing observed is inside the cell: no proposal, the cell is not evaluable from this evidence.
        var outside = PolicyInsightsObservedNarrower.evaluate(highSource(source(false, cell, List.of(host("203.0.113.9")), 40, false, List.of())));
        assertEquals(Kind.UNDER_OBSERVATION, outside.kind());
    }

    @Test void aCellThatWasObservedWholeHasNothingToNarrow() {
        var result = PolicyInsightsObservedNarrower.evaluate(highSource(source(false, List.of(block("192.0.2.0", "192.0.2.3")),
            List.of(block("192.0.2.0", "192.0.2.3")), 40, false, List.of())));
        assertEquals(Kind.NONE, result.kind());
    }

    @Test void moreThanTenReplacementEntriesIsTooDiverseToReplace() {
        List<Range> observed = new ArrayList<>();
        for (int i = 0; i < 11; i++) observed.add(host("192.0.2." + (2 * i)));
        var result = PolicyInsightsObservedNarrower.evaluate(highSource(source(false, WIDE, observed, 40, false, List.of())));
        assertEquals(Kind.TOO_DIVERSE_TO_REPLACE, result.kind());
        observed.remove(10);
        var ten = PolicyInsightsObservedNarrower.evaluate(highSource(source(false, WIDE, observed, 40, false, List.of())));
        assertEquals(Kind.FINDING, ten.kind());
        assertEquals(10, ten.finding().cells().get(0).narrowToEntries());
    }

    @Test void anExistingObjectIsReusedBeforeNewPrefixesAndNeverWiderThanTheCell() {
        var observed = List.of(host("192.0.2.1"), host("192.0.2.2"), host("192.0.2.200"));
        var small = new Candidate("obj-lo", List.of(block("192.0.2.0", "192.0.2.3")));
        var whole = new Candidate("obj-whole", WIDE);                     // equals the cell: no narrowing, never offered
        var outside = new Candidate("obj-outside", List.of(block("192.0.2.0", "192.0.3.255"))); // wider than the cell: never offered
        var result = PolicyInsightsObservedNarrower.evaluate(highSource(source(false, WIDE, observed, 40, false, List.of(whole, outside, small))));
        assertEquals(Kind.FINDING, result.kind());
        var cell = result.finding().cells().get(0);
        assertEquals(List.of("obj-lo"), cell.objectIds());
        assertEquals(List.of("192.0.2.200/32"), cell.entries(), "what no object covers falls back to the smallest prefix");
        assertEquals(2, cell.narrowToEntries());
    }

    @Test void theObjectCoveringTheMostIsPickedFirstAndTiesGoToTheSmallerThenTheLowerId() {
        var observed = List.of(host("192.0.2.1"), host("192.0.2.2"));
        var tight = new Candidate("obj-b", List.of(block("192.0.2.0", "192.0.2.3")));
        var loose = new Candidate("obj-a", List.of(block("192.0.2.0", "192.0.2.63")));
        var sameSizeLowerId = new Candidate("obj-0", List.of(block("192.0.2.0", "192.0.2.3")));
        var result = PolicyInsightsObservedNarrower.evaluate(highSource(source(false, WIDE, observed, 40, false, List.of(loose, tight, sameSizeLowerId))));
        assertEquals(List.of("obj-0"), result.finding().cells().get(0).objectIds());
    }

    @Test void aServiceCellSplitsTcpAndUdpAndKeepsTheCellsOwnPorts() {
        long udp = PolicyInsightsObservedNarrower.UDP_OFFSET;
        var content = List.of(new Range(0, 1023), new Range(udp, udp + 1023));
        var observed = List.of(new Range(80, 82), new Range(udp + 53, udp + 53), new Range(8080, 8080));
        var cell = new CellFacts(Dimension.SERVICE, true, false, content, 2, observed, 40, false, List.of());
        var result = PolicyInsightsObservedNarrower.evaluate(rule("High", LedgerState.LOGGED, cell));
        assertEquals(Kind.FINDING, result.kind());
        assertEquals(List.of("tcp/80-82", "udp/53"), result.finding().cells().get(0).entries(), "tcp/8080 is outside the cell and is dropped");
    }

    @Test void anUnresolvedCellIsNamedAndNeverReadAsNothingFound() {
        var unresolved = new CellFacts(Dimension.SOURCE, false, false, List.of(), 1, List.of(host("192.0.2.8")), 40, false, List.of());
        assertEquals(Kind.CELL_NOT_RESOLVED, PolicyInsightsObservedNarrower.evaluate(highSource(unresolved)).kind());
        // One narrowable cell still gives the finding; the unresolved cell is listed with its state.
        var mixed = rule("High", LedgerState.LOGGED, source(false, WIDE, List.of(host("192.0.2.8")), 40, false, List.of()),
            new CellFacts(Dimension.DESTINATION, false, false, List.of(), 1, List.of(), 40, false, List.of()), quiet(Dimension.SERVICE));
        var result = PolicyInsightsObservedNarrower.evaluate(mixed);
        assertEquals(Kind.FINDING, result.kind());
        assertEquals(CellState.CELL_NOT_RESOLVED, result.finding().cells().get(1).state());
    }

    @Test void theWindowSentenceCountsTheNarrowestCell() {
        var shortCell = new CellFacts(Dimension.DESTINATION, true, true, List.of(), 1, List.of(host("198.51.100.8")), 33, false, List.of());
        var result = PolicyInsightsObservedNarrower.evaluate(rule("High", LedgerState.LOGGED, source(false, WIDE, List.of(host("192.0.2.8")), 50, false, List.of()),
            shortCell, quiet(Dimension.SERVICE)));
        assertEquals("Observed on 33 days of the last 90.", result.finding().window());
        assertNotNull(result.finding().cells());
    }

    static CellFacts any(Dimension dimension, Range... observed) {
        return new CellFacts(dimension, true, true, List.of(), 1, List.of(observed), 40, false, List.of());
    }

    static boolean mayAllowUnobserved(CellFacts... cells) {
        var result = PolicyInsightsObservedNarrower.evaluate(rule("High", LedgerState.LOGGED, cells));
        assertEquals(Kind.FINDING, result.kind(), "a finding is given with or without the warning");
        return result.finding().mayAllowUnobserved();
    }

    @Test void onlyARuleProvenToAllowObservedCombinationsAloneHasNoWarning() {
        var twoSources = any(Dimension.SOURCE, host("192.0.2.10"), host("192.0.2.20"));
        var oneDestination = any(Dimension.DESTINATION, host("198.51.100.10"));
        var twoDestinations = any(Dimension.DESTINATION, host("198.51.100.10"), host("198.51.100.20"));
        var onePort = any(Dimension.SERVICE, new Range(443, 443));
        assertFalse(mayAllowUnobserved(twoSources, oneDestination, onePort), "each source was seen with the only destination and port");
        assertTrue(mayAllowUnobserved(twoSources, twoDestinations, onePort));
        // Neighbouring addresses make one entry but are still two sources.
        assertTrue(mayAllowUnobserved(any(Dimension.SOURCE, block("192.0.2.10", "192.0.2.11")), twoDestinations, onePort));
        // A cell the caller did not give is not known to be single.
        assertTrue(mayAllowUnobserved(twoSources, onePort));
    }

    @Test void aReusedObjectHoldingAnUnobservedValueWarns() {
        var wider = new Candidate("obj-wider", List.of(block("192.0.2.0", "192.0.2.3")));
        var source = source(false, WIDE, List.of(host("192.0.2.1"), host("192.0.2.2")), 40, false, List.of(wider));
        assertTrue(mayAllowUnobserved(source, quiet(Dimension.DESTINATION), quiet(Dimension.SERVICE)));
    }

    @Test void aValueOutsideTodaysCellStillCountsAsASecondValue() {
        // 192.0.2.10 may have been seen only with the destination that is no longer in the cell.
        var destination = new CellFacts(Dimension.DESTINATION, true, false, List.of(block("198.51.100.0", "198.51.100.255")), 1,
            List.of(host("198.51.100.10"), host("203.0.113.9")), 40, false, List.of());
        assertTrue(mayAllowUnobserved(any(Dimension.SOURCE, host("192.0.2.10"), host("192.0.2.20")), destination, any(Dimension.SERVICE, new Range(443, 443))));
    }

    @Test void anUndecidedCellBesideANarrowedOneWarns() {
        var narrowed = source(false, WIDE, List.of(host("192.0.2.8")), 40, false, List.of());
        var unresolved = new CellFacts(Dimension.DESTINATION, false, false, List.of(), 1, List.of(), 40, false, List.of());
        assertTrue(mayAllowUnobserved(narrowed, unresolved, quiet(Dimension.SERVICE)));
    }

    @Test void rangeArithmeticStaysExact() {
        assertEquals(List.of(new Range(1, 9)), PolicyInsightsObservedNarrower.merge(List.of(new Range(1, 3), new Range(4, 9), new Range(2, 5))));
        assertEquals(List.of(new Range(1, 2), new Range(8, 9)), PolicyInsightsObservedNarrower.subtract(List.of(new Range(1, 9)), List.of(new Range(3, 7))));
        assertEquals(List.of(new Range(3, 5)), PolicyInsightsObservedNarrower.intersect(List.of(new Range(1, 5)), List.of(new Range(3, 9))));
        assertTrue(PolicyInsightsObservedNarrower.subset(List.of(new Range(3, 4)), List.of(new Range(1, 9))));
        assertFalse(PolicyInsightsObservedNarrower.subset(List.of(new Range(0, 4)), List.of(new Range(1, 9))));
    }
}
