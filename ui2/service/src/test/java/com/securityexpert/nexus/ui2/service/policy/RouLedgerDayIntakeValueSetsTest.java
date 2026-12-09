package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.RouLedgerDayIntakeTest.D1;
import static com.securityexpert.nexus.ui2.service.policy.RouLedgerDayIntakeTest.D2;
import static com.securityexpert.nexus.ui2.service.policy.RouLedgerDayIntakeTest.POLICY;
import static com.securityexpert.nexus.ui2.service.policy.RouLedgerDayIntakeTest.RULE_1;
import static com.securityexpert.nexus.ui2.service.policy.RouLedgerDayIntakeTest.row;
import static com.securityexpert.nexus.ui2.service.policy.RouLedgerDayIntakeTest.standardDay;
import static com.securityexpert.nexus.ui2.service.policy.RouLedgerDayIntakeTest.t;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Cell;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.GatewayAlias;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.ValueSetRow;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerDayIntake.Outcome;

/** The observed value sets an accepted day keeps (amendment step L9; D15), over the in-memory ledger and synthetic addresses. */
class RouLedgerDayIntakeValueSetsTest {
    final PolicyQueryService policies = mock(PolicyQueryService.class);
    final InMemoryRouLedger ledger = new InMemoryRouLedger();
    final Clock clock = Clock.fixed(Instant.parse("2026-11-25T10:00:00Z"), ZoneOffset.UTC);
    final RouLedgerDayIntake intake = new RouLedgerDayIntake(policies, ledger, clock, ZoneOffset.UTC);
    PolicySnapshot snapshot;

    @BeforeEach void setUp() {
        snapshot = RouLedgerDayIntakeTest.snapshot("PAN", List.of(RouLedgerDayIntakeTest.rule("r1", RULE_1, "RULE-SYNTH-1", "pair")),
            RouLedgerDayIntakeTest.objects(true));
        when(policies.find(POLICY)).thenAnswer(call -> Optional.ofNullable(snapshot));
        ledger.aliases.add(new GatewayAlias("alias-0001", POLICY, "GW-LOG-1", "device-1", "actor", null));
        intake.useValueSetSealer(() -> Optional.of(RouObservedValueSetsTest.sealer()));
    }

    RouLedgerDayIntake.Result ingest(String rows) throws Exception {
        return intake.ingest("actor-synth", POLICY, RouLedgerDayIntakeTest.csv(RouLedgerDayIntakeTest.HEADER + rows), RouLedgerDayIntakeTest.MAPPING);
    }

    List<String> entries(ValueSetRow row) { return RouObservedValueSets.parse(RouObservedValueSetsTest.sealer().open(row.sealed())); }

    ValueSetRow cell(RouLedgerDayIntake.Result result, Cell cell) {
        return ledger.uploads.get(result.uploadId()).valueSets().stream().filter(r -> r.cell() == cell).findFirst().orElseThrow();
    }

    @Test void anAcceptedDayStoresOneSealedValueSetPerRuleAndCell() throws Exception {
        var result = ingest(standardDay(D1, 5, 3));
        assertEquals(Outcome.ACCEPTED, result.outcome()); assertTrue(result.valueSetsStored());
        var rows = ledger.uploads.get(result.uploadId()).valueSets();
        assertEquals(List.of(Cell.SOURCE, Cell.DESTINATION, Cell.SERVICE), rows.stream().map(ValueSetRow::cell).toList());
        assertEquals(List.of("192.0.2.8/32", "192.0.2.10/32"), entries(cell(result, Cell.SOURCE)));
        assertEquals(List.of("198.51.100.8/32"), entries(cell(result, Cell.DESTINATION)));
        assertEquals(List.of("tcp/443"), entries(cell(result, Cell.SERVICE)));
        // Only the rule key and the cell are plain; the values are in the ciphertext.
        for (ValueSetRow r : rows) assertFalse(r.toString().contains("192.0.2") || r.toString().contains("198.51.100"));
    }

    @Test void aSupersedingUploadReplacesTheValueSets() throws Exception {
        var first = ingest(standardDay(D1, 5, 3));
        var second = ingest(row("192.0.2.8", RULE_1, "GW-LOG-1", 9, t(D1, "01:00:00"), t(D1, "02:00:00")));
        assertEquals(Outcome.SUPERSEDED, second.outcome()); assertTrue(second.valueSetsStored());
        assertFalse(ledger.uploads.containsKey(first.uploadId()));
        assertEquals(List.of("192.0.2.8/32"), entries(cell(second, Cell.SOURCE)));
        assertEquals(1, ledger.uploads.size());
    }

    @Test void withoutTheArtefactKeyNothingIsStoredAndTheAnswerSaysSo() throws Exception {
        intake.useValueSetSealer(Optional::empty);
        var result = ingest(standardDay(D1, 5, 3));
        assertEquals(Outcome.ACCEPTED, result.outcome()); assertFalse(result.valueSetsStored());
        var held = ledger.uploads.get(result.uploadId());
        assertTrue(held.valueSets().isEmpty());
        // Everything else is stored as before.
        assertFalse(held.daily().isEmpty()); assertTrue(result.identityFactsRecorded());
    }

    @Test void aSealerThatFailsToLoadIsTheSameAsNoKey() throws Exception {
        intake.useValueSetSealer(() -> { throw new IllegalStateException("synthetic"); });
        var result = ingest(standardDay(D1, 5, 3));
        assertEquals(Outcome.ACCEPTED, result.outcome()); assertFalse(result.valueSetsStored());
        assertTrue(ledger.uploads.get(result.uploadId()).valueSets().isEmpty());
    }

    @Test void aCellOverTheCapIsTooDiverseAndUnsealed() throws Exception {
        StringBuilder rows = new StringBuilder();
        // Every second address of two /24 blocks: 256 single-host ranges, over the cap of 200.
        for (String block : List.of("192.0.2.", "198.51.100.")) {
            for (int i = 0; i < 128; i++) rows.append(row(block + (2 * i), RULE_1, "GW-LOG-1", 1, t(D1, "01:00:00"), t(D1, "01:00:01")));
        }
        var result = ingest(rows.toString());
        assertEquals(Outcome.ACCEPTED, result.outcome());
        var source = cell(result, Cell.SOURCE);
        assertTrue(source.tooDiverse()); assertNull(source.sealed());
        assertEquals(0, source.entryCount());
        assertFalse(cell(result, Cell.DESTINATION).tooDiverse());
    }

    @Test void aRuleWithAFlowTheSetCannotHoldKeepsNoValuesThatDay() throws Exception {
        // An IPv6 source is counted for the rule but cannot enter an IPv4 set: the day's sets must not read as the whole set.
        var result = ingest(standardDay(D1, 5, 3) + row("2001:db8::8", RULE_1, "GW-LOG-1", 2, t(D1, "05:00:00"), t(D1, "05:00:00")));
        assertEquals(Outcome.ACCEPTED, result.outcome());
        var rows = ledger.uploads.get(result.uploadId()).valueSets();
        assertEquals(3, rows.size());
        for (ValueSetRow r : rows) { assertTrue(r.tooDiverse()); assertNull(r.sealed()); }
    }

    @Test void aSecondDayKeepsItsOwnValueSets() throws Exception {
        var one = ingest(standardDay(D1, 5, 3));
        var two = ingest(standardDay(D2, 5, 3));
        assertEquals(2, ledger.uploads.size());
        assertEquals(3, ledger.uploads.get(one.uploadId()).valueSets().size());
        assertEquals(3, ledger.uploads.get(two.uploadId()).valueSets().size());
    }
}
