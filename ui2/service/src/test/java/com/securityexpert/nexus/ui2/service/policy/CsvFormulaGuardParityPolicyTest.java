package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.service.export.CsvGuardCases;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/** Policy hygiene and policy changes cell writers against the shared independent formula-guard rule. */
class CsvFormulaGuardParityPolicyTest {

    private static final long[] SEEDS = {20261129L, 7L};

    @Test
    void policyHygieneCsvCellAgreesWithTheIndependentRuleForEverySeededCell() {
        for (long seed : SEEDS) {
            CsvGuardCases.assertCoverage(CsvGuardCases.verify("PolicyQueryService.csvCell", seed, PolicyQueryService::csvCell, true));
        }
    }

    @Test
    void policyChangesCsvCellAgreesWithTheIndependentRuleForEverySeededCell() {
        for (long seed : SEEDS) {
            CsvGuardCases.assertCoverage(CsvGuardCases.verify("PolicyChangesService.csvCell", seed, PolicyChangesService::csvCell, true));
        }
    }

    @Test
    void aPlainNegativeNumberIsPrefixedByBothPolicyWritersToday() {
        assertEquals("'-12", CsvGuardCases.negativeNumberDecoded(PolicyQueryService::csvCell));
        assertEquals("'-12", CsvGuardCases.negativeNumberDecoded(PolicyChangesService::csvCell));
    }

    @Test
    void hygieneExportPrefixesAPlantedFormulaInFreeTextColumns() {
        var mapper = new ObjectMapper();
        var names = new TopologyNamePseudonymizer(new byte[32]);
        var service = new PolicyQueryService(mock(TransactionBoundary.class), mapper, names);
        var base = PolicyHygieneTest.rule("r1", "host", "port", "allow", true);
        var rule = new Rule(base.id(), base.uuid(), 7, "Synthetic rule FW-TANGO-04", true, base.source(), base.destination(),
                base.service(), base.application(), base.action(), base.log(), "", Map.of());
        var snapshot = PolicyHygieneTest.snapshot(List.of(rule), PolicyHygieneTest.objects());
        String planted = "=HYPERLINK(\"http://192.0.2.1/x\")";
        for (String lead : List.of("", " ", "\n", "\t", "\u0001", "\u007f", "\u0085", "\u0000")) {
            String cell = lead + planted;
            service.setHygieneComputer((snap, days, now) -> new PolicyHygiene.Result(Map.of("r1",
                    new PolicyHygiene.Assessment("UNKNOWN", "reason", "r-cover-1",
                            List.of(new PolicyHygiene.Finding("custom_class", "LOW", cell)),
                            PolicyRuleMetrics.permissiveness("Unknown", List.of(), 0), "unknown", false,
                            cell, cell, "not-a-timestamp")), false));
            String csv = new String(service.hygieneCsv(snapshot, "", "", 90, false), StandardCharsets.UTF_8);
            List<String> row = CsvGuardCases.readRecords(csv).get(1);
            String where = "lead " + CsvGuardCases.show(lead) + " file " + CsvGuardCases.show(csv);
            // evidence, counter window and hit source; leading blanks may be trimmed upstream of the writer
            for (int column : new int[] {4, 6, 7}) {
                String field = row.get(column);
                assertTrue(field.startsWith("'"), "column " + column + " carries no prefix, " + where);
                assertTrue(field.endsWith(planted), "column " + column + ", " + where);
            }
            assertTrue(csv.contains("\"'"), where);
        }
    }
}
