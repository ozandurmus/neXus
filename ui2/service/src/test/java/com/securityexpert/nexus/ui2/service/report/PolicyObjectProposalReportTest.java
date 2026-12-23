package com.securityexpert.nexus.ui2.service.report;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

/** POL-01 of an object proposal (cleanup step 10): the object board and the run section with the references to replace. */
class PolicyObjectProposalReportTest {
    private static final Instant NOW = Instant.parse("2026-12-20T00:00:00Z");

    @Test
    void anObjectProposalHasItsOwnBoardAndRunSection() {
        Map<String, Object> proposal = Map.of("vendor", "CP", "snapshotCollectedAt", "2026-12-19T00:00:00Z",
                "proposalId", "aaaaaaaa-2222-4333-8444-555555555555", "items", List.of(Map.of("findingQueue", "objects",
                        "stepOrder", 1, "objectName", "FW-TANGO-02", "insightType", "I12", "evidenceGrade", "PROVEN",
                        "optionKind", "CONSOLIDATE_OBJECT", "itemObservation", "PENDING")));
        Map<String, Object> run = Map.of("flow", "DUPLICATE_OBJECTS", "stage", 1, "stageCount", 2, "label", "Report.1",
                "objects", List.of(Map.of("number", 1, "objectName", "FW-TANGO-02", "canonicalName", "FW-TANGO-01",
                        "references", List.of(Map.of("policyName", "Synthetic package", "number", 3, "ruleName",
                                "Synthetic rule", "cell", "source"), Map.of("groupName", "FW-TANGO-09")))),
                "uncounted", List.of("Synthetic gap sentence."), "manualCheck", "Synthetic manual check sentence.");

        assertTrue(PolicyObjectProposalReport.handles(proposal));
        ReportParameters parameters = ReportParameters.parse(ReportTemplate.POL_01, null, null, null, null, null, null, null,
                null, "aaaaaaaa-2222-4333-8444-555555555555", null, null, 90, NOW);
        ReportDocument document = PolicyObjectProposalReport.build(
                new ReportBuilder.Context(ReportTemplate.POL_01, parameters, NOW, "actor"), proposal, run);

        assertEquals(1, ReportFixtures.rows(document, "object_board").size());
        assertEquals(2, ReportFixtures.rows(document, "cleanup_run_references").size());
        assertTrue(document.sections().stream().anyMatch(s -> s.notes().contains("Synthetic manual check sentence.")
                && s.notes().contains("Not counted: Synthetic gap sentence.")));
    }
}
