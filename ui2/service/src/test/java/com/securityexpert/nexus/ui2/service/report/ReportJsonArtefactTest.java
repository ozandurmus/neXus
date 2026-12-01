package com.securityexpert.nexus.ui2.service.report;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.ObjectMapper;

/** ZM-28 (PO 2026-12-01, B7): the audit snapshot names the stored file and keeps the plane list intact. */
class ReportJsonArtefactTest {

    private static final String NAME = "nexus-ZM-01-2026-11-25-raw.csv";
    private static final String HASH = "a".repeat(64);

    @Test
    void addsTheFileNameAndHashBesideThePlanesWithoutTouchingThem() throws Exception {
        String out = ReportJson.withArtefact("{\"planes\":[{\"plane\":\"zone-matrix\"}]}", NAME, HASH);
        var tree = new ObjectMapper().readTree(out);
        assertEquals("zone-matrix", tree.path("planes").path(0).path("plane").asText());
        assertEquals(NAME, tree.path("artefact").path("file_name").asText());
        assertEquals(HASH, tree.path("artefact").path("sha256").asText());
    }

    @Test
    void emptyInputStillGetsTheArtefactObject() throws Exception {
        var tree = new ObjectMapper().readTree(ReportJson.withArtefact("", NAME, HASH));
        assertEquals(NAME, tree.path("artefact").path("file_name").asText());
    }

    @Test
    void theFormulaGuardStillAppliesToTheNameWhenItIsWrittenAsACsvCell() {
        assertEquals("\"" + NAME + "\"", CsvReportRenderer.cell(NAME), "the generated name is not altered");
        for (String lead : new String[] {"=", "+", "-", "@"}) {
            String cell = CsvReportRenderer.cell(lead + NAME);
            assertTrue(cell.startsWith("\"'" + lead), cell);
            assertFalse(cell.startsWith("\"" + lead), cell);
        }
    }
}
