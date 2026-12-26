package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

/** The words the CLI adds beside an answer that rests on a set-aside fabric (PO 2026-12-26). */
class PathAssumptionLinesTest {

    @Test
    void aPathAnswerNamesTheFabricAtTheStartAndForTheReply() {
        List<String> lines = PathTopologyCli.assumptionLines("""
                {"ingress": {"set_aside": [{"node_id": "tn-1", "hostname": "APIC-TANGO-01", "routing_context": "VRF-ALPHA"}]},
                 "branches": [{"return_path": {"set_aside": [{"node_id": "tn-2", "routing_context": null}]}}]}""");
        assertEquals(2, lines.size(), lines.toString());
        assertTrue(lines.get(0).contains("APIC-TANGO-01 (VRF VRF-ALPHA)") && lines.get(0).contains("starts at the firewall"));
        assertTrue(lines.get(1).contains("tn-2") && lines.get(1).contains("the reply starts at the firewall"));
    }

    @Test
    void aComparisonCountsThePairsDecidedThatWay() {
        List<String> lines = PathTopologyCli.assumptionLines(
                "{\"summary\": {\"decidedWithAnAssumption\": {\"count\": 3, \"of\": 7}}}");
        assertEquals(1, lines.size());
        assertTrue(lines.get(0).startsWith("Assumption: 3 of the 7 pairs Overwatch decided"), lines.get(0));
    }

    @Test
    void anAnswerWithoutTheAssumptionGivesNoLine() {
        for (String body : List.of("{\"ingress\": {}, \"branches\": []}",
                "{\"summary\": {\"decidedWithAnAssumption\": {\"count\": 0, \"of\": 7}}}", "not json", "[]")) {
            assertEquals(List.of(), PathTopologyCli.assumptionLines(body), body);
        }
    }
}
