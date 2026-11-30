package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.OfflineAnalysisTest.*;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyHygieneTest.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyLookupTest.*;
import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import java.util.*;

/** Rule object usage contract sections 3 and 5: a log time with a zone offset (a Splunk Check Point _time) or a multivalue epoch is read, not rejected. */
class OfflineAnalysisZoneOffsetTimeTest {
    static final Map<String, String> TIMED = Map.of("source", "src", "destination", "dst", "port", "port", "protocol", "proto", "count", "n", "time", "t");
    static final String HEADER = "src,dst,port,proto,n,t\n";
    static final String ROWS = "192.0.2.8,198.51.100.8,443,tcp,1,2026-11-30T09:05:44.250+0300\n"
        + "192.0.2.8,198.51.100.8,443,tcp,1,2026-11-30T07:00:00.000+0300\n"
        + "192.0.2.8,198.51.100.8,443,tcp,1,\"1796018744\n1796018744\"\n"
        + "192.0.2.8,198.51.100.8,443,tcp,1,2026-11-30T09:05:44\n";

    @SuppressWarnings("unchecked") static boolean timeProblem(Map<String, Object> result) {
        return ((List<Map<String, Object>>) result.get("parseStats")).stream().anyMatch(e -> e.get("statReason").toString().contains("invalid time"));
    }
    @Test void oneRuleReadsZoneOffsetsAndTheMultivalueEpochAndStillSetsAsideAZonelessTime() throws Exception {
        var result = OfflineAnalysis.analyze(pan(rule("r1", "any", "any", "allow", true)), csv(HEADER + ROWS), TIMED, "r1");
        assertEquals(1L, result.get("invalidRows"));
        assertTrue(timeProblem(result));
        assertEquals("2026-11-30T04:00:00Z", result.get("periodStart"));
        assertEquals("2026-11-30T06:05:44.250Z", result.get("periodEnd"));
        assertEquals(3L, rules(result).get(0).get("flowCount"));
        assertEquals("2026-11-30T04:00:00Z", rules(result).get(0).get("firstTime"));
        assertEquals("2026-11-30T06:05:44.250Z", rules(result).get(0).get("lastTime"));
    }
    @Test void wholePolicyReadsZoneOffsetsAndNoRowIsSetAsideWhenEveryTimeHasAZone() throws Exception {
        var good = ROWS.substring(0, ROWS.lastIndexOf("192.0.2.8,198.51.100.8,443,tcp,1,2026-11-30T09:05:44\n"));
        var result = OfflineAnalysis.analyze(pan(rule("r1", "any", "any", "allow", true)), csv(HEADER + good), TIMED);
        assertEquals("WHOLE_POLICY", result.get("mode"));
        assertEquals(0L, result.get("invalidRows"));
        assertFalse(timeProblem(result));
        assertEquals("2026-11-30T04:00:00Z", result.get("periodStart"));
        assertEquals("2026-11-30T06:05:44.250Z", result.get("periodEnd"));
        assertEquals("2026-11-30T04:00:00Z", rules(result).get(0).get("firstTime"));
        assertEquals("2026-11-30T06:05:44.250Z", rules(result).get(0).get("lastTime"));
    }
    @Test void aRejectedTimeKeepsTheExactRowProblemMessage() {
        for (String bad : List.of("2026-11-30T09:05:44", "1796018744\n1796018745", "", "2026-11-30T09:05:44+2500")) {
            var problem = assertThrows(OfflineAnalysis.RowProblem.class, () -> OfflineAnalysis.time(bad, true), bad);
            assertEquals("invalid time (use ISO-8601 UTC or epoch seconds/milliseconds)", problem.getMessage());
        }
        assertNull(OfflineAnalysis.time("anything", false));
        assertEquals(java.time.Instant.parse("2026-11-30T06:05:44Z"), OfflineAnalysis.time("2026-11-30T09:05:44+0300", true));
        assertThrows(OfflineAnalysis.RowProblem.class, () -> OfflineAnalysis.time("1969-12-31T23:59:59Z", true));
    }
}
