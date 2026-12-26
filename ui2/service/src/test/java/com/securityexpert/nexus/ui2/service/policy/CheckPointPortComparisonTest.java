package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import org.junit.jupiter.api.Test;

/** The Check Point port forms {@code >N} and {@code <N} in the policy readers (PO 2026-12-26). */
class CheckPointPortComparisonTest {

    private static Map<String, PolicyObject> objects() {
        Map<String, PolicyObject> objects = new LinkedHashMap<>(PolicyHygienePartialPriorTest.partialObjects());
        objects.put("high", PolicyHygieneTest.object("high", "service-tcp", "protocol: tcp", "port: >1023"));
        objects.put("low", PolicyHygieneTest.object("low", "service-udp", "protocol: udp", "port: <1024"));
        objects.put("app", PolicyHygieneTest.object("app", "service-tcp", "protocol: tcp", "port: 8014"));
        objects.put("none", PolicyHygieneTest.object("none", "service-tcp", "protocol: tcp", "port: >65535"));
        objects.put("least", PolicyHygieneTest.object("least", "service-tcp", "protocol: tcp", "port: >=1023"));
        objects.put("sctp", PolicyHygieneTest.object("sctp", "service-sctp", "protocol: sctp", "port: >1023"));
        return objects;
    }

    private static PolicyNormalization.Budget budget() { return new PolicyNormalization.Budget(10_000); }

    private static Cell cell(String ref) { return new Cell(List.of(ref), false); }

    @Test
    void theResolverReadsTheFormsForCheckPointOnly() {
        var cp = new PolicyNormalization.Resolver(objects(), budget(), true);
        assertEquals("[Range[start=1024, end=65535]]", cp.cell(cell("high"), "service").ranges().get("tcp").toString());
        assertEquals("[Range[start=0, end=1023]]", cp.cell(cell("low"), "service").ranges().get("udp").toString());
        assertEquals("invalid port range", assertThrows(PolicyNormalization.Unknown.class, () -> cp.cell(cell("none"), "service")).getMessage());
        assertEquals("unsupported port expression", assertThrows(PolicyNormalization.Unknown.class, () -> cp.cell(cell("least"), "service")).getMessage());
        assertThrows(PolicyNormalization.Unknown.class, () -> cp.cell(cell("sctp"), "service"));
        var other = new PolicyNormalization.Resolver(objects(), budget());
        assertEquals("unsupported port expression", assertThrows(PolicyNormalization.Unknown.class, () -> other.cell(cell("high"), "service")).getMessage());
    }

    @Test
    void aRuleWithHighPortsCoversARuleWithOneOfThem() {
        var base = PolicyHygieneTest.sections("CP", PolicyHygieneTest.cpSection("s1", null,
            PolicyHygienePartialPriorTest.cp("r1", 1, "Accept", "any", "net", "high"),
            PolicyHygienePartialPriorTest.cp("r2", 2, "Accept", "any", "net", "app")));
        var snapshot = new com.securityexpert.nexus.ui2.policy.PolicySnapshot(base.metadata(), base.sections(), objects());
        var hygiene = PolicyHygiene.analyze(snapshot, 90, PolicyHygieneTest.NOW, PolicyHygiene.TOTAL_WORK);
        assertEquals("r1", hygiene.rules().get("r2").coveringRuleId());
    }

    @Test
    void theReportsReadTheFormsForCheckPointOnly() {
        var risk = PolicyWhatIf.risk(cell("high"), objects(), "CP");
        assertEquals(0, risk(risk));
        assertTrue(risk(PolicyWhatIf.risk(cell("high"), objects(), "PAN")) > 0);

        var rule = PolicyHygienePartialPriorTest.cp("r1", 1, "Accept", "host", "net", "high");
        var broad = PolicyRuleMetrics.permissiveness(rule, objects(), new int[]{PolicyRuleMetrics.RULE_BUDGET}, "CP");
        assertTrue(broad.get("reasons").toString().contains("Broad service range"), broad.toString());

        var high = PolicyRuleQuery.compile("service='tcp/8014'", objects(), PolicyHygieneTest.NOW, "CP");
        assertTrue(high.test(rule));
    }

    private static int risk(Object risk) {
        try {
            var field = risk.getClass().getDeclaredField("unreadable");
            field.setAccessible(true);
            return field.getInt(risk);
        } catch (ReflectiveOperationException broken) { throw new AssertionError(broken); }
    }
}
