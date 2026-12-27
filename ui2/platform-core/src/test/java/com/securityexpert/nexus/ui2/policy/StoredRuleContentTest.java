package com.securityexpert.nexus.ui2.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;

class StoredRuleContentTest {

    private static final Metadata META = new Metadata("policy-1", "manager-1", "Synthetic manager", "PAN", "container-1",
            "DG-LEAF", "Synthetic policy", "2026-12-26T12:00:00Z", "artifact-1",
            List.of(new Target("device-1", "FW-TANGO-04", "vsys1", "UNKNOWN")));

    private static final String XML = "<config><devices><entry name='d'><device-group><entry name='DG-LEAF'>"
            + "<address><entry name='host-a'><ip-netmask>192.0.2.10/32</ip-netmask></entry></address>"
            + "<pre-rulebase><security><rules><entry name='allow-web' uuid='11111111-2222-3333-4444-555555555555'>"
            + "<from><member>trust</member></from><to><member>untrust</member></to>"
            + "<source><member>host-a</member><member>not-defined</member></source>"
            + "<destination><member>any</member></destination><negate-destination>yes</negate-destination>"
            + "<service><member>application-default</member></service><application><member>web-browsing</member></application>"
            + "<action>allow</action><description> synthetic note </description></entry></rules></security></pre-rulebase>"
            + "</entry></device-group></entry></devices></config>";

    @Test
    void aPanoramaRuleReadsAsTheManagerWritesIt() {
        PolicySnapshot snapshot = new PanoramaPolicyMapper().map(META, XML, "DG-LEAF", Map.of("DG-LEAF", ""), false);
        var rule = snapshot.sections().get(0).rules().get(0);

        var expected = new RuleComparison.Content("11111111-2222-3333-4444-555555555555", "allow-web", true, "allow",
                new RuleComparison.Cell(false, List.of("host-a", "not-defined")),
                new RuleComparison.Cell(true, List.of("any")),
                new RuleComparison.Cell(false, List.of("application-default")),
                new RuleComparison.Cell(false, List.of("web-browsing")), List.of("trust"), List.of("untrust"),
                "synthetic note", List.of("start=UNKNOWN, end=UNKNOWN"), List.of(), List.of());
        assertEquals(expected, StoredRuleContent.of(snapshot, rule).orElseThrow());

        var withoutObjects = new PolicySnapshot(snapshot.metadata(), snapshot.sections(), Map.of());
        assertTrue(StoredRuleContent.of(withoutObjects, rule).isEmpty(), "a reference without a name");
    }
}
