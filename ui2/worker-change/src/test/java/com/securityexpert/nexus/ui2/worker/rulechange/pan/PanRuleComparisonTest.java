package com.securityexpert.nexus.ui2.worker.rulechange.pan;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.policy.PanoramaPolicyMapper;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.RuleComparison;
import com.securityexpert.nexus.ui2.policy.StoredRuleContent;

/** One rule, once through the collector's mapping of the stored policy and once through the run's reading. */
class PanRuleComparisonTest {

    private static final String UUID = "11111111-2222-3333-4444-555555555555";
    private static final PolicySnapshot.Metadata META = new PolicySnapshot.Metadata("policy-1", "manager-1",
            "Synthetic manager", "PAN", "container-1", "DG-TANGO", "Synthetic policy", "2026-12-26T12:00:00Z",
            "artifact-1", List.of(new PolicySnapshot.Target("device-1", "FW-TANGO-04", "vsys1", "UNKNOWN")));
    private static final String PLAIN = "<from><member>trust</member></from><to><member>untrust</member></to>"
            + "<source><member>host-a</member></source><destination><member>any</member></destination>"
            + "<service><member>application-default</member></service>"
            + "<application><member>web-browsing</member></application><action>allow</action>";

    @Test
    void bothSidesGiveTheSameDigest() {
        for (String inside : List.of(PLAIN,
                PLAIN.replace("<member>host-a</member>", "<member>any</member>"),
                PLAIN.replace("<member>host-a</member>",
                        "<member>host-b</member><member>host-a</member><member>not-defined</member>"),
                PLAIN + "<negate-source>yes</negate-source>",
                PLAIN + "<disabled>no</disabled>",
                PLAIN + "<disabled>yes</disabled>",
                PLAIN + "<description> a &amp; b &lt;c&gt; \"d\" 'e' </description>")) {
            assertEquals(stored(inside), live(inside), inside);
        }
        assertEquals(live(PLAIN), live(PLAIN + "<disabled>no</disabled>"), "a missing disabled leaf means enabled");
        assertNotEquals(live(PLAIN), live(PLAIN + "<disabled>yes</disabled>"));
    }

    private static String entry(String inside) {
        return "<entry name=\"allow-web\" uuid=\"" + UUID + "\">" + inside + "</entry>";
    }

    private static String live(String inside) {
        return PanRule.fromStoredCopy(entry(inside), 0).comparisonDigest().orElseThrow();
    }

    private static String stored(String inside) {
        String config = "<config><devices><entry name='d'><device-group><entry name='DG-TANGO'>"
                + "<address><entry name='host-a'><ip-netmask>192.0.2.10/32</ip-netmask></entry>"
                + "<entry name='host-b'><ip-netmask>192.0.2.11/32</ip-netmask></entry></address>"
                + "<pre-rulebase><security><rules>" + entry(inside)
                + "</rules></security></pre-rulebase></entry></device-group></entry></devices></config>";
        PolicySnapshot snapshot = new PanoramaPolicyMapper().map(META, config, "DG-TANGO", Map.of("DG-TANGO", ""),
                false);
        return RuleComparison.digest(
                StoredRuleContent.of(snapshot, snapshot.sections().get(0).rules().get(0)).orElseThrow());
    }
}
