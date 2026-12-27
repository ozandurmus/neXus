package com.securityexpert.nexus.ui2.worker.rulechange.pan;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.Optional;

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
    private static final String LOG = "<log-start>no</log-start><log-end>yes</log-end>"
            + "<log-setting>forward-tango</log-setting>";
    private static final String SCHEDULE = "<schedule>night-tango</schedule>";
    private static final String TARGET = "<target><negate>no</negate><devices><entry name=\"device-tango\"><vsys>"
            + "<entry name=\"vsys2\"/></vsys></entry></devices><tags><member>tag-tango</member></tags></target>";

    @Test
    void bothSidesGiveTheSameDigest() {
        for (String inside : List.of(PLAIN,
                PLAIN.replace("<member>host-a</member>", "<member>any</member>"),
                PLAIN.replace("<member>host-a</member>",
                        "<member>host-b</member><member>host-a</member><member>not-defined</member>"),
                PLAIN + "<negate-source>yes</negate-source>",
                PLAIN + "<disabled>no</disabled>",
                PLAIN + "<disabled>yes</disabled>",
                PLAIN + "<description> a &amp; b &lt;c&gt; \"d\" 'e' </description>",
                PLAIN + LOG + SCHEDULE + TARGET)) {
            assertEquals(stored(inside), live(inside), inside);
        }
        assertEquals(live(PLAIN), live(PLAIN + "<disabled>no</disabled>"), "a missing disabled leaf means enabled");
        assertNotEquals(live(PLAIN), live(PLAIN + "<disabled>yes</disabled>"));
    }

    @Test
    void everyChangeOfTheLogSettingsTheTargetOrTheScheduleShows() {
        String approved = stored(PLAIN + LOG + SCHEDULE + TARGET);
        for (String changed : List.of(
                LOG.replace("<log-end>yes", "<log-end>no") + SCHEDULE + TARGET,
                LOG.replace("<log-start>no", "<log-start>yes") + SCHEDULE + TARGET,
                LOG.replace("forward-tango", "forward-juliet") + SCHEDULE + TARGET,
                SCHEDULE + TARGET,
                LOG + SCHEDULE.replace("night-tango", "day-tango") + TARGET,
                LOG + TARGET,
                LOG + SCHEDULE + TARGET.replace("<negate>no", "<negate>yes"),
                LOG + SCHEDULE + TARGET.replace("device-tango", "device-juliet"),
                LOG + SCHEDULE + TARGET.replace("vsys2", "vsys3"),
                LOG + SCHEDULE + TARGET.replace("tag-tango", "tag-juliet"),
                LOG + SCHEDULE)) {
            assertNotEquals(approved, live(PLAIN + changed), changed);
        }
    }

    @Test
    void aTargetOfAShapeNobodyParsedCannotBeComparedOnEitherSide() {
        String inside = PLAIN + "<target><something-new/></target>";
        assertTrue(PanRule.fromStoredCopy(entry(inside), 0).comparisonDigest().isEmpty());
        assertTrue(content(inside).isEmpty());
    }

    private static String entry(String inside) {
        return "<entry name=\"allow-web\" uuid=\"" + UUID + "\">" + inside + "</entry>";
    }

    private static String live(String inside) {
        return PanRule.fromStoredCopy(entry(inside), 0).comparisonDigest().orElseThrow();
    }

    private static String stored(String inside) {
        return RuleComparison.digest(content(inside).orElseThrow());
    }

    private static Optional<RuleComparison.Content> content(String inside) {
        String config = "<config><devices><entry name='d'><device-group><entry name='DG-TANGO'>"
                + "<address><entry name='host-a'><ip-netmask>192.0.2.10/32</ip-netmask></entry>"
                + "<entry name='host-b'><ip-netmask>192.0.2.11/32</ip-netmask></entry></address>"
                + "<pre-rulebase><security><rules>" + entry(inside)
                + "</rules></security></pre-rulebase></entry></device-group></entry></devices></config>";
        PolicySnapshot snapshot = new PanoramaPolicyMapper().map(META, config, "DG-TANGO", Map.of("DG-TANGO", ""),
                false);
        return StoredRuleContent.of(snapshot, snapshot.sections().get(0).rules().get(0));
    }
}
