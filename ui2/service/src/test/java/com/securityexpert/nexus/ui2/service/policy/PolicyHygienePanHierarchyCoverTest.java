package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import static org.junit.jupiter.api.Assertions.*;

import com.securityexpert.nexus.ui2.policy.PanoramaPolicyMapper;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicyXml;
import java.util.*;
import org.junit.jupiter.api.Test;

/**
 * A Palo Alto shadow verdict over a Panorama device-group hierarchy, mapped end to end as the collector maps it
 * ({@link PanoramaPolicyMapper#mapUnverifiedPrecedence}) and graded by {@link PolicyHygiene}. Pins the three questions of
 * the S2 follow-up root cause (POLICY_INSIGHTS_S2_REAL_ENV_RESULT_2026_12_15.md, "S2 follow-ups 2 and 3"):
 * <ul>
 * <li>which rules a package compares: Shared, then the ancestors, then the group itself -- never another device group, even
 * one holding a rule of the same name with other selectors (the comparison side joins by rule name);</li>
 * <li>which scope an object resolves from: the package's own chain, and an object whose definitions in that chain
 * disagree is UNKNOWN, so the rule is never proven shadowed;</li>
 * <li>whether the covering rule precedes the subject: pre-rules top-down, then post-rules bottom-up.</li>
 * </ul>
 * Synthetic names and documentation addresses only.
 */
class PolicyHygienePanHierarchyCoverTest {
    private static final Map<String, String> PARENTS = Map.of("Synthetic child", "Synthetic parent");
    // "Synthetic other group" is a top-level group outside the child's chain. Panorama keeps rule names unique within one
    // chain only, so it may hold a rule of the same name as one the child inherits.

    private static Metadata meta(String group) {
        return new Metadata("policy-" + group.replace(' ', '-'), "manager-1", "Synthetic manager", "PAN", "container-" + group.replace(' ', '-'),
                group, "Synthetic policy", "2026-12-18T06:00:00Z", "artifact-1", List.of(new Target("device-1", "FW-TANGO-04", "vsys1", "UNKNOWN")));
    }
    private static String rule(String name, String destination, String service) {
        // Panorama gives every rule its own uuid, also two rules of one name in two groups.
        return "<entry name='" + name + "' uuid='uuid-" + (name + " " + destination + " " + service).replaceAll("[^A-Za-z0-9]", "-") + "'>"
                + "<from><member>any</member></from><to><member>any</member></to><source><member>any</member></source>"
                + "<destination><member>" + destination + "</member></destination><service><member>" + service + "</member></service>"
                + "<application><member>any</member></application><action>allow</action></entry>";
    }
    private static String rules(String phase, String... entries) {
        return "<" + phase + "><security><rules>" + String.join("", entries) + "</rules></security></" + phase + ">";
    }
    /**
     * Shared defines the web service and the covered network. The parent's pre-rule "Synthetic cover" holds the child's
     * subject; another top-level group holds a rule of the same name whose destination and service do not; the parent's post-rule
     * "Synthetic late" follows every child rule. {@code childObjects} is extra object XML of the child group.
     */
    private static String config(String childObjects) {
        return "<config><shared>"
                + "<address><entry name='Synthetic net'><ip-netmask>198.51.100.0/24</ip-netmask></entry></address>"
                + "<service><entry name='Synthetic web'><protocol><tcp><port>8080</port></tcp></protocol></entry>"
                + "<entry name='Synthetic tls'><protocol><tcp><port>443</port></tcp></protocol></entry></service>"
                + "</shared><devices><entry name='localhost.localdomain'><device-group>"
                + "<entry name='Synthetic parent'>"
                + rules("pre-rulebase", rule("Synthetic cover", "Synthetic net", "Synthetic web"))
                + rules("post-rulebase", rule("Synthetic late", "192.0.2.20", "Synthetic web"))
                + "</entry>"
                + "<entry name='Synthetic child'>" + childObjects
                + rules("pre-rulebase", rule("Synthetic subject", "198.51.100.8", "Synthetic web"), rule("Synthetic other", "192.0.2.16/28", "Synthetic web"))
                + "</entry>"
                + "<entry name='Synthetic other group'>"
                + rules("pre-rulebase", rule("Synthetic cover", "192.0.2.0/24", "Synthetic tls"))
                + "</entry>"
                + "</device-group></entry></devices></config>";
    }
    private static PolicySnapshot map(String group, String childObjects) {
        return new PanoramaPolicyMapper().mapUnverifiedPrecedence(meta(group), PolicyXml.parse(config(childObjects)).getDocumentElement(), group, PARENTS);
    }
    private static Rule rule(PolicySnapshot snapshot, String name) {
        return snapshot.sections().stream().flatMap(s -> s.rules().stream()).filter(r -> r.name().equals(name)).findFirst().orElseThrow();
    }
    private static String scope(PolicySnapshot snapshot, Rule rule) {
        return snapshot.sections().stream().filter(s -> s.rules().contains(rule)).findFirst().orElseThrow().source();
    }
    private static PolicyHygiene.Assessment grade(PolicySnapshot snapshot, String name) {
        return PolicyHygiene.analyze(snapshot, 90, PolicyHygieneTest.NOW, PolicyHygiene.TOTAL_WORK).rules().get(rule(snapshot, name).id());
    }

    @Test void aPackageReadsOnlyItsOwnChain() {
        var child = map("Synthetic child", "");
        // The child package reads Shared, the parent and itself; the other group's rules are not in it.
        assertEquals(Set.of("Shared", "Synthetic parent", "Synthetic child"),
                new HashSet<>(child.sections().stream().map(Section::source).toList()));
        assertEquals(1, child.sections().stream().flatMap(s -> s.rules().stream()).filter(r -> r.name().equals("Synthetic cover")).count());
    }

    @Test void theInheritedCoverIsTheParentsRule() {
        var child = map("Synthetic child", "");
        var cover = rule(child, "Synthetic cover");
        assertEquals("Synthetic parent", scope(child, cover));
        assertEquals(List.of("protocol/tcp/port: 8080"), child.objects().get(cover.service().refs().get(0)).values());
        var subject = grade(child, "Synthetic subject");
        assertEquals("REDUNDANT", subject.shadowStatus());
        assertEquals(cover.id(), subject.coveringRuleId());
    }

    @Test void anotherGroupsRuleOfTheSameNameHoldsOtherSelectors() {
        // Another group's package holds a rule of the same name that does not hold the child's subject on destination or
        // service: a join by rule name that lands in that group compares the subject with that rule instead.
        var cover = rule(map("Synthetic child", ""), "Synthetic cover");
        var other = map("Synthetic other group", "");
        var namesake = rule(other, "Synthetic cover");
        assertEquals("Synthetic other group", scope(other, namesake));
        assertNotEquals(cover.uuid(), namesake.uuid());
        assertEquals(List.of("protocol/tcp/port: 443"), other.objects().get(namesake.service().refs().get(0)).values());
        assertEquals(List.of("192.0.2.0/24"), other.objects().get(namesake.destination().refs().get(0)).values());
    }

    @Test void anObjectWhoseChainDefinitionsDisagreeLeavesTheSubjectUnknownNeverRedundant() {
        // The child redefines the Shared network with another value; the precedence setting is not collected.
        var child = map("Synthetic child", "<address><entry name='Synthetic net'><ip-netmask>203.0.113.0/24</ip-netmask></entry></address>");
        var net = rule(child, "Synthetic cover").destination().refs().get(0);
        assertEquals("UNKNOWN", child.objects().get(net).status());
        assertEquals("UNKNOWN", grade(child, "Synthetic cover").shadowStatus());
        var subject = grade(child, "Synthetic subject");
        assertEquals("UNKNOWN", subject.shadowStatus());
        assertNull(subject.coveringRuleId());
    }

    @Test void aPostRuleOfTheParentFollowsEveryPreRuleOfTheChild() {
        var child = map("Synthetic child", "");
        // The parent's post-rule never covers the child's earlier pre-rule; the child's pre-rule covers it.
        assertEquals("NOT_SHADOWED", grade(child, "Synthetic other").shadowStatus());
        var late = grade(child, "Synthetic late");
        assertEquals("REDUNDANT", late.shadowStatus());
        assertEquals(rule(child, "Synthetic other").id(), late.coveringRuleId());
    }
}
