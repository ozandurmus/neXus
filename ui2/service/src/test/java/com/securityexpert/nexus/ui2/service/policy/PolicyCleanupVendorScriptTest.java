package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository.HeaderRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository.ItemRow;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyProposalRepository.Proposal;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * Policy Insights cleanup delivery step 12: the text of the Check Point script for every action it supports, and what it
 * leaves out. Synthetic evidence only; nothing is run.
 */
class PolicyCleanupVendorScriptTest {
    private static final String POLICY = "policy-1", S = " -s \"$SID\"";
    private static final Instant AT = Instant.parse("2026-12-01T00:00:00Z");

    private final Map<String, PolicyObject> objects = new LinkedHashMap<>();
    private final List<Rule> rules = new ArrayList<>();
    private final Map<String, Map<String, Object>> facts = new LinkedHashMap<>();
    private final Map<String, PolicyCleanupObjects.Obj> scopeObjects = new LinkedHashMap<>();
    private final Map<String, List<PolicyCleanupObjects.Ref>> references = new LinkedHashMap<>();

    private PolicyObject object(String id, String name) {
        PolicyObject object = new PolicyObject(id, name, "host", List.of(), List.of(), "RESOLVED");
        objects.put(id, object);
        return object;
    }

    private Rule rule(int number, String... source) {
        Rule rule = new Rule("rule-" + number, "uid-" + number, number, "FW-TANGO rule " + number, true,
                new Cell(Arrays.asList(source), false), new Cell(List.of(), false), new Cell(List.of(), false),
                new Cell(List.of(), false), "Accept", "Log", "", Map.of("layer-name", List.of("Network")));
        rules.add(rule);
        return rule;
    }

    private Section section() {
        return new Section("layer-1", "Network", "CP access layer", null, rules);
    }

    private PolicySnapshot snapshot() {
        return new PolicySnapshot(new Metadata(POLICY, "source-1", "Synthetic manager", "CP", "domain-1", "Synthetic domain",
                "Synthetic package", AT.toString(), "artifact-1", List.of()), List.of(section()), objects);
    }

    private ItemRow ruleItem(int order, Rule rule, String option, Rule target) {
        RuleVersion version = RuleVersion.compute(snapshot(), section(), rule);
        return new ItemRow("item-" + order, "proposal-1", order, PolicyDisabledRuleFacts.historyRuleKey(section(), rule), rule.id(),
                "", false, rule.number(), rule.name(), "layer-1", version.hashVersion(), version.ruleHash(),
                version.objectsHashUnknown() ? null : version.objectsHash(), version.objectsHashUnknown(), "unused", "I10",
                "SUPPORTED", List.of(), option, target == null ? null : PolicyDisabledRuleFacts.historyRuleKey(section(), target),
                target == null ? null : RuleVersion.compute(snapshot(), section(), target).ruleHash(), null, "NO_BEHAVIOUR_CHANGE",
                List.of(), null, "PENDING", null);
    }

    private PolicyCleanupObjects.Obj scopeObject(String id, String type) {
        var object = new PolicyCleanupObjects.Obj(id, "FW-TANGO-" + id, type, "hash-" + id, "PROVEN", 0, 0, List.of());
        scopeObjects.put(id, object);
        return object;
    }

    private String referenceHash(String id) {
        return PolicyCleanupObjects.sha256(String.join("\n",
                references.getOrDefault(id, List.of()).stream().map(PolicyCleanupObjects.Ref::line).sorted().toList()));
    }

    private ItemRow objectItem(int order, PolicyCleanupObjects.Obj object, String option, PolicyCleanupObjects.Obj target) {
        return new ItemRow("item-" + order, "proposal-1", order, "object:" + object.id(), object.id(), "", false, order,
                object.name(), "", 1, object.hash(), referenceHash(object.id()), false, "objects", "I11", "PROVEN", List.of(), option,
                target == null ? null : "object:" + target.id(), target == null ? null : target.hash(), null, "NO_BEHAVIOUR_CHANGE",
                List.of(), null, "PENDING", null);
    }

    private PolicyCleanupVendorScript.Script generate(ItemRow... items) {
        HeaderRow header = new HeaderRow("proposal-1", "correlation-1", POLICY, "source-1", "domain-1", "CP", "Synthetic", null,
                null, AT, true, null, null, false, "NOT_PROVEN", "APPROVED", "PENDING", "ab".repeat(32), "USR-1", AT, null, null,
                "USR-1", AT, null, null, null, null, null, null);
        var scope = new PolicyCleanupObjects.Scope("scope-1", "CP", "source-1", "domain-1", "DOMAIN", "Synthetic domain", AT, true,
                scopeObjects, List.of(), List.of(), references, List.of(), 1, Map.of());
        return PolicyCleanupVendorScript.generate(new PolicyCleanupVendorScript.Input("run-1", 1,
                new Proposal(header, List.of(items)), id -> Optional.of(snapshot()), Optional.of(scope), facts));
    }

    private static List<String> commands(PolicyCleanupVendorScript.Script script) {
        return script.text().lines().filter(line -> line.startsWith("mgmt_cli ")).toList();
    }

    private static List<String> reasons(PolicyCleanupVendorScript.Script script) {
        return script.omitted().stream().map(PolicyCleanupVendorScript.Omitted::reason).toList();
    }

    @Test
    void disableDeleteAndMoveAddressRulesByUidAndLayer() {
        Rule one = rule(1), two = rule(2), three = rule(3);
        var script = generate(ruleItem(1, one, "DISABLE_RULE", null), ruleItem(2, two, "DELETE_RULE", null),
                ruleItem(3, three, "REORDER_RULE", one), ruleItem(4, rule(4), "KEEP_WITH_REASON", null));
        assertEquals(List.of("mgmt_cli set access-rule uid 'uid-1' layer 'Network' enabled false" + S,
                "mgmt_cli delete access-rule uid 'uid-2' layer 'Network'" + S,
                "mgmt_cli set access-rule uid 'uid-3' layer 'Network' new-position.above 'uid-1'" + S), commands(script));
        assertEquals(3, script.commandCount());
        assertEquals(1, script.kept());
        assertTrue(script.omitted().isEmpty());
    }

    @Test
    void theScriptNeedsASessionAndNeverPublishesOrLogsIn() {
        var script = generate(ruleItem(1, rule(1), "DELETE_RULE", null));
        assertTrue(script.text().startsWith("#!/bin/sh\n"));
        assertTrue(script.text().contains("\nset -eu\nSID=\"${1:-}\"\nif [ ! -s \"$SID\" ]; then"), script.text());
        assertTrue(commands(script).stream().allMatch(c -> c.endsWith(S)));
        assertFalse(commands(script).stream().anyMatch(c -> c.matches("mgmt_cli (publish|login|install-policy|discard).*")));
    }

    @Test
    void aMemberIsRemovedByNameAndTheLastOneNever() {
        object("o1", "FW-TANGO-01");
        object("o2", "FW-TANGO-02");
        Rule both = rule(1, "o1", "o2"), single = rule(2, "o1");
        facts.put("item-1", Map.of("cells", Map.of("source", List.of("o2"))));
        facts.put("item-2", Map.of("cells", Map.of("source", List.of("o1"))));
        var script = generate(ruleItem(1, both, "REMOVE_MEMBER", null), ruleItem(2, single, "REMOVE_MEMBER", null));
        assertEquals(List.of("mgmt_cli set access-rule uid 'uid-1' layer 'Network' source.remove 'FW-TANGO-02'" + S),
                commands(script));
        assertEquals(List.of(PolicyCleanupVendorScript.LAST_MEMBER), reasons(script));
    }

    @Test
    void unreferencedObjectsAreDeletedByTheirType() {
        List<ItemRow> items = new ArrayList<>();
        List<String> expected = new ArrayList<>();
        for (String type : List.of("host", "network", "address-range", "group", "group-with-exclusion", "service-tcp",
                "service-udp", "service-group")) {
            var object = scopeObject(type, type);
            items.add(objectItem(items.size() + 1, object, "REMOVE_OBJECT", null));
            expected.add("mgmt_cli delete " + type + " name 'FW-TANGO-" + type + "'" + S);
        }
        items.add(objectItem(items.size() + 1, scopeObject("icmp", "service-icmp"), "REMOVE_OBJECT", null));
        var used = scopeObject("used", "host");
        references.put("used", List.of(new PolicyCleanupObjects.Ref(POLICY, "rule-1", 1, "r", "source", null, null, null, null, null)));
        items.add(objectItem(items.size() + 1, used, "REMOVE_OBJECT", null));
        var script = generate(items.toArray(ItemRow[]::new));
        assertEquals(expected, commands(script));
        assertEquals(List.of(PolicyCleanupVendorScript.OBJECT_TYPE_NOT_SUPPORTED,
                PolicyCleanupVendorScript.CHANGED_SINCE_APPROVAL), reasons(script));
    }

    @Test
    void duplicateReferencesGetTheCanonicalObjectBeforeTheDuplicateIsRemoved() {
        var keep = scopeObject("keep", "host");
        var first = scopeObject("dup1", "host");
        var second = scopeObject("dup2", "host");
        scopeObject("grp", "group");
        Rule rule = rule(1);
        var version = RuleVersion.compute(snapshot(), section(), rule);
        var inRule = new PolicyCleanupObjects.Ref(POLICY, rule.id(), 1, "r", "source", version.ruleHash(), version.objectsHash(),
                null, null, null);
        var inGroup = new PolicyCleanupObjects.Ref(null, null, 0, null, null, null, null, "grp", "FW-TANGO-grp", "hash-grp");
        references.put("dup1", List.of(inRule, inGroup));
        references.put("dup2", List.of(inRule));
        var script = generate(objectItem(1, first, "CONSOLIDATE_OBJECT", keep), objectItem(2, second, "CONSOLIDATE_OBJECT", keep));
        String access = "mgmt_cli set access-rule uid 'uid-1' layer 'Network' ";
        String group = "mgmt_cli set group name 'FW-TANGO-grp' ";
        assertEquals(List.of(access + "source.add 'FW-TANGO-keep'" + S, access + "source.remove 'FW-TANGO-dup1'" + S,
                group + "members.add 'FW-TANGO-keep'" + S, group + "members.remove 'FW-TANGO-dup1'" + S,
                access + "source.remove 'FW-TANGO-dup2'" + S), commands(script));
    }

    @Test
    void aReferenceTheScriptCannotReplaceLeavesTheWholeObjectOut() {
        var keep = scopeObject("keep", "host");
        var duplicate = scopeObject("dup", "host");
        scopeObject("grp", "group");
        references.put("dup", List.of(
                new PolicyCleanupObjects.Ref(null, null, 0, null, null, null, null, "grp", "FW-TANGO-grp", "hash-grp"),
                new PolicyCleanupObjects.Ref(POLICY, "rule-1", 1, "r", "translated-source", "x", "y", null, null, null)));
        var script = generate(objectItem(1, duplicate, "CONSOLIDATE_OBJECT", keep));
        assertTrue(commands(script).isEmpty());
        assertEquals(List.of(PolicyCleanupVendorScript.REFERENCE_NOT_SUPPORTED), reasons(script));
    }

    @Test
    void aNewRuleIsNeverScripted() {
        Rule one = rule(1), two = rule(2);
        var script = generate(ruleItem(1, one, "MERGE_RULES", two), ruleItem(2, two, "NARROW_RULE", null));
        assertTrue(commands(script).isEmpty());
        assertEquals(List.of(PolicyCleanupVendorScript.NEW_RULE_NOT_SCRIPTED, PolicyCleanupVendorScript.NEW_RULE_NOT_SCRIPTED),
                reasons(script));
        assertTrue(script.text().contains("NOT IN THIS SCRIPT"));
    }

    @Test
    void aChangedRuleIsLeftOutAndSoAreTheMovesAfterIt() {
        Rule one = rule(1), two = rule(2), three = rule(3);
        ItemRow moveTwo = ruleItem(1, two, "REORDER_RULE", one), moveThree = ruleItem(2, three, "REORDER_RULE", one);
        rules.set(1, new Rule(two.id(), two.uuid(), 2, two.name(), false, two.source(), two.destination(), two.service(),
                two.application(), two.action(), two.log(), two.comment(), two.extras()));
        var script = generate(moveTwo, moveThree);
        assertTrue(commands(script).isEmpty());
        assertEquals(List.of(PolicyCleanupVendorScript.CHANGED_SINCE_APPROVAL, PolicyCleanupVendorScript.AFTER_AN_OMITTED_MOVE),
                reasons(script));
    }

    @Test
    void aValueThatCouldBeMisreadIsNeverWrittenAndACommentCannotStartACommand() {
        for (String bad : List.of("a'b", "a\"b", "a\\b", "a\nrm -rf x", "a\u2028b", "")) {
            assertFalse(PolicyCleanupVendorScript.safe(bad), bad);
        }
        var odd = new PolicyCleanupObjects.Obj("o", "x'; reboot; '", "host", "h", "PROVEN", 0, 0, List.of());
        scopeObjects.put("o", odd);
        Rule rule = new Rule("rule-9", "uid-9", 9, "name\nmgmt_cli publish", true, new Cell(List.of(), false),
                new Cell(List.of(), false), new Cell(List.of(), false), new Cell(List.of(), false), "Accept", "Log", "",
                Map.of("layer-name", List.of("Network")));
        rules.add(rule);
        var script = generate(objectItem(1, odd, "REMOVE_OBJECT", null), ruleItem(2, rule, "DELETE_RULE", null));
        assertEquals(List.of("mgmt_cli delete access-rule uid 'uid-9' layer 'Network'" + S), commands(script));
        assertEquals(List.of(PolicyCleanupVendorScript.VALUE_NOT_SAFE_TO_QUOTE), reasons(script));
        assertFalse(script.text().contains("reboot"));
        assertTrue(script.text().contains("(not printable)"));
    }

    @Test
    void theScriptAndItsFileAreWithheldByTheMaskedProjection() {
        var script = generate(ruleItem(1, rule(1), "DELETE_RULE", null));
        String masked = String.valueOf(PolicyCleanupRunPrivacy.mask(Map.of("script", script.text(), "fileName", "x.sh"),
                "cleanupRun", new TopologyNamePseudonymizer(new byte[32])));
        assertFalse(masked.contains("FW-TANGO"), masked);
        assertFalse(masked.contains("mgmt_cli"), masked);
    }
}
