package com.securityexpert.nexus.ui2.service.change;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.platform.policyedit.MergeOrder;
import com.securityexpert.nexus.ui2.platform.policyedit.NameFormats;
import com.securityexpert.nexus.ui2.policy.CpObjectInventory;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;

/** The merged rule of one I5 finding as it would be written, its place and both proofs. Synthetic data only. */
class MergeCompilerTest {

    private static final String POLICY = "policy-1", SOURCE = "mgr-1", DOMAIN = "domain-1", REQUEST = "OCO123456";
    private static final String AT = "2026-12-27T06:00:00Z", LISTED_AT = "2026-12-27T05:00:00Z";
    private static final List<String> SERVERS = List.of("s1"), WEB = List.of("https");

    // ---- fixture ----

    private final Map<String, PolicySnapshot.PolicyObject> objects = new LinkedHashMap<>();
    private final List<CpObjectInventory.Item> items = new ArrayList<>();
    private final List<PolicySnapshot.Rule> rules = new ArrayList<>();
    private String vendor = "CP", containerName = "domain-one", sectionSource = "CP access layer";

    MergeCompilerTest() {
        object("any", "ANY", "any", List.of());
        object("targets", "Policy Targets", "gateway", List.of());
        object("gw", "FW-TANGO-04", "gateway", List.of());
        for (int i = 1; i <= 9; i++) host("c" + i, "client-" + i, "198.51.100." + i);
        host("s1", "server-1", "192.0.2.1");
        host("s2", "server-2", "192.0.2.2");
        object("https", "https", "service", List.of(), "protocol: tcp", "port: 443");
        object("group", "client-group", "group", List.of(ref("c1"), ref("c2")));
        object("opaque", "dynamic-1", "dynamic-object", List.of());
    }

    private static String ref(String uid) {
        return PolicySnapshot.ref(POLICY, "object", uid);
    }

    private void object(String uid, String name, String type, List<String> members, String... values) {
        objects.put(ref(uid), new PolicySnapshot.PolicyObject(ref(uid), name, type, members, List.of(values), "RESOLVED"));
    }

    private void host(String uid, String name, String address) {
        object(uid, name, "address", List.of(), "ipv4-address: " + address);
        items.add(new CpObjectInventory.Item(PolicySnapshot.ref(SOURCE, DOMAIN, "object", uid), uid, name, "host", List.of(),
                List.of("ipv4-address: " + address), null, List.of()));
    }

    private static Map<String, List<String>> extras() {
        var extras = new LinkedHashMap<String, List<String>>();
        extras.put("install-on", List.of(ref("targets")));
        for (String column : List.of("time", "vpn", "content")) extras.put(column, List.of(ref("any")));
        extras.put("layer-name", List.of("Network"));
        for (String setting : List.of("accounting", "alert", "per-connection", "per-session")) {
            extras.put("track-" + setting, List.of("false"));
        }
        return extras;
    }

    private static PolicySnapshot.Cell cell(List<String> uids, boolean negated) {
        return new PolicySnapshot.Cell(uids.stream().map(MergeCompilerTest::ref).toList(), negated);
    }

    private static String uid(int number) {
        return number + "1111111-0000-4000-8000-000000000001";
    }

    private void rule(int number, List<String> source, List<String> destination, List<String> service, String action, Boolean on,
            String log, boolean negated, Map<String, List<String>> extras) {
        rules.add(new PolicySnapshot.Rule("rule-" + number, uid(number), number, "RULE-" + number, on, cell(source, negated),
                cell(destination, false), cell(service, false), new PolicySnapshot.Cell(List.of(), false), action, log,
                "comment-" + number, extras));
    }

    private void accept(int number, List<String> source, List<String> destination) {
        rule(number, source, destination, WEB, "Accept", true, "Log", false, extras());
    }

    private void drop(int number, List<String> source, List<String> destination) {
        rule(number, source, destination, List.of("any"), "Drop", true, "Log", false, extras());
    }

    private MergePlan merge(String cell, int... numbers) {
        var metadata = new PolicySnapshot.Metadata(POLICY, SOURCE, "manager", vendor, DOMAIN, containerName, "standard", AT,
                "artefact", List.of());
        var snapshot = new PolicySnapshot(metadata,
                List.of(new PolicySnapshot.Section("section-1", "Network", sectionSource, null, rules)), objects);
        var lists = List.of(new CpObjectInventory(SOURCE, DOMAIN, "hosts", LISTED_AT, "RESOLVED", "", items, 1, 0));
        var ids = java.util.Arrays.stream(numbers).mapToObj(number -> "rule-" + number).toList();
        return MergeCompiler.compile(new MergeOrder(ids, cell, REQUEST), snapshot, lists, NameFormats.DEFAULTS);
    }

    private static List<String> codes(List<EditPlan.Notice> notices) {
        return notices.stream().map(EditPlan.Notice::code).toList();
    }

    private static List<String> names(List<MergePlan.Entry> entries) {
        return entries.stream().map(MergePlan.Entry::name).toList();
    }

    private static void assertProven(MergePlan plan) {
        assertEquals(List.of(), plan.refusals());
        assertEquals("INSIDE", plan.notWider().state(), plan.notWider().reason());
        assertEquals("INSIDE", plan.nothingLost().state(), plan.nothingLost().reason());
        assertEquals(MergePlan.PlaceState.SAFE, plan.place().state());
        assertEquals(MergePlan.State.PROVEN, plan.state());
    }

    // ---- the plan ----

    @Test
    void twoRulesThatMergeExactlyGiveTheRuleThePlaceAndTheOldRulesDisabled() {
        accept(1, List.of("c1"), SERVERS);
        accept(2, List.of("c2"), SERVERS);

        var plan = merge("source", 1, 2);

        assertProven(plan);
        var rule = plan.rule();
        assertEquals("OCO-11111111-1", rule.name());
        assertEquals(REQUEST, rule.comment());
        assertEquals("Accept", rule.action());
        assertEquals("type=Log", rule.track().get(0));
        assertEquals(List.of("Policy Targets"), rule.installOn());
        assertEquals(List.of(new MergePlan.Entry("client-1", "host", "198.51.100.1", "c1"),
                new MergePlan.Entry("client-2", "host", "198.51.100.2", "c2")), rule.source());
        assertEquals(List.of("server-1"), names(rule.destination()));
        assertEquals("443", rule.service().get(0).value());
        assertNull(rule.service().get(0).uid(), "no stored list holds it");
        assertEquals(uid(1), plan.place().anchorUid());
        assertEquals("Network", plan.place().layer());
        assertEquals(0, plan.place().rulesBetween());
        assertEquals(List.of(uid(1), uid(2)), plan.oldRules().stream().map(MergePlan.OldRule::uid).toList());
        assertTrue(plan.oldRules().stream().allMatch(old -> "DISABLED".equals(old.after())));
        assertEquals("comment-2", plan.oldRules().get(1).comment());
        assertEquals(AT, plan.policyCollectedAt());
        assertEquals(LISTED_AT, plan.objectsCollectedAt());
        assertEquals(List.of("HISTORY_STAYS_WITH_OLD_RULES", "ACTION_SETTINGS_NOT_COMPARED", "OBJECT_UID_NOT_STORED"),
                codes(plan.warnings()));
    }

    @Test
    void destinationAndServiceMergeTheSameWay() {
        object("ssh", "ssh", "service", List.of(), "protocol: tcp", "port: 22");
        accept(1, List.of("c1"), List.of("s1"));
        accept(2, List.of("c1"), List.of("s2"));
        rule(3, List.of("c1"), List.of("s2"), List.of("ssh"), "Accept", true, "Log", false, extras());

        var destination = merge("destination", 1, 2);
        assertProven(destination);
        assertEquals(List.of("server-1", "server-2"), names(destination.rule().destination()));
        var service = merge("service", 2, 3);
        assertProven(service);
        assertEquals(List.of("https", "ssh"), names(service.rule().service()));
    }

    @Test
    void threeRulesThatMergeExactlyAreProvenInPolicyOrder() {
        for (int number = 1; number <= 3; number++) accept(number, List.of("c" + number), SERVERS);

        var plan = merge("source", 3, 1, 2);

        assertProven(plan);
        assertEquals(List.of("client-1", "client-2", "client-3"), names(plan.rule().source()));
        assertEquals(List.of(uid(1), uid(2), uid(3)), plan.oldRules().stream().map(MergePlan.OldRule::uid).toList());
        assertEquals(0, plan.place().rulesBetween(), "the second old rule is not counted as one in between");
    }

    @Test
    void groupMembersAreOpenedForTheProof() {
        // The second rule is inside the first only when the group is opened: client-1 is one of its members.
        accept(1, List.of("group"), List.of("s1", "s2"));
        accept(2, List.of("c1"), List.of("s1"));

        var plan = merge("source", 1, 2);

        assertProven(plan);
        assertEquals(new MergePlan.Entry("client-group", "group", null, null), plan.rule().source().get(0));
    }

    @Test
    void anyStandsAloneInTheMergedCell() {
        accept(1, List.of("c1"), SERVERS);
        accept(2, List.of("any"), SERVERS);

        var plan = merge("source", 1, 2);

        assertProven(plan);
        assertEquals(List.of("Any"), names(plan.rule().source()));
    }

    // ---- the proofs ----

    @Test
    void aNewCombinationIsWiderAndRefused() {
        accept(1, List.of("c1"), List.of("s1", "s2"));
        accept(2, List.of("c2"), List.of("s1"));

        var plan = merge("source", 1, 2);

        assertEquals(MergePlan.State.REFUSED, plan.state());
        assertEquals(List.of("WIDER_THAN_OLD_RULES"), codes(plan.refusals()));
        assertEquals("WIDER", plan.notWider().state());
        assertEquals("The merged rule allows new combinations of source and destination that no old rule allows.",
                plan.notWider().reason());
        assertEquals("INSIDE", plan.nothingLost().state());
    }

    @Test
    void aNewCombinationOfOnlyOneOfThreeRulesIsFound() {
        accept(1, List.of("c1"), List.of("s1", "s2"));
        accept(2, List.of("c2"), List.of("s1", "s2"));
        accept(3, List.of("c3"), List.of("s1"));

        assertEquals("WIDER", merge("source", 1, 2, 3).notWider().state());
    }

    @Test
    void trafficThatWouldBeLostIsRefused() {
        accept(1, List.of("c1"), List.of("s1"));
        accept(2, List.of("c1"), List.of("s2"));

        var plan = merge("source", 1, 2);

        assertEquals(List.of("LOSES_TRAFFIC"), codes(plan.refusals()));
        assertEquals("INSIDE", plan.notWider().state());
        assertEquals("destination", plan.nothingLost().cell());
        assertEquals("Rule 2 allows traffic that the merged rule does not: its destination holds more.",
                plan.nothingLost().reason());
    }

    @Test
    void anUnreadableObjectIsCannotTellAndNeverProven() {
        accept(1, List.of("c1"), List.of("s1", "opaque"));
        accept(2, List.of("c2"), List.of("s1"));

        var plan = merge("source", 1, 2);

        assertEquals(MergePlan.State.CANNOT_TELL, plan.state());
        assertEquals("CANNOT_TELL", plan.notWider().state());
        assertEquals("destination", plan.notWider().cell());
        assertEquals("CANNOT_TELL", plan.nothingLost().state());
        assertEquals(List.of(), plan.refusals());
    }

    // ---- the place ----

    @Test
    void aBlockingRuleInBetweenThatOverlapsWithALaterOldRuleMakesThePlaceUnsafe() {
        accept(1, List.of("c1"), SERVERS);
        drop(2, List.of("c2", "c9"), SERVERS);
        accept(3, List.of("c2"), SERVERS);

        var plan = merge("source", 1, 3);

        assertEquals(MergePlan.State.REFUSED, plan.state());
        assertEquals(List.of("PLACE_NOT_SAFE"), codes(plan.refusals()));
        assertEquals(MergePlan.PlaceState.UNSAFE, plan.place().state());
        var inTheWay = plan.place().inTheWay().get(0);
        assertEquals(uid(2), inTheWay.uid());
        assertEquals("Drop", inTheWay.action());
        assertEquals("Rule 2 (action Drop) stands between the old rules and overlaps with rule 3. "
                + "The merged rule would be above it and would accept that traffic first.", inTheWay.reason());
    }

    @Test
    void aRuleInBetweenThatCannotChangeTheResultLeavesThePlaceSafe() {
        accept(1, List.of("c1"), SERVERS);
        // Overlaps only with the first old rule, which is above it already.
        drop(2, List.of("c1"), SERVERS);
        drop(3, List.of("c9"), SERVERS);
        rule(4, List.of("any"), SERVERS, WEB, "Drop", false, "Log", false, extras());
        accept(5, List.of("c2"), SERVERS);

        var plan = merge("source", 1, 5);

        assertProven(plan);
        assertEquals(2, plan.place().rulesBetween(), "the disabled rule is not counted");
    }

    @Test
    void aRuleInBetweenThatCannotBeReadLeavesThePlaceOpen() {
        accept(1, List.of("c1"), SERVERS);
        drop(2, List.of("opaque"), SERVERS);
        accept(3, List.of("c2"), SERVERS);

        var plan = merge("source", 1, 3);

        assertEquals(MergePlan.State.CANNOT_TELL, plan.state());
        assertEquals(MergePlan.PlaceState.CANNOT_TELL, plan.place().state());
        assertEquals(uid(2), plan.place().inTheWay().get(0).uid());
        assertEquals(List.of(), plan.refusals());
    }

    @Test
    void anInlineLayerInBetweenCountsAsAnotherActionAndAnotherLogOnlyWarns() {
        accept(1, List.of("c1"), SERVERS);
        rule(2, List.of("c2"), SERVERS, WEB, "Accept", true, "None", false, extras());
        accept(3, List.of("c2"), SERVERS);

        var logged = merge("source", 1, 3);
        assertProven(logged);
        assertTrue(codes(logged.warnings()).contains("LOG_MAY_CHANGE"));

        rules.remove(1);
        var inline = extras();
        inline.put("inline-layer", List.of("layer-uid"));
        rule(2, List.of("c2"), SERVERS, WEB, "Accept", true, "Log", false, inline);
        rules.add(1, rules.remove(2));
        assertEquals(List.of("PLACE_NOT_SAFE"), codes(merge("source", 1, 3).refusals()));
    }

    // ---- what is not merged ----

    private void assertStopped(String code, MergePlan plan) {
        assertEquals(List.of(code), codes(plan.refusals()));
        assertEquals(MergePlan.State.REFUSED, plan.state());
        assertNull(plan.rule());
        assertNull(plan.place());
        assertFalse(plan.refusals().get(0).text().isBlank());
    }

    private void second(String code, String action, Boolean on, String log, boolean negated, String extra, String... value) {
        rules.clear();
        accept(1, List.of("c1"), SERVERS);
        var extras = extras();
        if (extra != null) extras.put(extra, List.of(value));
        rule(2, List.of("c2"), SERVERS, WEB, action, on, log, negated, extras);
        assertStopped(code, merge("source", 1, 2));
    }

    @Test
    void aRuleThatCannotBeRewrittenIsRefusedWithTheReasonOfTheNarrowing() {
        second("ANCHOR_NOT_ACCEPT", "Drop", true, "Log", false, null);
        second("ANCHOR_DISABLED", "Accept", false, "Log", false, null);
        second("ANCHOR_NEGATED", "Accept", true, "Log", true, null);
        second("ANCHOR_OPENS_INLINE_LAYER", "Accept", true, "Log", false, "inline-layer", "layer-uid");
        second("ANCHOR_HAS_VPN", "Accept", true, "Log", false, "vpn", ref("gw"));
        second("ANCHOR_HAS_CONTENT", "Accept", true, "Log", false, "content", ref("gw"));
        second("ANCHOR_HAS_TIME", "Accept", true, "Log", false, "time", ref("gw"));
        second("ANCHOR_CANNOT_BE_COMPARED", "Accept", true, "Log", false, "install-on", "not-stored");
    }

    @Test
    void anotherTrackOrInstallOnIsRefused() {
        second("SETTING_DIFFERS", "Accept", true, "None", false, null);
        second("SETTING_DIFFERS", "Accept", true, "Log", false, "track-accounting", "true");
        second("SETTING_DIFFERS", "Accept", true, "Log", false, "install-on", ref("gw"));
    }

    @Test
    void aChangedPolicyWithoutOneOfTheRulesIsRefused() {
        accept(1, List.of("c1"), SERVERS);

        assertStopped("ANCHOR_NOT_FOUND", merge("source", 1, 2));
    }

    @Test
    void anotherVendorTheGlobalDomainAndAnotherCellAreRefused() {
        accept(1, List.of("c1"), SERVERS);
        accept(2, List.of("c2"), SERVERS);

        assertStopped("CELL_NOT_MERGEABLE", merge("application", 1, 2));
        containerName = "Global";
        assertStopped("GLOBAL_DOMAIN", merge("source", 1, 2));
        vendor = "PAN";
        assertStopped("VENDOR_NOT_YET", merge("source", 1, 2));
    }

    @Test
    void aNameThatAlreadyStandsIsSaid() {
        accept(1, List.of("c1"), SERVERS);
        accept(2, List.of("c2"), SERVERS);
        var old = rules.get(1);
        rules.set(1, new PolicySnapshot.Rule(old.id(), old.uuid(), old.number(), "OCO-11111111-1", old.enabled(), old.source(),
                old.destination(), old.service(), old.application(), old.action(), old.log(), old.comment(), old.extras()));

        assertTrue(codes(merge("source", 1, 2).warnings()).contains("RULE_NAME_IN_USE"));
    }
}
