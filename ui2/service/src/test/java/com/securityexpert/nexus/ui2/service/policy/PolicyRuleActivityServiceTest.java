package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static com.securityexpert.nexus.ui2.service.policy.PanDescendantHitsTest.CHILD;
import static com.securityexpert.nexus.ui2.service.policy.PanDescendantHitsTest.PARENT;
import static com.securityexpert.nexus.ui2.service.policy.PanDescendantHitsTest.RECENT;
import static com.securityexpert.nexus.ui2.service.policy.PanDescendantHitsTest.group;
import static com.securityexpert.nexus.ui2.service.policy.PanDescendantHitsTest.hit;
import static com.securityexpert.nexus.ui2.service.policy.PanDescendantHitsTest.judge;
import static com.securityexpert.nexus.ui2.service.policy.PanDescendantHitsTest.rule;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleActivityRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;

/** Use of a rule since the last install: what a counter may and may not say. */
class PolicyRuleActivityServiceTest {

    private static final Instant INSTALL = Instant.parse("2026-12-02T08:00:00Z");
    private static final Instant AFTER = INSTALL.plusSeconds(3600);
    private static final String BEFORE_TEXT = "2026-12-01T08:00:00Z";

    private static String usage(Instant install, Long hits, String lastHit, Instant collectedAt) {
        var usage = PolicyRuleActivityService.usage(install, hits, lastHit, null, collectedAt);
        if ("UNKNOWN".equals(usage.usage())) assertNotNull(usage.reason());
        else assertNull(usage.reason());
        return usage.usage();
    }

    @Test
    void aHitSinceTheInstallIsUse() {
        assertEquals("USED", usage(INSTALL, 4L, INSTALL.toString(), AFTER));
        assertEquals("USED", usage(INSTALL, 4L, AFTER.toString(), INSTALL.minusSeconds(1)));
    }

    @Test
    void noHitSeenNeedsACounterReadAfterTheInstall() {
        assertEquals("NO_HIT_SEEN", usage(INSTALL, 0L, null, AFTER));
        assertEquals("NO_HIT_SEEN", usage(INSTALL, 9L, BEFORE_TEXT, AFTER));
        assertEquals("UNKNOWN", usage(INSTALL, 0L, null, INSTALL));
        assertEquals("UNKNOWN", usage(INSTALL, 0L, null, null));
    }

    @Test
    void aMissingValueIsUnknownNeverUnused() {
        assertEquals("UNKNOWN", usage(null, 0L, AFTER.toString(), AFTER));
        assertEquals("UNKNOWN", usage(INSTALL, null, null, AFTER));
        assertEquals("UNKNOWN", usage(INSTALL, null, "not a time", AFTER));
        assertEquals("UNKNOWN", usage(INSTALL, 3L, null, AFTER));
        assertEquals("UNKNOWN", PolicyRuleActivityService.usage(INSTALL, 0L, null, "NOT_ON_FIREWALL", AFTER).usage());
    }

    private static final PolicySnapshot PARENT_GROUP = group(PARENT, List.of("tango-01"), PARENT,
            rule("r1", "u1", "OBJ-RULE-01", hit("tango-01", 0, null)));

    private static PolicySnapshot childGroup(long hits, String lastHit) {
        return group(CHILD, List.of("bravo-02"), PARENT, rule("c1", "u1", "OBJ-RULE-01", hit("bravo-02", hits, lastHit)));
    }

    /** The one listed rule of the parent group: its own stored counter says zero hits. */
    private static Map<?, ?> listed(Function<String, Optional<PolicySnapshot>> find) {
        return listed(find, "marker");
    }

    private static Map<?, ?> listed(Function<String, Optional<PolicySnapshot>> find, String comment) {
        String id = PARENT_GROUP.metadata().id();
        var found = new PolicyRuleActivityRepository.Found(
                List.of(new PolicyRuleActivityRepository.Policy(id, "PAN", PARENT, PARENT, RECENT)),
                List.of(new PolicyRuleActivityRepository.Rule(id, "r1", "u1", 1, "OBJ-RULE-01", "Pre rules", "allow",
                        true, comment, 0L, null, null)), 1, 0);
        var installs = mock(PolicyLastInstall.class);
        when(installs.of(any())).thenReturn(Map.of(id, new PolicyLastInstall.Install(
                Instant.parse(RECENT).minusSeconds(60), "LAST_COMMIT", true, null, List.of())));
        var body = new PolicyRuleActivityService(text -> found, installs, find).search("marker", Map.of());
        return (Map<?, ?>) ((List<?>) body.get("rules")).get(0);
    }

    @Test
    void aParentRuleHitOnlyOnAChildGroupsFirewallIsUsed() {
        var rule = listed(id -> Optional.of(judge(PARENT_GROUP, childGroup(7, RECENT))));
        assertEquals("USED", rule.get("usage"));
        assertEquals(7L, rule.get("hits"));
        assertEquals(RECENT, rule.get("lastHit"));

        var quiet = listed(id -> Optional.of(judge(PARENT_GROUP, childGroup(0, null))));
        assertEquals("NO_HIT_SEEN", quiet.get("usage"));
        assertEquals(0L, quiet.get("hits"));
    }

    private static final Instant KNOWN = Instant.parse("2026-12-10T08:00:00Z");

    /** One Check Point rule, its one hit a day after {@link #KNOWN}; its policy and the rule as listed. */
    private static List<Map<?, ?>> withTyped(Instant known, Map<String, Instant> typed) {
        var found = new PolicyRuleActivityRepository.Found(
                List.of(new PolicyRuleActivityRepository.Policy("p1", "CP", "POLICY-TANGO", null, "2026-12-20T00:00:00Z")),
                List.of(new PolicyRuleActivityRepository.Rule("p1", "r1", "u1", 1, "OBJ-RULE-01", null, "Accept", true,
                        "marker", 1L, KNOWN.plusSeconds(86_400).toString(), null)), 1, 0);
        var installs = mock(PolicyLastInstall.class);
        when(installs.of(any())).thenReturn(Map.of("p1",
                new PolicyLastInstall.Install(known, known == null ? null : "POLICY_INSTALL", true, null, List.of())));
        var body = new PolicyRuleActivityService(text -> found, installs, id -> Optional.empty()).search("marker", typed);
        var policy = (Map<?, ?>) ((List<?>) body.get("policies")).get(0);
        return List.of((Map<?, ?>) policy.get("install"), (Map<?, ?>) ((List<?>) body.get("rules")).get(0));
    }

    @Test
    void aTypedInstallCountsWhenTheInstallIsUnknown() {
        assertEquals("UNKNOWN", withTyped(null, Map.of()).get(1).get("usage"));
        var listed = withTyped(null, Map.of("p1", KNOWN));
        assertEquals(KNOWN.toString(), listed.get(0).get("lastInstall"));
        assertNull(listed.get(0).get("readInstall"));
        assertNull(listed.get(0).get("basis"));
        assertEquals(true, listed.get(0).get("typed"));
        assertEquals(false, listed.get(0).get("crossChecked"));
        assertEquals("Typed in by hand; not read from a firewall.", listed.get(0).get("warning"));
        assertEquals("USED", listed.get(1).get("usage"));
    }

    @Test
    void ofTheKnownAndTheTypedInstallTheLaterOneCounts() {
        Instant typed = KNOWN.plusSeconds(2 * 86_400);
        var later = withTyped(KNOWN, Map.of("p1", typed));
        assertEquals(typed.toString(), later.get(0).get("lastInstall"));
        assertEquals(KNOWN.toString(), later.get(0).get("readInstall"));
        assertEquals(true, later.get(0).get("typed"));
        assertEquals("NO_HIT_SEEN", later.get(1).get("usage"));

        for (var entries : List.of(Map.of("p1", KNOWN.minusSeconds(1)), Map.of("p1", KNOWN), Map.of("other", typed))) {
            var read = withTyped(KNOWN, entries);
            assertEquals(KNOWN.toString(), read.get(0).get("lastInstall"));
            assertEquals(false, read.get(0).get("typed"));
            assertEquals("POLICY_INSTALL", read.get(0).get("basis"));
            assertEquals(true, read.get(0).get("crossChecked"));
            assertNull(read.get(0).get("warning"));
            assertEquals("USED", read.get(1).get("usage"));
        }
    }

    @Test
    void aRuleWithoutACommentIsListed() {
        var rule = listed(id -> Optional.of(judge(PARENT_GROUP, childGroup(0, null))), null);
        assertNull(rule.get("comment"));
        assertEquals("u1", rule.get("uid"));
    }

    @Test
    void aChildGroupWithoutAStoredSnapshotIsUnknown() {
        var rule = listed(id -> Optional.of(judge(PARENT_GROUP)));
        assertEquals("UNKNOWN", rule.get("usage"));
        assertNull(rule.get("hits"));
        assertEquals("Device group " + CHILD + " has no stored hit counts for this rule.", rule.get("usageReason"));
    }

    @Test
    void countersThatCannotBeWidenedAreUnknownNeverNoHitSeen() {
        for (Function<String, Optional<PolicySnapshot>> find : List.<Function<String, Optional<PolicySnapshot>>>of(
                id -> Optional.empty(), id -> {
                    throw new IllegalStateException("synthetic");
                })) {
            var rule = listed(find);
            assertEquals("UNKNOWN", rule.get("usage"));
            assertNull(rule.get("hits"));
            assertNotNull(rule.get("usageReason"));
        }
    }
}
