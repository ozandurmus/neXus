package com.securityexpert.nexus.ui2.service.policy;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PanPolicyInventoryRepository.ScopeNode;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import static com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import com.securityexpert.nexus.ui2.service.privacy.*;
import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.jooq.tools.jdbc.MockConnection;
import org.jooq.tools.jdbc.MockResult;
import java.time.Instant;
import java.util.*;

/** A Panorama group's rule is judged over its own firewalls and those of every child group that runs it. */
class PanDescendantHitsTest {
    static final Instant NOW = Instant.parse("2026-12-20T00:00:00Z");
    static final String SOURCE = "source-1", RECENT = "2026-12-19T00:00:00Z";
    static final String PARENT = "DG-TANGO", CHILD = "DG-BRAVO";

    static String container(String group) { return ref(SOURCE, "device-group", group); }

    static ScopeNode scope(String group, String parent) {
        return new ScopeNode(container(group), "DEVICE_GROUP", parent == null ? ref(SOURCE, "shared") : container(parent),
                parent == null ? 1 : 2, group, null, null, "RESOLVED", null, 0, "g", "h");
    }
    static final List<ScopeNode> SCOPES = List.of(scope(PARENT, null), scope(CHILD, PARENT));

    static FirewallHits hit(String device, long hits, String last) {
        return new FirewallHits(device, "vsys1", hits, null, last, "2025-01-01T00:00:00Z", null, NOW.toString());
    }

    /** One rule; its counters are what the collector stores for the group's own targets (null: no firewall listed it). */
    static Rule rule(String id, String uuid, String name, FirewallHits... rows) {
        Long sum = 0L;
        String last = null;
        for (var row : rows) { sum += row.hits(); if (row.lastHit() != null) last = row.lastHit(); }
        HitCounts counts = rows.length == 0 ? null : new HitCounts(sum, null, last, "device", NOW.toString(), null, List.of(rows));
        Cell any = new Cell(List.of(), false);
        return new Rule(id, uuid, 1, name, true, any, any, any, any, "allow", "", "", Map.of(), counts);
    }

    static PolicySnapshot group(String name, List<String> devices, String ruleSource, Rule... rules) {
        var targets = devices.stream().map(d -> new Target(d, "FW-" + d.toUpperCase(Locale.ROOT), "vsys1", "UNKNOWN")).toList();
        var metadata = new Metadata("policy-" + name, SOURCE, "MGR-TANGO-01", "PAN", container(name), name, name, NOW.toString(), "", targets);
        return new PolicySnapshot(metadata, List.of(new Section("s-" + name, "Pre rules", ruleSource, null, List.of(rules))), Map.of());
    }

    static PolicySnapshot judge(PolicySnapshot subject, PolicySnapshot... others) {
        Map<String, PolicySnapshot> stored = new HashMap<>();
        for (var other : others) stored.put(other.metadata().containerId(), other);
        return PanDescendantHits.judge(subject, SCOPES, c -> Optional.ofNullable(stored.get(c)), (id, name) -> name);
    }

    static HitCounts counts(PolicySnapshot snapshot) { return snapshot.sections().get(0).rules().get(0).hitCounts(); }

    static List<PolicyHygiene.Finding> findings(PolicySnapshot snapshot) {
        var rule = snapshot.sections().get(0).rules().get(0);
        return PolicyHygiene.analyze(snapshot, 90, NOW, 250000).rules().get(rule.id()).findings();
    }
    static boolean unused(PolicySnapshot snapshot) { return findings(snapshot).stream().anyMatch(f -> f.findingClass().equals("unused")); }
    static List<String> evidence(PolicySnapshot snapshot) { return findings(snapshot).stream().map(PolicyHygiene.Finding::evidence).toList(); }

    @Test void aHitOnlyOnTheChildGroupsFirewallKeepsTheParentsRuleInUse() {
        var parent = group(PARENT, List.of("tango-01"), PARENT, rule("r1", "u1", "OBJ-RULE-01", hit("tango-01", 0, null)));
        var child = group(CHILD, List.of("bravo-02"), PARENT, rule("c1", "u1", "OBJ-RULE-01", hit("bravo-02", 7, RECENT)));
        assertTrue(unused(parent), "on its own targets alone the rule looks unused: the defect");
        var judged = judge(parent, child);
        assertEquals(7L, counts(judged).hits());
        assertEquals(RECENT, counts(judged).lastHit());
        assertFalse(unused(judged));
        var rows = counts(judged).firewalls();
        assertEquals(List.of("FW-TANGO-01", "FW-BRAVO-02"), rows.stream().map(FirewallHits::name).toList());
        assertEquals(Arrays.asList(null, CHILD), rows.stream().map(FirewallHits::viaGroup).toList());
        assertEquals(List.of(0L, 7L), rows.stream().map(FirewallHits::hits).toList());
    }

    @Test void theSameRuleSeenInTheChildGroupIsJudgedOverTheParentsFirewallsToo() {
        var parent = group(PARENT, List.of("tango-01"), PARENT, rule("r1", "u1", "OBJ-RULE-01", hit("tango-01", 3, RECENT)));
        var child = group(CHILD, List.of("bravo-02"), PARENT, rule("c1", "u1", "OBJ-RULE-01", hit("bravo-02", 0, null)));
        var judged = judge(child, parent);
        assertEquals(3L, counts(judged).hits());
        assertFalse(unused(judged));
        assertEquals(Map.of("bravo-02", CHILD), counts(judged).firewalls().stream().filter(f -> f.viaGroup() != null)
                .collect(java.util.stream.Collectors.toMap(FirewallHits::deviceId, FirewallHits::viaGroup)));
    }

    @Test void aMissingChildSnapshotIsUnknownAndNamed() {
        var parent = group(PARENT, List.of("tango-01"), PARENT, rule("r1", "u1", "OBJ-RULE-01", hit("tango-01", 0, null)));
        var judged = judge(parent);
        assertNull(counts(judged).hits());
        assertEquals(List.of(CHILD), counts(judged).missingGroups());
        assertFalse(unused(judged));
        assertTrue(evidence(judged).contains("Device group DG-BRAVO has no stored hit counts for this rule."), evidence(judged).toString());
        assertTrue(PolicyHygiene.targetMissing(judged, counts(judged)), "the cleanup gate reads this as not answered");
    }

    @Test void aChildFirewallWithoutACounterIsUnknownAndNamed() {
        var parent = group(PARENT, List.of("tango-01"), PARENT, rule("r1", "u1", "OBJ-RULE-01", hit("tango-01", 0, null)));
        var child = group(CHILD, List.of("bravo-02", "bravo-03"), PARENT, rule("c1", "u1", "OBJ-RULE-01", hit("bravo-02", 0, null)));
        var judged = judge(parent, child);
        assertNull(counts(judged).hits());
        assertFalse(unused(judged));
        assertTrue(evidence(judged).contains("Firewall FW-BRAVO-03 of child device group DG-BRAVO gave no hit counter for this rule."),
                evidence(judged).toString());
    }

    @Test void aGroupWithoutChildGroupsIsLeftAsItIs() {
        var leaf = group(CHILD, List.of("bravo-02", "bravo-03"), CHILD, rule("r1", "u9", "OBJ-RULE-09", hit("bravo-02", 0, null)));
        assertSame(leaf, judge(leaf));
    }

    @Test void theSameNameWithAnotherUuidIsNotJoined() {
        var parent = group(PARENT, List.of("tango-01"), PARENT, rule("r1", "u1", "OBJ-RULE-01", hit("tango-01", 0, null)));
        var child = group(CHILD, List.of("bravo-02"), CHILD, rule("c1", "u2", "OBJ-RULE-01", hit("bravo-02", 7, RECENT)));
        var judged = judge(parent, child);
        assertSame(parent, judged);
        assertTrue(unused(judged));
    }

    @Test void anEnabledRuleThatNoAnsweringFirewallListsIsNotOnTheFirewallYet() {
        var parent = group(PARENT, List.of("tango-01"), PARENT, rule("r1", "u1", "OBJ-RULE-01"),
                rule("r2", "u2", "OBJ-RULE-02", hit("tango-01", 4, RECENT)));
        var child = group(CHILD, List.of("bravo-02"), PARENT, rule("c1", "u1", "OBJ-RULE-01"),
                rule("c2", "u2", "OBJ-RULE-02", hit("bravo-02", 0, null)));
        var judged = judge(parent, child);
        assertEquals(HitCounts.NOT_ON_FIREWALL, counts(judged).counterState());
        assertNull(counts(judged).hits());
        assertFalse(unused(judged));
        assertTrue(evidence(judged).contains(PolicyHygiene.NOT_ON_FIREWALL_YET), evidence(judged).toString());
        // Disabled rules are not pushed: nothing is claimed about them.
        var r = parent.sections().get(0).rules().get(0);
        var disabled = group(PARENT, List.of("tango-01"), PARENT, new Rule(r.id(), r.uuid(), 1, r.name(), false, r.source(),
                r.destination(), r.service(), r.application(), r.action(), "", "", Map.of()), parent.sections().get(0).rules().get(1));
        assertNull(counts(judge(disabled, child)));
    }

    @Test void theMaskedViewNamesNeitherTheGroupNorTheFirewall() {
        var names = new TopologyNamePseudonymizer(new byte[32]);
        var ips = new SubnetPreservingIpMasker(new byte[32]);
        var row = Map.of("evidence", List.of("Device group DG-BRAVO has no stored hit counts for this rule.",
                        "Firewall fw-bravo-secret of child device group DG-BRAVO gave no hit counter for this rule."),
                "missingGroups", List.of(CHILD), "viaGroup", CHILD, "counterState", HitCounts.NOT_ON_FIREWALL);
        String masked = String.valueOf(PolicyPrivacy.mask(row, "", names, ips));
        assertFalse(masked.contains("DG-BRAVO"), masked);
        assertFalse(masked.contains("fw-bravo-secret"), masked);
        assertTrue(masked.contains("has no stored hit counts"), masked);
        assertTrue(masked.contains(HitCounts.NOT_ON_FIREWALL), masked);
    }

    /** The read every screen, analysis, gate and report uses: the stored parent is widened, and follows a new child snapshot. */
    @Test void theStoredReadJoinsTheChildGroupAndFollowsItsNextSnapshot() throws Exception {
        var mapper = new ObjectMapper();
        var parent = group(PARENT, List.of("tango-01"), PARENT, rule("r1", "u1", "OBJ-RULE-01", hit("tango-01", 0, null)));
        Map<String, String[]> rows = new HashMap<>();
        rows.put("policy-" + PARENT, new String[]{"v1", mapper.writeValueAsString(parent)});
        var create = DSL.using(SQLDialect.POSTGRES);
        var tx = new JooqTransactionBoundary(DSL.using(new MockConnection(context -> {
            String sql = context.sql();
            if (sql.contains("from pan_policy_object_inventory")) return new MockResult[]{new MockResult(2, create.fetchFromStringData(
                    new String[]{"scope_ref", "scope_kind", "parent_scope_ref", "depth", "scope_name", "collected_at",
                            "attempted_at", "attempt_status", "attempt_reason", "object_count", "chunk_generation", "content_hash"},
                    new String[]{container(PARENT), "DEVICE_GROUP", ref(SOURCE, "shared"), "1", PARENT, null, null, "RESOLVED", null, "0", "g", "h"},
                    new String[]{container(CHILD), "DEVICE_GROUP", container(PARENT), "2", CHILD, null, null, "RESOLVED", null, "0", "g", "h"}))};
            if (sql.contains("from pan_policy_snapshot_scope")) return new MockResult[]{new MockResult(0,
                    create.fetchFromStringData(new String[]{"depth", "scope_ref", "chunk_generation", "content_hash"}))};
            if (sql.contains("as container")) {
                var result = create.newResult(DSL.field("policy_id", String.class), DSL.field("container", String.class),
                        DSL.field("collected", String.class), DSL.field("version", String.class));
                for (String group : List.of(PARENT, CHILD)) if (rows.containsKey("policy-" + group))
                    result.add(create.newRecord(DSL.field("policy_id", String.class), DSL.field("container", String.class),
                            DSL.field("collected", String.class), DSL.field("version", String.class))
                            .values("policy-" + group, container(group), NOW.toString(), rows.get("policy-" + group)[0]));
                return new MockResult[]{new MockResult(result.size(), result)};
            }
            var row = rows.get(String.valueOf(context.bindings()[0]));
            String[] columns = sql.contains("snapshot::text") ? new String[]{"version", "snapshot"} : new String[]{"version"};
            if (row == null) return new MockResult[]{new MockResult(0, create.fetchFromStringData(columns))};
            return new MockResult[]{new MockResult(1, create.fetchFromStringData(columns,
                    columns.length == 2 ? row : new String[]{row[0]}))};
        }), SQLDialect.POSTGRES));
        var service = new PolicyQueryService(tx, mapper, new TopologyNamePseudonymizer(new byte[32]), null,
                new SubnetPreservingIpMasker(new byte[32]));

        var alone = service.find("policy-" + PARENT).orElseThrow();
        assertEquals(List.of(CHILD), counts(alone).missingGroups());

        var child = group(CHILD, List.of("bravo-02"), PARENT, rule("c1", "u1", "OBJ-RULE-01", hit("bravo-02", 7, RECENT)));
        rows.put("policy-" + CHILD, new String[]{"v1", mapper.writeValueAsString(child)});
        var joined = service.find("policy-" + PARENT).orElseThrow();
        assertEquals(7L, counts(joined).hits());
        assertSame(joined, service.find("policy-" + PARENT).orElseThrow(), "the same tree keeps the same instance");

        var quiet = group(CHILD, List.of("bravo-02"), PARENT, rule("c1", "u1", "OBJ-RULE-01", hit("bravo-02", 9, RECENT)));
        rows.put("policy-" + CHILD, new String[]{"v2", mapper.writeValueAsString(quiet)});
        assertEquals(9L, counts(service.find("policy-" + PARENT).orElseThrow()).hits());
    }
}
