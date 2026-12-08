package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.FirewallHits;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.HitCounts;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Per-field hash invariance and invalidation fixture tests for {@link RuleVersion} across Check Point ({@code CP}) and
 * Palo Alto ({@code PAN}), verifying {@code RULE_RECERTIFICATION_CONTRACT.md} §5.2 / RC-2 and
 * {@code POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md} §2.6.1 / §4.1 row R-1. Synthetic fixtures only.
 */
class RuleVersionTest {

    private static final String COLLECTED_AT = "2026-12-07T10:00:00Z";

    private static Cell cell(String... refs) {
        return new Cell(List.of(refs), false);
    }

    private static Cell negated(String... refs) {
        return new Cell(List.of(refs), true);
    }

    private static Map<String, PolicyObject> baseObjects() {
        Map<String, PolicyObject> map = new LinkedHashMap<>();
        map.put("any", new PolicyObject("any", "ANY", "any", List.of(), List.of(), "RESOLVED"));
        map.put("host-a", new PolicyObject("host-a", "OBJ-HOST-01", "host", List.of(), List.of("ipv4-address: 192.0.2.10"), "RESOLVED"));
        map.put("host-b", new PolicyObject("host-b", "OBJ-HOST-02", "host", List.of(), List.of("ipv4-address: 192.0.2.20"), "RESOLVED"));
        map.put("net-a", new PolicyObject("net-a", "OBJ-NET-01", "network", List.of(), List.of("ip-netmask: 198.51.100.0/24"), "RESOLVED"));
        map.put("grp-inner", new PolicyObject("grp-inner", "OBJ-GRP-INNER", "group", List.of("host-a"), List.of(), "RESOLVED"));
        map.put("grp-outer", new PolicyObject("grp-outer", "OBJ-GRP-OUTER", "group", List.of("grp-inner"), List.of(), "RESOLVED"));
        map.put("svc-https", new PolicyObject("svc-https", "OBJ-SVC-443", "service-tcp", List.of(), List.of("protocol: tcp", "port: 443"), "RESOLVED"));
        map.put("svc-ssh", new PolicyObject("svc-ssh", "OBJ-SVC-22", "service-tcp", List.of(), List.of("protocol: tcp", "port: 22"), "RESOLVED"));
        map.put("app-web", new PolicyObject("app-web", "OBJ-APP-WEB", "application", List.of(), List.of("category: business-systems"), "RESOLVED"));
        map.put("app-db", new PolicyObject("app-db", "OBJ-APP-DB", "application", List.of(), List.of("category: database"), "RESOLVED"));
        map.put("gw-tango", new PolicyObject("gw-tango", "FW-TANGO-04", "gateway", List.of(), List.of("gateway-ipv4: 192.0.2.4", "gateway-addresses: complete"), "RESOLVED"));
        map.put("gw-juliet", new PolicyObject("gw-juliet", "FW-JULIET-06", "gateway", List.of(), List.of("gateway-ipv4: 192.0.2.6", "gateway-addresses: complete"), "RESOLVED"));
        map.put("vpn-a", new PolicyObject("vpn-a", "OBJ-VPN-01", "unresolved", List.of(), List.of("native-type: VpnCommunityStar"), "UNSUPPORTED"));
        map.put("vpn-b", new PolicyObject("vpn-b", "OBJ-VPN-02", "unresolved", List.of(), List.of("native-type: VpnCommunityMeshed"), "UNSUPPORTED"));
        map.put("cnt-a", new PolicyObject("cnt-a", "OBJ-CONTENT-01", "unresolved", List.of(), List.of("native-type: CpmiAntivirus"), "UNSUPPORTED"));
        map.put("cnt-b", new PolicyObject("cnt-b", "OBJ-CONTENT-02", "unresolved", List.of(), List.of("native-type: CpmiAntivirus"), "UNSUPPORTED"));
        map.put("time-a", new PolicyObject("time-a", "OBJ-TIME-01", "time", List.of(), List.of(), "RESOLVED",
                new PolicySchedule("one-time", "2026-01-01T00:00", "2026-12-31T23:59", List.of(), "UTC", true)));
        map.put("time-b", new PolicyObject("time-b", "OBJ-TIME-02", "time", List.of(), List.of(), "RESOLVED",
                new PolicySchedule("one-time", "2026-06-01T00:00", "2026-12-31T23:59", List.of(), "UTC", true)));
        map.put("role-a", new PolicyObject("role-a", "OBJ-ROLE-01", "access-role", List.of(), List.of("networks: net-a"), "DYNAMIC"));
        map.put("role-b", new PolicyObject("role-b", "OBJ-ROLE-02", "access-role", List.of(), List.of("networks: any"), "DYNAMIC"));
        map.put("unused-unrelated", new PolicyObject("unused-unrelated", "OBJ-UNRELATED", "host", List.of(), List.of("ipv4-address: 203.0.113.99"), "RESOLVED"));
        return map;
    }

    private static Metadata meta(String vendor) {
        return new Metadata("pol-01", "src-01", "MGR-BRAVO-01", vendor, "dom-01", "DOM-ALPHA-01", "PKG-ALPHA-01", COLLECTED_AT, null, List.of());
    }

    private static Rule baseCpRule() {
        Map<String, List<String>> extras = new LinkedHashMap<>();
        extras.put("layer-name", List.of("LAYER-ACCESS-01"));
        extras.put("install-on", List.of("gw-tango"));
        extras.put("time", List.of("time-a"));
        extras.put("vpn", List.of("vpn-a"));
        extras.put("content", List.of("cnt-a"));
        extras.put("track-accounting", List.of("false"));
        extras.put("track-alert", List.of("none"));
        extras.put("track-per-connection", List.of("true"));
        extras.put("track-per-session", List.of("false"));
        extras.put("last-modified", List.of("2026-11-01T09:00:00Z"));
        extras.put("last-modifier", List.of("USR-OPS-01"));
        return new Rule("rule-1", "00000000-0000-4000-8000-000000000001", 1, "RULE-ALPHA-01", true,
                cell("grp-outer"), cell("net-a"), cell("svc-https"), new Cell(List.of(), false),
                "Accept", "Log", "Initial comment", extras,
                new HitCounts(12L, "2026-10-01T00:00:00Z", "2026-11-15T00:00:00Z", "mds", COLLECTED_AT, "low", List.of()));
    }

    private static Rule basePanRule() {
        Map<String, List<String>> extras = new LinkedHashMap<>();
        extras.put("from", List.of("ZONE-TRUST"));
        extras.put("to", List.of("ZONE-UNTRUST"));
        extras.put("rule-type", List.of("universal"));
        extras.put("source-user", List.of("USR-GROUP-01"));
        extras.put("category", List.of("any"));
        extras.put("schedule", List.of("time-a"));
        extras.put("target/negate", List.of("no"));
        extras.put("target-selectors", List.of("SER-TANGO-04"));
        extras.put("target-vsys", List.of("SER-TANGO-04/vsys1"));
        extras.put("target-tags", List.of("TAG-BRANCH"));
        extras.put("profile-setting/group", List.of("PROF-STRICT-01"));
        extras.put("log-setting", List.of("LOG-FWD-SIEM-01"));
        extras.put("tag", List.of("UI-TAG-01"));
        return new Rule("pan-rule-1", "00000000-0000-4000-8000-000000000010", 1, "RULE-PAN-01", true,
                cell("grp-outer"), cell("net-a"), cell("svc-https"), cell("app-web"),
                "allow", "start=no, end=yes", "Panorama description", extras,
                new HitCounts(50L, "2026-10-01T00:00:00Z", "2026-12-01T00:00:00Z", "device", COLLECTED_AT, null,
                        List.of(new FirewallHits("dev-1", "vsys1", 50L, null, "2026-12-01T00:00:00Z", null, null, COLLECTED_AT))));
    }

    private static PolicySnapshot cpSnapshotWith(Section section, Map<String, PolicyObject> objects) {
        return new PolicySnapshot(meta("CP"), List.of(section), objects);
    }

    private static PolicySnapshot panSnapshotWith(Section section, Map<String, PolicyObject> objects) {
        return new PolicySnapshot(meta("PAN"), List.of(section), objects);
    }

    private static Rule withExtra(Rule base, String key, List<String> values) {
        Map<String, List<String>> extras = new LinkedHashMap<>(base.extras());
        if (values == null) extras.remove(key);
        else extras.put(key, values);
        return new Rule(base.id(), base.uuid(), base.number(), base.name(), base.enabled(),
                base.source(), base.destination(), base.service(), base.application(),
                base.action(), base.log(), base.comment(), extras, base.hitCounts());
    }

    /** A device zone is evidence read at request time (Check Point) or at collection (Palo Alto), never part of a rule's identity. */
    @Test
    void theDeviceZoneOfAScheduleNeverChangesAVersion() {
        Rule base = baseCpRule();
        Section sec = new Section("sec-zone", "SEC-INBOUND-01", "CP access layer", null, List.of(base));
        RuleVersion v0 = RuleVersion.compute(cpSnapshotWith(sec, baseObjects()), base);
        for (PolicySchedule read : List.of(
                new PolicySchedule("one-time", "2026-01-01T00:00", "2026-12-31T23:59", List.of(), "Europe/Istanbul", true),
                new PolicySchedule("one-time", "2026-01-01T00:00", "2026-12-31T23:59", List.of(), PolicySchedule.UNKNOWN_ZONE, false),
                new PolicySchedule("one-time", "2026-01-01T00:00", "2026-12-31T23:59", List.of(), "UTC", false))) {
            Map<String, PolicyObject> objects = baseObjects();
            objects.put("time-a", new PolicyObject("time-a", "OBJ-TIME-01", "time", List.of(), List.of(), "RESOLVED", read));
            assertEquals(v0, RuleVersion.compute(cpSnapshotWith(sec, objects), base), "zone " + read.timezone());
        }
    }

    @Test
    void checkPointExcludedFieldsKeepBothHashesInvariantIncludingRenumberingAndSectionIdShift() {
        Rule base = baseCpRule();
        Section baseSec = new Section("sec-hash-when-r1-is-first", "SEC-INBOUND-01", "CP access layer", null, List.of(base));
        RuleVersion v0 = RuleVersion.compute(cpSnapshotWith(baseSec, baseObjects()), base);
        assertEquals(1, v0.hashVersion());
        assertFalse(v0.objectsHashUnknown());
        assertEquals(32, v0.ruleHashBytes().length);
        assertEquals(32, v0.objectsHashBytes().length);

        // Renumbering + new rule inserted at top of section (shifting section.id as CheckPointPolicyMapper.flush does).
        Rule r0 = new Rule("rule-0", "00000000-0000-4000-8000-000000000099", 1, "RULE-TOP", true,
                cell("any"), cell("any"), cell("any"), new Cell(List.of(), false), "Drop", "Log", "", base.extras());
        Rule renumbered = new Rule("rule-1-shifted", base.uuid(), 2, base.name(), base.enabled(),
                base.source(), base.destination(), base.service(), base.application(),
                base.action(), base.log(), base.comment(), base.extras(), base.hitCounts());
        Section shiftedSec = new Section("sec-hash-when-r0-is-first", "SEC-INBOUND-01", "CP access layer", null, List.of(r0, renumbered));
        assertEquals(v0, RuleVersion.compute(cpSnapshotWith(shiftedSec, baseObjects()), renumbered),
                "renumbering and a Check Point section.id shift must not change ruleHash or objectsHash");

        // Name, comment, hit counts, last-modified/last-modifier, and track/logging settings are excluded.
        List<Rule> nonSemanticVariants = List.of(
                new Rule(base.id(), base.uuid(), base.number(), "RULE-RENAMED-99", base.enabled(),
                        base.source(), base.destination(), base.service(), base.application(),
                        base.action(), base.log(), base.comment(), base.extras(), base.hitCounts()),
                new Rule(base.id(), base.uuid(), base.number(), base.name(), base.enabled(),
                        base.source(), base.destination(), base.service(), base.application(),
                        base.action(), base.log(), "Updated ticket CHG-4040", base.extras(), base.hitCounts()),
                base.withHitCounts(new HitCounts(9999L, "2026-01-01T00:00:00Z", "2026-12-07T09:59:00Z", "mds", COLLECTED_AT, "high", List.of())),
                base.withHitCounts(null),
                withExtra(base, "last-modified", List.of("2026-12-07T08:30:00Z")),
                withExtra(base, "last-modifier", List.of("USR-OPS-99")),
                new Rule(base.id(), base.uuid(), base.number(), base.name(), base.enabled(),
                        base.source(), base.destination(), base.service(), base.application(),
                        base.action(), "None", base.comment(), base.extras(), base.hitCounts()),
                withExtra(base, "track-accounting", List.of("true")),
                withExtra(base, "track-alert", List.of("alert")),
                withExtra(base, "track-per-connection", List.of("false")),
                withExtra(base, "track-per-session", List.of("true")));

        for (Rule variant : nonSemanticVariants) {
            Section sec = new Section("sec-1", "SEC-INBOUND-01", "CP access layer", null, List.of(variant));
            assertEquals(v0, RuleVersion.compute(cpSnapshotWith(sec, baseObjects()), variant));
        }

        // Member ordering inside a cell is canonicalized (set semantics).
        Rule twoSourcesAB = new Rule(base.id(), base.uuid(), base.number(), base.name(), base.enabled(),
                cell("host-a", "host-b"), base.destination(), base.service(), base.application(),
                base.action(), base.log(), base.comment(), base.extras(), base.hitCounts());
        Rule twoSourcesBA = new Rule(base.id(), base.uuid(), base.number(), base.name(), base.enabled(),
                cell("host-b", "host-a"), base.destination(), base.service(), base.application(),
                base.action(), base.log(), base.comment(), base.extras(), base.hitCounts());
        assertEquals(
                RuleVersion.compute(cpSnapshotWith(new Section("s", "SEC-INBOUND-01", "CP access layer", null, List.of(twoSourcesAB)), baseObjects()), twoSourcesAB),
                RuleVersion.compute(cpSnapshotWith(new Section("s", "SEC-INBOUND-01", "CP access layer", null, List.of(twoSourcesBA)), baseObjects()), twoSourcesBA));
    }

    @Test
    void checkPointEverySection52SecurityFieldInvalidatesRuleHash() {
        Rule base = baseCpRule();
        Section baseSec = new Section("sec-1", "SEC-INBOUND-01", "CP access layer", null, List.of(base));
        RuleVersion v0 = RuleVersion.compute(cpSnapshotWith(baseSec, baseObjects()), base);

        Map<String, Rule> ruleFieldMutations = new LinkedHashMap<>();
        ruleFieldMutations.put("enabled->false", new Rule(base.id(), base.uuid(), 1, base.name(), false,
                base.source(), base.destination(), base.service(), base.application(), base.action(), base.log(), base.comment(), base.extras()));
        ruleFieldMutations.put("enabled->null", new Rule(base.id(), base.uuid(), 1, base.name(), null,
                base.source(), base.destination(), base.service(), base.application(), base.action(), base.log(), base.comment(), base.extras()));
        ruleFieldMutations.put("action", new Rule(base.id(), base.uuid(), 1, base.name(), true,
                base.source(), base.destination(), base.service(), base.application(), "Drop", base.log(), base.comment(), base.extras()));
        ruleFieldMutations.put("source.refs", new Rule(base.id(), base.uuid(), 1, base.name(), true,
                cell("host-b"), base.destination(), base.service(), base.application(), base.action(), base.log(), base.comment(), base.extras()));
        ruleFieldMutations.put("source.negated", new Rule(base.id(), base.uuid(), 1, base.name(), true,
                negated("grp-outer"), base.destination(), base.service(), base.application(), base.action(), base.log(), base.comment(), base.extras()));
        ruleFieldMutations.put("source.access-role", new Rule(base.id(), base.uuid(), 1, base.name(), true,
                cell("role-a"), base.destination(), base.service(), base.application(), base.action(), base.log(), base.comment(), base.extras()));
        ruleFieldMutations.put("destination.refs", new Rule(base.id(), base.uuid(), 1, base.name(), true,
                base.source(), cell("host-b"), base.service(), base.application(), base.action(), base.log(), base.comment(), base.extras()));
        ruleFieldMutations.put("destination.negated", new Rule(base.id(), base.uuid(), 1, base.name(), true,
                base.source(), negated("net-a"), base.service(), base.application(), base.action(), base.log(), base.comment(), base.extras()));
        ruleFieldMutations.put("service.refs", new Rule(base.id(), base.uuid(), 1, base.name(), true,
                base.source(), base.destination(), cell("svc-ssh"), base.application(), base.action(), base.log(), base.comment(), base.extras()));
        ruleFieldMutations.put("service.negated", new Rule(base.id(), base.uuid(), 1, base.name(), true,
                base.source(), base.destination(), negated("svc-https"), base.application(), base.action(), base.log(), base.comment(), base.extras()));
        ruleFieldMutations.put("application.refs", new Rule(base.id(), base.uuid(), 1, base.name(), true,
                base.source(), base.destination(), base.service(), cell("app-web"), base.action(), base.log(), base.comment(), base.extras()));
        ruleFieldMutations.put("install-on", withExtra(base, "install-on", List.of("gw-juliet")));
        ruleFieldMutations.put("time", withExtra(base, "time", List.of("time-b")));
        ruleFieldMutations.put("time-uncollected", withExtra(withExtra(base, "time", null), "time-uncollected", List.of("true")));
        ruleFieldMutations.put("vpn", withExtra(base, "vpn", List.of("vpn-b")));
        ruleFieldMutations.put("content", withExtra(base, "content", List.of("cnt-b")));
        ruleFieldMutations.put("inline-layer", withExtra(base, "inline-layer", List.of("inline-layer-uid-1")));
        ruleFieldMutations.put("layer-name", withExtra(base, "layer-name", List.of("LAYER-ACCESS-02")));

        for (var entry : ruleFieldMutations.entrySet()) {
            Section sec = new Section("sec-1", "SEC-INBOUND-01", "CP access layer", null, List.of(entry.getValue()));
            RuleVersion mutated = RuleVersion.compute(cpSnapshotWith(sec, baseObjects()), entry.getValue());
            assertNotEquals(v0.ruleHash(), mutated.ruleHash(), "CP field must invalidate ruleHash: " + entry.getKey());
        }

        // Section / parent-rule placement changes invalidate ruleHash.
        Section movedSection = new Section("sec-2", "SEC-DMZ-02", "CP access layer", null, List.of(base));
        assertNotEquals(v0.ruleHash(), RuleVersion.compute(cpSnapshotWith(movedSection, baseObjects()), base).ruleHash(),
                "moving a rule to another section must invalidate ruleHash");
        Section inlineSection = new Section("sec-inline", "SEC-INBOUND-01", "CP access layer", "parent-rule-1", List.of(base));
        assertNotEquals(v0.ruleHash(), RuleVersion.compute(cpSnapshotWith(inlineSection, baseObjects()), base).ruleHash(),
                "changing inline parentRuleId must invalidate ruleHash");
    }

    @Test
    void paloAltoExcludedFieldsStayInvariantAndEverySecurityFieldInvalidatesRuleHash() {
        Rule base = basePanRule();
        Section preSec = new Section("sec-pre", "Pre rules", "DG-BRANCH-01", null, List.of(base));
        RuleVersion v0 = RuleVersion.compute(panSnapshotWith(preSec, baseObjects()), base);

        // Excluded on PAN: number, name, comment/description, hitCounts, log (start/end), log-setting, administrative tag.
        List<Rule> invariant = List.of(
                new Rule("pan-other-id", "other-uuid", 99, "RULE-PAN-RENAMED", base.enabled(),
                        base.source(), base.destination(), base.service(), base.application(),
                        base.action(), "start=yes, end=no", "New description", base.extras(), null),
                withExtra(base, "log-setting", List.of("LOG-FWD-OTHER")),
                withExtra(base, "log-setting", null),
                withExtra(base, "tag", List.of("UI-TAG-NEW", "UI-TAG-SECOND")));
        for (Rule r : invariant) {
            Section sec = new Section("sec-pre", "Pre rules", "DG-BRANCH-01", null, List.of(r));
            assertEquals(v0, RuleVersion.compute(panSnapshotWith(sec, baseObjects()), r));
        }

        // Included on PAN: enabled, action, 4 cells + negations, from/to zones, rule-type, source-user,
        // schedule, target/negate + target-selectors + target-vsys + target-tags + target-unrecognized,
        // category, profile-setting/*, and section (Pre vs Post / Shared vs DG).
        Map<String, Rule> mutations = new LinkedHashMap<>();
        mutations.put("enabled", new Rule(base.id(), base.uuid(), 1, base.name(), false,
                base.source(), base.destination(), base.service(), base.application(), base.action(), base.log(), base.comment(), base.extras()));
        mutations.put("action", new Rule(base.id(), base.uuid(), 1, base.name(), true,
                base.source(), base.destination(), base.service(), base.application(), "deny", base.log(), base.comment(), base.extras()));
        mutations.put("application.refs", new Rule(base.id(), base.uuid(), 1, base.name(), true,
                base.source(), base.destination(), base.service(), cell("app-db"), base.action(), base.log(), base.comment(), base.extras()));
        mutations.put("application.negated", new Rule(base.id(), base.uuid(), 1, base.name(), true,
                base.source(), base.destination(), base.service(), negated("app-web"), base.action(), base.log(), base.comment(), base.extras()));
        mutations.put("from", withExtra(base, "from", List.of("ZONE-DMZ")));
        mutations.put("to", withExtra(base, "to", List.of("ZONE-CORE")));
        mutations.put("rule-type", withExtra(base, "rule-type", List.of("intrazone")));
        mutations.put("source-user", withExtra(base, "source-user", List.of("any")));
        mutations.put("category", withExtra(base, "category", List.of("financial-services")));
        mutations.put("schedule", withExtra(base, "schedule", List.of("time-b")));
        mutations.put("target/negate", withExtra(base, "target/negate", List.of("yes")));
        mutations.put("target-selectors", withExtra(base, "target-selectors", List.of("SER-JULIET-06")));
        mutations.put("target-vsys", withExtra(base, "target-vsys", List.of("SER-TANGO-04/vsys2")));
        mutations.put("target-tags", withExtra(base, "target-tags", List.of("TAG-HQ")));
        mutations.put("target-unrecognized", withExtra(base, "target-unrecognized", List.of("devices/unknown")));
        mutations.put("profile-setting/group", withExtra(base, "profile-setting/group", List.of("PROF-RELAXED-02")));
        mutations.put("profile-setting/profiles/virus", withExtra(base, "profile-setting/profiles/virus", List.of("AV-STRICT")));

        for (var entry : mutations.entrySet()) {
            Section sec = new Section("sec-pre", "Pre rules", "DG-BRANCH-01", null, List.of(entry.getValue()));
            RuleVersion mutated = RuleVersion.compute(panSnapshotWith(sec, baseObjects()), entry.getValue());
            assertNotEquals(v0.ruleHash(), mutated.ruleHash(), "PAN field must invalidate ruleHash: " + entry.getKey());
        }

        Section postSec = new Section("sec-post", "Post rules", "DG-BRANCH-01", null, List.of(base));
        assertNotEquals(v0.ruleHash(), RuleVersion.compute(panSnapshotWith(postSec, baseObjects()), base).ruleHash(),
                "moving from Pre rules to Post rules must invalidate ruleHash");
        Section sharedSec = new Section("sec-shared", "Pre rules", "Shared", null, List.of(base));
        assertNotEquals(v0.ruleHash(), RuleVersion.compute(panSnapshotWith(sharedSec, baseObjects()), base).ruleHash(),
                "moving from DG scope to Shared scope must invalidate ruleHash");
    }

    @Test
    void objectsHashInvalidatesOnNestedGroupScheduleAndOperandChangesWhileKeepingRuleHashFixed() {
        Rule base = baseCpRule();
        Section sec = new Section("sec-1", "SEC-INBOUND-01", "CP access layer", null, List.of(base));
        RuleVersion v0 = RuleVersion.compute(cpSnapshotWith(sec, baseObjects()), base);

        // 1. Changing an unreferenced object leaves BOTH hashes unchanged.
        Map<String, PolicyObject> unreferencedEdited = baseObjects();
        unreferencedEdited.put("unused-unrelated", new PolicyObject("unused-unrelated", "OBJ-UNRELATED", "host",
                List.of(), List.of("ipv4-address: 203.0.113.100"), "RESOLVED"));
        assertEquals(v0, RuleVersion.compute(cpSnapshotWith(sec, unreferencedEdited), base));

        // 2. Adding a member to nested grp-inner changes objectsHash while ruleHash stays identical.
        Map<String, PolicyObject> nestedGrew = baseObjects();
        nestedGrew.put("grp-inner", new PolicyObject("grp-inner", "OBJ-GRP-INNER", "group",
                List.of("host-a", "host-b"), List.of(), "RESOLVED"));
        RuleVersion vNested = RuleVersion.compute(cpSnapshotWith(sec, nestedGrew), base);
        assertEquals(v0.ruleHash(), vNested.ruleHash(), "ruleHash does not change when only a nested group grows");
        assertNotEquals(v0.objectsHash(), vNested.objectsHash(), "objectsHash must change when a nested group member changes");

        // 3. Changing a leaf member's IP deep inside grp-outer -> grp-inner -> host-a changes objectsHash.
        Map<String, PolicyObject> leafChanged = baseObjects();
        leafChanged.put("host-a", new PolicyObject("host-a", "OBJ-HOST-01", "host",
                List.of(), List.of("ipv4-address: 192.0.2.99"), "RESOLVED"));
        RuleVersion vLeaf = RuleVersion.compute(cpSnapshotWith(sec, leafChanged), base);
        assertEquals(v0.ruleHash(), vLeaf.ruleHash());
        assertNotEquals(v0.objectsHash(), vLeaf.objectsHash());

        // 4. Changing the schedule object's end date changes objectsHash.
        Map<String, PolicyObject> scheduleExtended = baseObjects();
        scheduleExtended.put("time-a", new PolicyObject("time-a", "OBJ-TIME-01", "time", List.of(), List.of(), "RESOLVED",
                new PolicySchedule("one-time", "2026-01-01T00:00", "2027-06-30T23:59", List.of(), "UTC", true)));
        RuleVersion vSchedule = RuleVersion.compute(cpSnapshotWith(sec, scheduleExtended), base);
        assertEquals(v0.ruleHash(), vSchedule.ruleHash());
        assertNotEquals(v0.objectsHash(), vSchedule.objectsHash());

        // 5. Check Point group-with-exclusion operands (include: / except:) and access-role networks: are followed.
        Map<String, PolicyObject> exclObjects = baseObjects();
        exclObjects.put("grp-excl", new PolicyObject("grp-excl", "OBJ-EXCL-01", "group", List.of(),
                List.of("include: net-a", "except: host-a"), "UNSUPPORTED"));
        Rule exclRule = new Rule(base.id(), base.uuid(), 1, base.name(), true,
                cell("grp-excl", "role-a"), base.destination(), base.service(), base.application(),
                base.action(), base.log(), base.comment(), base.extras());
        Section exclSec = new Section("sec-1", "SEC-INBOUND-01", "CP access layer", null, List.of(exclRule));
        RuleVersion vExcl0 = RuleVersion.compute(cpSnapshotWith(exclSec, exclObjects), exclRule);

        Map<String, PolicyObject> exclOperandEdited = new LinkedHashMap<>(exclObjects);
        exclOperandEdited.put("host-a", new PolicyObject("host-a", "OBJ-HOST-01", "host",
                List.of(), List.of("ipv4-address: 192.0.2.55"), "RESOLVED"));
        assertNotEquals(vExcl0.objectsHash(),
                RuleVersion.compute(cpSnapshotWith(exclSec, exclOperandEdited), exclRule).objectsHash(),
                "except: operand change inside group-with-exclusion must invalidate objectsHash");

        Map<String, PolicyObject> roleNetworkEdited = new LinkedHashMap<>(exclObjects);
        roleNetworkEdited.put("net-a", new PolicyObject("net-a", "OBJ-NET-01", "network",
                List.of(), List.of("ip-netmask: 198.51.100.0/25"), "RESOLVED"));
        assertNotEquals(vExcl0.objectsHash(),
                RuleVersion.compute(cpSnapshotWith(exclSec, roleNetworkEdited), exclRule).objectsHash(),
                "networks: operand change inside access-role must invalidate objectsHash");
    }

    @Test
    void missingObjectsHashDeterministicallyWhileCycleOrDepthAbove32YieldsUnknown() {
        Rule base = baseCpRule();

        // Missing object in snapshot.objects() hashes deterministically as "missing <id>" (never UNKNOWN).
        Rule missingA = new Rule(base.id(), base.uuid(), 1, base.name(), true,
                cell("missing-obj-1"), base.destination(), base.service(), base.application(),
                base.action(), base.log(), base.comment(), base.extras());
        Rule missingB = new Rule(base.id(), base.uuid(), 1, base.name(), true,
                cell("missing-obj-2"), base.destination(), base.service(), base.application(),
                base.action(), base.log(), base.comment(), base.extras());
        RuleVersion vMissA1 = RuleVersion.compute(
                cpSnapshotWith(new Section("s", "SEC-01", "CP access layer", null, List.of(missingA)), baseObjects()), missingA);
        RuleVersion vMissA2 = RuleVersion.compute(
                cpSnapshotWith(new Section("s", "SEC-01", "CP access layer", null, List.of(missingA)), baseObjects()), missingA);
        RuleVersion vMissB = RuleVersion.compute(
                cpSnapshotWith(new Section("s", "SEC-01", "CP access layer", null, List.of(missingB)), baseObjects()), missingB);
        assertFalse(vMissA1.objectsHashUnknown(), "missing object must hash as deterministic 'missing <id>' marker, not UNKNOWN");
        assertEquals(vMissA1.objectsHash(), vMissA2.objectsHash());
        assertNotEquals(vMissA1.objectsHash(), vMissB.objectsHash());
        assertTrue(RuleVersion.objectsCanonicalJson(
                cpSnapshotWith(new Section("s", "SEC-01", "CP access layer", null, List.of(missingA)), baseObjects()), missingA)
                .contains("\"missing missing-obj-1\""));

        // Direct cycle and 3-node cycle -> objectsHash = UNKNOWN, ruleHash still 64-char SHA-256.
        Map<String, PolicyObject> cyclic = baseObjects();
        cyclic.put("cyc-1", new PolicyObject("cyc-1", "OBJ-CYC-1", "group", List.of("cyc-2"), List.of(), "RESOLVED"));
        cyclic.put("cyc-2", new PolicyObject("cyc-2", "OBJ-CYC-2", "group", List.of("cyc-3"), List.of(), "RESOLVED"));
        cyclic.put("cyc-3", new PolicyObject("cyc-3", "OBJ-CYC-3", "group", List.of("cyc-1"), List.of(), "RESOLVED"));
        Rule cyclicRule = new Rule(base.id(), base.uuid(), 1, base.name(), true,
                cell("cyc-1"), base.destination(), base.service(), base.application(),
                base.action(), base.log(), base.comment(), base.extras());
        RuleVersion vCyclic = RuleVersion.compute(
                cpSnapshotWith(new Section("s", "SEC-01", "CP access layer", null, List.of(cyclicRule)), cyclic), cyclicRule);
        assertTrue(vCyclic.objectsHashUnknown());
        assertEquals(RuleVersion.UNKNOWN, vCyclic.objectsHash());
        assertNull(vCyclic.objectsHashBytes());
        assertEquals(32, vCyclic.ruleHashBytes().length);

        // Chain of exact depth 32 (g1 -> g2 -> ... -> g32) succeeds; depth 33 (g0 -> g1 -> ... -> g32) gives UNKNOWN.
        Map<String, PolicyObject> deep = baseObjects();
        deep.put("g32", new PolicyObject("g32", "OBJ-G-32", "host", List.of(), List.of("ipv4-address: 192.0.2.32"), "RESOLVED"));
        for (int i = 31; i >= 1; i--) {
            deep.put("g" + i, new PolicyObject("g" + i, "OBJ-G-" + i, "group", List.of("g" + (i + 1)), List.of(), "RESOLVED"));
        }
        deep.put("g0", new PolicyObject("g0", "OBJ-G-0", "group", List.of("g1"), List.of(), "RESOLVED"));

        Rule depth32Rule = new Rule("r32", "u32", 1, "R-32", true, cell("g1"), cell("any"), cell("svc-https"),
                new Cell(List.of(), false), "Accept", "Log", "", base.extras());
        RuleVersion v32 = RuleVersion.compute(
                cpSnapshotWith(new Section("s", "SEC-01", "CP access layer", null, List.of(depth32Rule)), deep), depth32Rule);
        assertFalse(v32.objectsHashUnknown(), "chain of 32 objects is within MAX_OBJECT_DEPTH=32");
        assertNotNull(v32.objectsHashBytes());
        assertArrayEquals(v32.objectsHashBytes(), RuleVersion.compute(
                cpSnapshotWith(new Section("s", "SEC-01", "CP access layer", null, List.of(depth32Rule)), deep), depth32Rule).objectsHashBytes());

        Rule depth33Rule = new Rule("r33", "u33", 1, "R-33", true, cell("g0"), cell("any"), cell("svc-https"),
                new Cell(List.of(), false), "Accept", "Log", "", base.extras());
        RuleVersion v33 = RuleVersion.compute(
                cpSnapshotWith(new Section("s", "SEC-01", "CP access layer", null, List.of(depth33Rule)), deep), depth33Rule);
        assertTrue(v33.objectsHashUnknown(), "chain of 33 objects exceeds MAX_OBJECT_DEPTH=32 and must yield UNKNOWN");
        assertEquals(RuleVersion.UNKNOWN, v33.objectsHash());

        // 28-layer diamond DAG (2^28 paths if unmemoized, depth 29 <= 32) completes linearly and deterministically.
        Map<String, PolicyObject> diamond = baseObjects();
        diamond.put("d28-a", new PolicyObject("d28-a", "D-28-A", "host", List.of(), List.of("ipv4-address: 192.0.2.201"), "RESOLVED"));
        diamond.put("d28-b", new PolicyObject("d28-b", "D-28-B", "host", List.of(), List.of("ipv4-address: 192.0.2.202"), "RESOLVED"));
        for (int i = 27; i >= 1; i--) {
            List<String> children = List.of("d" + (i + 1) + "-a", "d" + (i + 1) + "-b");
            diamond.put("d" + i + "-a", new PolicyObject("d" + i + "-a", "D-" + i + "-A", "group", children, List.of(), "RESOLVED"));
            diamond.put("d" + i + "-b", new PolicyObject("d" + i + "-b", "D-" + i + "-B", "group", children, List.of(), "RESOLVED"));
        }
        Rule diamondRule = new Rule("rd", "ud", 1, "R-DIAMOND", true, cell("d1-a", "d1-b"), cell("any"), cell("svc-https"),
                new Cell(List.of(), false), "Accept", "Log", "", base.extras());
        RuleVersion vDiamond = RuleVersion.compute(
                cpSnapshotWith(new Section("s", "SEC-01", "CP access layer", null, List.of(diamondRule)), diamond), diamondRule);
        assertFalse(vDiamond.objectsHashUnknown());
    }

    @Test
    void unsupportedVendorsAndMissingOrAmbiguousRulesFailClosed() {
        Rule base = baseCpRule();
        for (String unsupported : List.of("ASA", "FGT")) {
            PolicySnapshot snap = new PolicySnapshot(meta(unsupported),
                    List.of(new Section("s1", "SEC-01", "ASA access-group", null, List.of(base))), baseObjects());
            assertThrows(IllegalArgumentException.class, () -> RuleVersion.compute(snap, base));
        }
        PolicySnapshot emptySnap = cpSnapshotWith(new Section("s1", "SEC-01", "CP access layer", null, List.of()), baseObjects());
        assertThrows(IllegalArgumentException.class, () -> RuleVersion.compute(emptySnap, base));

        // Detached copy with a rule id duplicated across two sections is refused as ambiguous.
        Rule copyA = new Rule("dup-id", "u1", 1, "R-1", true, cell("any"), cell("any"), cell("any"), new Cell(List.of(), false), "Accept", "Log", "", base.extras());
        Rule copyB = new Rule("dup-id", "u2", 2, "R-2", true, cell("any"), cell("any"), cell("any"), new Cell(List.of(), false), "Drop", "Log", "", base.extras());
        Rule detachedProbe = new Rule("dup-id", "u1", 1, "R-1", true, cell("any"), cell("any"), cell("any"), new Cell(List.of(), false), "Accept", "Log", "", base.extras());
        List<Section> twoSections = new ArrayList<>();
        twoSections.add(new Section("s1", "SEC-01", "CP access layer", null, List.of(copyA)));
        twoSections.add(new Section("s2", "SEC-02", "CP access layer", null, List.of(copyB)));
        PolicySnapshot dupSnap = new PolicySnapshot(meta("CP"), twoSections, baseObjects());
        assertThrows(IllegalArgumentException.class, () -> RuleVersion.compute(dupSnap, detachedProbe));
    }
}
