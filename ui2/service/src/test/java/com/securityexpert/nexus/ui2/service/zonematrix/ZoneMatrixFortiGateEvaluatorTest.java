package com.securityexpert.nexus.ui2.service.zonematrix;

import static com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvaluator.*;
import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.fortigate.FortiGateConfigPolicyParser;
import com.securityexpert.nexus.ui2.policy.fortigate.FortiGatePolicyMapper;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixContent.Cell;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixContent.Matrix;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixContent.Zone;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.PolicyCatalog;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.Principals;
import com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixService.View;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/**
 * Zone matrix delivery step AFD-2 (docs/design/ZONE_MATRIX_CONTRACT.md Amendment 2026-11-30, A.1 Q1/Q3/Q6/Q7/Q10/Q11,
 * A.4, A.5 step AFD-2, A.6 rows AF-1 to AF-5, AF-11 to AF-14, AF-21): a stored FortiGate policy evaluated by the pure
 * engine. The policies are real FortiGate configuration text, built at run time and mapped by the production parser
 * and mapper; automated validation only, never real-environment evidence.
 *
 * <p>Synthetic names ({@code FW-TANGO-04}) and documentation ranges only.</p>
 */
class ZoneMatrixFortiGateEvaluatorTest {
    private static final Instant NOW = Instant.parse("2026-11-30T09:00:00Z");
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static final String Z_USER = uuid("user"), Z_APP = uuid("app"), Z_DB = uuid("db"), Z_EDGE = uuid("edge");

    private static String uuid(String seed) {
        return UUID.nameUUIDFromBytes(seed.getBytes(StandardCharsets.UTF_8)).toString();
    }

    private static Cell cell(String from, String to, String statement, List<String> services) {
        return new Cell(from, to, statement, services, "HIGH", "", "", "EMPTY", null, null);
    }

    private static List<Zone> zones() {
        return List.of(new Zone(Z_USER, "Z-USER", "", "USER", List.of(ZoneBlock.parse("192.0.2.0/25"))),
                new Zone(Z_EDGE, "Z-EDGE", "", "DMZ", List.of(ZoneBlock.parse("192.0.2.200/29"))),
                new Zone(Z_APP, "Z-APP", "", "APPLICATION", List.of(ZoneBlock.parse("198.51.100.0/24"))),
                new Zone(Z_DB, "Z-DB", "", "DATABASE", List.of(ZoneBlock.parse("203.0.113.0/24"))));
    }

    /** User 192.0.2.0/25, edge 192.0.2.200/29, application 198.51.100.0/24, database 203.0.113.0/24; only app -> db tcp/5432. */
    private static ZoneMatrixContent matrix() {
        return new ZoneMatrixContent(zones(), new Matrix("DENY_ALL", "MEDIUM", null, List.of(),
                List.of(cell(Z_APP, Z_DB, "ALLOW_LISTED", List.of("tcp/5432")))));
    }

    /** Every source (also unassigned space) may reach the database on any service: only IPv6 can stop a COMPLIANT. */
    private static ZoneMatrixContent openToDatabase() {
        return new ZoneMatrixContent(zones(), new Matrix("DENY_ALL", "MEDIUM", null, List.of(),
                List.of(cell(Z_USER, Z_DB, "ALLOW_ANY", List.of()), cell(Z_APP, Z_DB, "ALLOW_ANY", List.of()),
                        cell(Z_DB, Z_DB, "ALLOW_ANY", List.of()), cell(Z_EDGE, Z_DB, "ALLOW_ANY", List.of()),
                        cell(ZoneMatrixContent.UNASSIGNED, Z_DB, "ALLOW_ANY", List.of()))));
    }

    /** Only the user zone may reach the database (any service); a user -> edge cell lets the VIP's external side through. */
    private static ZoneMatrixContent userToDatabaseAndEdge() {
        return new ZoneMatrixContent(zones(), new Matrix("DENY_ALL", "MEDIUM", null, List.of(),
                List.of(cell(Z_USER, Z_DB, "ALLOW_ANY", List.of()), cell(Z_USER, Z_EDGE, "ALLOW_ANY", List.of()))));
    }

    /** The user zone may reach the edge zone (where a VIP's external address sits) but nothing else. */
    private static ZoneMatrixContent userToEdgeOnly() {
        return new ZoneMatrixContent(zones(), new Matrix("DENY_ALL", "MEDIUM", null, List.of(),
                List.of(cell(Z_USER, Z_EDGE, "ALLOW_ANY", List.of()))));
    }

    // ---- fixture text: a FortiOS 7.4 configuration built at run time ---------------------------------------------------

    private static final String HEADER = "#config-version=FGVM64-7.4.8-FW-build2795-250521:opmode=0:vdom=0:user=admin\n";

    private static final String INTERFACES = """
            config system interface
                edit "port1"
                    set vdom "root"
                    set ip 192.0.2.1 255.255.255.128
                next
                edit "port2"
                    set vdom "root"
                    set ip 198.51.100.1 255.255.255.0
                next
                edit "port3"
                    set vdom "root"
                    set ip 203.0.113.1 255.255.255.0
                next
            end
            """;

    private static final String OBJECTS = """
            config firewall address
                edit "all"
                next
                edit "HOST-USER-10"
                    set subnet 192.0.2.10 255.255.255.255
                next
                edit "HOST-USER-11"
                    set subnet 192.0.2.11 255.255.255.255
                next
                edit "HOST-APP-05"
                    set subnet 198.51.100.5 255.255.255.255
                next
                edit "HOST-DB-10"
                    set subnet 203.0.113.10 255.255.255.255
                next
                edit "HOST-DB-20"
                    set subnet 203.0.113.20 255.255.255.255
                next
                edit "NEG-DYNAMIC"
                    set type fqdn
                    set fqdn "portal.example.invalid"
                next
                edit "IF-SUBNET-PORT1"
                    set type interface-subnet
                    set interface "port1"
                next
            end
            config firewall address6
                edit "V6-HOST"
                    set ip6 2001:db8::10/128
                next
            end
            config firewall service custom
                edit "ALL"
                    set protocol ALL
                next
                edit "PG"
                    set tcp-portrange 5432
                next
                edit "PG-RANGE"
                    set tcp-portrange 5430-5440
                next
                edit "SVC-WITH-SRC"
                    set tcp-portrange 5432:1024-65535
                next
                edit "SSH"
                    set tcp-portrange 22
                next
            end
            """;

    /** One policy block; a {@code null} action or schedule leaves the line out (the setting is then absent). */
    private static String policy(String id, String name, String src, String dst, String service,
            String action, String schedule, String... extraLines) {
        StringBuilder b = new StringBuilder();
        b.append("    edit ").append(id).append('\n');
        if (name != null) b.append("        set name \"").append(name).append("\"\n");
        b.append("        set srcintf \"port1\"\n        set dstintf \"port3\"\n");
        if (action != null) b.append("        set action ").append(action).append('\n');
        b.append("        set srcaddr \"").append(src).append("\"\n");
        b.append("        set dstaddr \"").append(dst).append("\"\n");
        if (schedule != null) b.append("        set schedule \"").append(schedule).append("\"\n");
        b.append("        set service \"").append(service).append("\"\n");
        for (String line : extraLines) b.append("        ").append(line).append('\n');
        b.append("    next\n");
        return b.toString();
    }

    private static String accept(String id, String name, String src, String dst, String service, String... extra) {
        return policy(id, name, src, dst, service, "accept", "always", extra);
    }

    private static String config(String extraSections, String policies) {
        return HEADER + INTERFACES + OBJECTS + extraSections + "config firewall policy\n" + policies + "end\n";
    }

    private static PolicySnapshot snapshot(String text) {
        List<PolicySnapshot> all = FortiGatePolicyMapper.map("dev-fgt-01", "FW-TANGO-04", "2026-11-30T08:00:00Z",
                "artefact-01", FortiGateConfigPolicyParser.parse(text));
        assertEquals(1, all.size());
        return all.get(0);
    }

    private static EvaluationResult eval(String text) {
        return eval(text, matrix());
    }

    private static EvaluationResult eval(String text, ZoneMatrixContent content) {
        return ZoneMatrixEvaluator.evaluate(snapshot(text), "v-1", 1, content, NOW);
    }

    private static RuleEvaluation rule(EvaluationResult r, String name) {
        return r.rules().stream().filter(e -> e.ruleName().equals(name)).findFirst().orElseThrow();
    }

    private static CoverageItem item(EvaluationResult r, String code) {
        return r.coverageItems().stream().filter(c -> c.code().equals(code)).findFirst().orElse(null);
    }

    private static final String VIP_SECTION_ORIGINAL_VIOLATES = """
            config firewall vip
                edit "VIP-DB-EXT"
                    set extip 203.0.113.20
                    set mappedip "203.0.113.30"
                next
            end
            """;

    // ---- AF-3: accept between a DENY_ALL pair is a VIOLATION; deny and disabled produce none and are counted -----------

    @Test
    void af3_acceptIsAViolationAndDenyAndDisabledAreCountedNotEvaluated() {
        EvaluationResult r = eval(config("",
                accept("1", "USER-TO-DB", "HOST-USER-10", "HOST-DB-10", "PG")
                        + policy("2", "DENY-USER-SSH", "HOST-USER-11", "HOST-DB-10", "SSH", "deny", "always")
                        + accept("3", "DISABLED-USER", "HOST-USER-10", "HOST-DB-20", "SSH", "set status disable")
                        + accept("4", "APP-TO-DB", "HOST-APP-05", "HOST-DB-10", "PG")));
        assertTrue(r.evaluated());
        assertEquals("FGT", r.vendor());
        assertEquals(1, r.outcomeCounts().get(OUTCOME_VIOLATION));
        assertEquals(1, r.outcomeCounts().get(OUTCOME_COMPLIANT));
        assertEquals(1, r.notApplicable().denyType());
        assertEquals(1, r.notApplicable().disabled());
        RuleEvaluation violation = rule(r, "USER-TO-DB");
        assertEquals(OUTCOME_VIOLATION, violation.outcome());
        assertEquals(1, violation.violatedCells().size());
        assertEquals(OUTCOME_COMPLIANT, rule(r, "APP-TO-DB").outcome());
        assertEquals(1, r.headline().distinctViolatingRules());
    }

    // ---- AF-4: a schedule other than always is a dropped constraint; the schedule key is read --------------------------

    @Test
    void af4_aScheduleOtherThanAlwaysGivesViolationWithTimeIgnoredAndOnlyThatPolicy() {
        EvaluationResult r = eval(config("""
                config firewall schedule recurring
                    edit "WORK-HOURS"
                        set day monday tuesday wednesday thursday friday
                        set start 08:00
                        set end 17:00
                    next
                end
                """,
                policy("1", "SCHEDULED", "HOST-USER-10", "HOST-DB-10", "PG", "accept", "WORK-HOURS")
                        + accept("2", "ALWAYS", "HOST-USER-11", "HOST-DB-10", "PG")));
        RuleEvaluation scheduled = rule(r, "SCHEDULED");
        assertEquals(OUTCOME_VIOLATION, scheduled.outcome());
        assertTrue(scheduled.flags().contains("TIME_IGNORED"), "the FortiGate schedule key must be read");
        RuleEvaluation always = rule(r, "ALWAYS");
        assertEquals(OUTCOME_VIOLATION, always.outcome());
        assertFalse(always.flags().contains("TIME_IGNORED"), "schedule always is no constraint");
    }

    @Test
    void af4_aScheduledCompliantPolicyStaysCompliantWithoutTheDroppedConstraintFlag() {
        EvaluationResult r = eval(config("""
                config firewall schedule recurring
                    edit "WORK-HOURS"
                        set day monday tuesday wednesday thursday friday
                        set start 08:00
                        set end 17:00
                    next
                end
                """,
                policy("1", "SCHEDULED-OK", "HOST-APP-05", "HOST-DB-10", "PG", "accept", "WORK-HOURS")));
        RuleEvaluation e = rule(r, "SCHEDULED-OK");
        assertEquals(OUTCOME_COMPLIANT, e.outcome());
        assertFalse(e.flags().contains("TIME_IGNORED"));
    }

    // ---- AF-5 / Q7: users and groups give NOT_EVALUABLE "depends on user identity", never IDENTITY_IGNORED --------------

    @Test
    void af5_usersGroupsAndFssoGroupsGiveDependsOnUserIdentityAndNeverIdentityIgnored() {
        EvaluationResult r = eval(config("""
                config user group
                    edit "GRP-OPS"
                    next
                end
                """,
                accept("1", "WITH-GROUP", "HOST-USER-10", "HOST-DB-10", "PG", "set groups \"GRP-OPS\"")
                        + accept("2", "WITH-USER", "HOST-USER-10", "HOST-DB-10", "PG", "set users \"alice\"")
                        + accept("3", "WITH-FSSO", "HOST-USER-10", "HOST-DB-10", "PG", "set fsso-groups \"FSSO-OPS\"")
                        + accept("4", "NO-IDENTITY", "HOST-USER-10", "HOST-DB-10", "PG")));
        for (String name : List.of("WITH-GROUP", "WITH-USER", "WITH-FSSO")) {
            RuleEvaluation e = rule(r, name);
            assertEquals(OUTCOME_NOT_EVALUABLE, e.outcome(), name);
            assertEquals("depends on user identity", e.reason(), name);
            assertFalse(e.flags().contains("IDENTITY_IGNORED"), name);
        }
        assertEquals(OUTCOME_VIOLATION, rule(r, "NO-IDENTITY").outcome());
        assertEquals(1, r.headline().distinctViolatingRules(), "an identity policy is undecided, not a violation");
    }

    // ---- AF-11 / Q6: VIP dual view -------------------------------------------------------------------------------------

    @Test
    void af11_aViolationProvenOnlyInTheMappedViewCountsWithNatMayApply() {
        // External address 192.0.2.200 is in the edge zone (user -> edge allowed); the mapped address 203.0.113.10 is in
        // the database zone (user -> database denied): only the mapped view violates.
        EvaluationResult r = eval(config("""
                config firewall vip
                    edit "VIP-EDGE"
                        set extip 192.0.2.201
                        set mappedip "203.0.113.10"
                    next
                end
                """,
                accept("1", "TO-VIP", "HOST-USER-10", "VIP-EDGE", "ALL")), userToEdgeOnly());
        RuleEvaluation e = rule(r, "TO-VIP");
        assertEquals(OUTCOME_VIOLATION, e.outcome());
        assertTrue(e.flags().contains("NAT_MAY_APPLY"), e.flags().toString());
        assertEquals("TRANSLATED", e.natViewSummary());
        assertEquals(1, r.headline().distinctViolatingRules(), "a mapped-view-only violation still counts (Q6)");
        assertNull(e.reason());
        // The VIP section itself is outside the security rulebase and counted, never evaluated as a rule.
        assertTrue(r.notApplicable().outsideSecurityRulebase() >= 1);
    }

    @Test
    void af11_aViolationInTheOriginalViewIsAPlainViolationWithoutNatMayApply() {
        EvaluationResult r = eval(config(VIP_SECTION_ORIGINAL_VIOLATES,
                accept("1", "TO-VIP", "HOST-USER-10", "VIP-DB-EXT", "ALL")));
        RuleEvaluation e = rule(r, "TO-VIP");
        assertEquals(OUTCOME_VIOLATION, e.outcome());
        assertFalse(e.flags().contains("NAT_MAY_APPLY"));
    }

    @Test
    void af11_aVipWhoseMappedAddressDoesNotResolveIsNeverCompliant() {
        // The mapped address is a name, not an IPv4 address or range: the mapped view cannot be built.
        String vipWithUnreadMapping = """
                config firewall vip
                    edit "VIP-NO-MAP"
                        set extip 192.0.2.202
                        set mappedip "portal.example.invalid"
                    next
                end
                """;
        EvaluationResult r = eval(config(vipWithUnreadMapping,
                accept("1", "TO-VIP", "HOST-USER-10", "VIP-NO-MAP", "ALL")), userToDatabaseAndEdge());
        RuleEvaluation e = rule(r, "TO-VIP");
        assertNotEquals(OUTCOME_COMPLIANT, e.outcome(), "an unresolved mapped address is never COMPLIANT");
        assertEquals(OUTCOME_NOT_EVALUABLE, e.outcome());
        assertEquals("NAT translation unresolved", e.reason());
    }

    @Test
    void af11_aVipWithNoMappedAddressAtAllIsNeverCompliant() {
        String vipWithoutMapping = """
                config firewall vip
                    edit "VIP-BARE"
                        set extip 192.0.2.204
                    next
                end
                """;
        EvaluationResult r = eval(config(vipWithoutMapping,
                accept("1", "TO-VIP", "HOST-USER-10", "VIP-BARE", "ALL")), userToDatabaseAndEdge());
        RuleEvaluation e = rule(r, "TO-VIP");
        assertNotEquals(OUTCOME_COMPLIANT, e.outcome());
        assertTrue(NOT_EVALUABLE_REASONS.contains(e.reason()), String.valueOf(e.reason()));
    }

    @Test
    void af11_aCompliantPolicyWithAResolvedVipInBothViewsIsCompliant() {
        EvaluationResult r = eval(config("""
                config firewall vip
                    edit "VIP-OK"
                        set extip 192.0.2.203
                        set mappedip "203.0.113.10"
                    next
                end
                """,
                accept("1", "TO-VIP", "HOST-USER-10", "VIP-OK", "ALL")), userToDatabaseAndEdge());
        assertEquals(OUTCOME_COMPLIANT, rule(r, "TO-VIP").outcome());
    }

    @Test
    void af11_aPortForwardVipIsEvaluatedInBothViewsAndFlagsTheDroppedExternalPortCondition() {
        // Port forwarding limits the VIP to its external port, which the policy's service cell does not say: the
        // evaluated service is wider than the match, so the finding carries CONDITION_IGNORED. The mapped view is
        // sliced to the forwarded port; a policy service disjoint from it has no mapped view.
        EvaluationResult r = eval(config("""
                config firewall vip
                    edit "VIP-PF"
                        set extip 203.0.113.20
                        set mappedip "203.0.113.30"
                        set portforward enable
                        set extport 5432
                        set mappedport 5432
                    next
                end
                """,
                accept("1", "TO-VIP-PG", "HOST-USER-10", "VIP-PF", "PG")
                        + accept("2", "TO-VIP-SSH", "HOST-USER-10", "VIP-PF", "SSH")));
        RuleEvaluation pg = rule(r, "TO-VIP-PG");
        assertEquals(OUTCOME_VIOLATION, pg.outcome());
        assertTrue(pg.flags().contains("CONDITION_IGNORED"));
        assertEquals("BOTH", pg.natViewSummary());
        RuleEvaluation ssh = rule(r, "TO-VIP-SSH");
        assertEquals(OUTCOME_VIOLATION, ssh.outcome());
        assertTrue(ssh.flags().contains("CONDITION_IGNORED"));
        assertEquals("ORIGINAL", ssh.natViewSummary(), "tcp/22 is not the forwarded port: no mapped view");
    }

    // ---- AF-12: a setting absent without a cited default --------------------------------------------------------------

    @Test
    void af12_aMissingScheduleGivesDefaultSettingUnprovenAndIncompleteCoverage() {
        EvaluationResult r = eval(config("",
                policy("1", "NO-SCHEDULE", "HOST-USER-10", "HOST-DB-10", "PG", "accept", null)
                        + accept("2", "COMPLETE", "HOST-APP-05", "HOST-DB-10", "PG")));
        RuleEvaluation e = rule(r, "NO-SCHEDULE");
        assertEquals(OUTCOME_NOT_EVALUABLE, e.outcome());
        assertEquals("default setting unproven", e.reason());
        assertTrue(NOT_EVALUABLE_REASONS.contains("default setting unproven"));
        assertEquals("INCOMPLETE", r.coverage());
        CoverageItem unproven = item(r, COVERAGE_FGT_DEFAULT_SETTING_UNPROVEN);
        assertNotNull(unproven);
        assertTrue(unproven.description().contains(": 1 "), unproven.description());
        assertEquals(OUTCOME_COMPLIANT, rule(r, "COMPLETE").outcome());
        assertFalse(r.headline().exact(), "an open item never reads as a proven zero");
    }

    @Test
    void af12_aSettingWithACitedDefaultIsNotUnproven() {
        // status, action, nat and the negate flags have cited FortiOS 7.4 defaults: an absent line is the default.
        EvaluationResult r = eval(config("", policy("1", "ONLY-REQUIRED", "HOST-USER-10", "HOST-DB-10", "PG", null, "always")));
        // action defaults to deny on 7.4: a deny policy produces no finding and is counted.
        assertNull(item(r, COVERAGE_FGT_DEFAULT_SETTING_UNPROVEN));
        assertEquals(1, r.notApplicable().denyType());
        assertTrue(r.rules().isEmpty());
    }

    // ---- AF-13: ipsec, ISDB, negated and service forms give fixed-list reasons, never COMPLIANT ---------------------------

    @Test
    void af13_ipsecIsdbNegatedAndUnreadServicesGiveFixedReasonsAndNeverCompliant() {
        EvaluationResult r = eval(config("", ""
                + policy("1", "IPSEC", "HOST-USER-10", "HOST-DB-10", "PG", "ipsec", "always", "set vpntunnel \"TUN-BRANCH-01\"")
                + accept("2", "ISDB", "HOST-USER-10", "HOST-DB-10", "PG",
                        "set internet-service enable", "set internet-service-name \"Example-Cloud\"")
                + accept("3", "NEG-SRC", "NEG-DYNAMIC", "HOST-DB-10", "PG", "set srcaddr-negate enable")
                + accept("4", "NEG-SVC", "HOST-APP-05", "HOST-DB-10", "PG", "set service-negate enable")
                + accept("5", "PREDEFINED-SVC", "HOST-APP-05", "HOST-DB-10", "HTTPS")
                + accept("6", "SRC-PORT-SVC", "HOST-APP-05", "HOST-DB-10", "SVC-WITH-SRC")
                + accept("7", "NEG-DST", "HOST-USER-10", "NEG-DYNAMIC", "PG", "set dstaddr-negate enable")),
                openToDatabase());
        assertEquals("action semantics not modelled", rule(r, "IPSEC").reason());
        assertEquals("dynamic or unsupported object type", rule(r, "ISDB").reason());
        assertEquals("negated selector", rule(r, "NEG-SRC").reason());
        assertEquals("negated selector", rule(r, "NEG-SVC").reason());
        assertEquals("unsupported service constraint", rule(r, "PREDEFINED-SVC").reason());
        assertEquals("unsupported service constraint", rule(r, "SRC-PORT-SVC").reason());
        assertEquals("negated selector", rule(r, "NEG-DST").reason());
        for (RuleEvaluation e : r.rules()) {
            assertEquals(OUTCOME_NOT_EVALUABLE, e.outcome(), e.ruleName());
            assertTrue(NOT_EVALUABLE_REASONS.contains(e.reason()), e.ruleName());
        }
    }

    @Test
    void af13_aNegatedStaticAddressIsNeverCompliantWhileIpv6IsNotEvaluated() {
        EvaluationResult r = eval(config("",
                accept("1", "NEG-STATIC", "HOST-USER-10", "HOST-DB-10", "PG", "set srcaddr-negate enable")),
                openToDatabase());
        assertNotEquals(OUTCOME_COMPLIANT, rule(r, "NEG-STATIC").outcome());
    }

    @Test
    void portForms_dstAndDstRangeArePortSplitAndASourcePortFormIsUnsupported() {
        EvaluationResult r = eval(config("",
                accept("1", "EXACT", "HOST-APP-05", "HOST-DB-10", "PG")
                        + accept("2", "RANGE", "HOST-APP-05", "HOST-DB-10", "PG-RANGE")
                        + accept("3", "WITH-SRC", "HOST-APP-05", "HOST-DB-10", "SVC-WITH-SRC")));
        assertEquals(OUTCOME_COMPLIANT, rule(r, "EXACT").outcome());
        RuleEvaluation range = rule(r, "RANGE");
        assertEquals(OUTCOME_VIOLATION, range.outcome());
        assertFalse(range.violatedCells().get(0).notAllowedServices().isEmpty());
        assertEquals("unsupported service constraint", rule(r, "WITH-SRC").reason());
    }

    // ---- AF-14: an IPv6 address cell is never COMPLIANT while IPv6 is not evaluated --------------------------------------

    @Test
    void af14_aFortiGateRuleWithAnIpv6AddressCellIsNeverCompliantWhileTheIpv4OnlyRuleIs() {
        EvaluationResult r = eval(config("",
                accept("1", "IPV4-ALL", "all", "HOST-DB-10", "ALL")
                        + accept("2", "WITH-V6", "all", "HOST-DB-10", "ALL", "set srcaddr6 \"V6-HOST\"")),
                openToDatabase());
        // The IPv4 `all` object is 0.0.0.0/0 and names no IPv6, so it can be compliant; an IPv6 cell never.
        assertEquals(OUTCOME_COMPLIANT, rule(r, "IPV4-ALL").outcome());
        RuleEvaluation v6 = rule(r, "WITH-V6");
        assertEquals(OUTCOME_NOT_EVALUABLE, v6.outcome());
        assertEquals("IPv6 not evaluated", v6.reason());
    }

    @Test
    void af14_theIpv4PartOfAnIpv6RuleKeepsItsViolation() {
        EvaluationResult r = eval(config("",
                accept("1", "MIXED", "HOST-USER-10", "HOST-DB-10", "PG", "set srcaddr6 \"V6-HOST\"")));
        RuleEvaluation e = rule(r, "MIXED");
        assertEquals(OUTCOME_VIOLATION, e.outcome());
    }

    // ---- AF-2 / Q1: names never place an address ------------------------------------------------------------------------

    @Test
    void af2_interfaceAndZoneNamesEqualToMatrixZoneNamesGiveTheSameFindingsAsUnrelatedNames() {
        String named = config("""
                config system zone
                    edit "Z-DB"
                        set interface "port3"
                    next
                end
                """, ""
                + policyOn("1", "R1", "Z-USER", "Z-DB", "HOST-USER-10", "HOST-DB-10", "PG")
                + policyOn("2", "R2", "Z-APP", "Z-DB", "HOST-APP-05", "HOST-DB-10", "PG")
                + policyOn("3", "R3", "Z-USER", "Z-APP", "all", "HOST-DB-10", "SSH"));
        String unrelated = config("""
                config system zone
                    edit "zone-x9"
                        set interface "port3"
                    next
                end
                """, ""
                + policyOn("1", "R1", "edge-x1", "zone-x9", "HOST-USER-10", "HOST-DB-10", "PG")
                + policyOn("2", "R2", "core-x2", "zone-x9", "HOST-APP-05", "HOST-DB-10", "PG")
                + policyOn("3", "R3", "edge-x1", "core-x2", "all", "HOST-DB-10", "SSH"));
        EvaluationResult a = eval(named);
        EvaluationResult b = eval(unrelated);
        assertEquals(shape(a), shape(b));
        assertTrue(a.rules().stream().anyMatch(e -> OUTCOME_VIOLATION.equals(e.outcome())));
        assertTrue(a.rules().stream().anyMatch(e -> OUTCOME_COMPLIANT.equals(e.outcome())));
        // The interface or zone is context beside the finding, never a placement.
        assertEquals(List.of("Z-USER"), rule(a, "R1").vendorFromZones());
        assertEquals(List.of("edge-x1"), rule(b, "R1").vendorFromZones());
    }

    private static String policyOn(String id, String name, String from, String to, String src, String dst, String svc) {
        return "    edit " + id + "\n        set name \"" + name + "\"\n        set srcintf \"" + from + "\"\n"
                + "        set dstintf \"" + to + "\"\n        set action accept\n        set srcaddr \"" + src + "\"\n"
                + "        set dstaddr \"" + dst + "\"\n        set schedule \"always\"\n        set service \"" + svc + "\"\n    next\n";
    }

    /** Everything of an evaluation that the interface and zone names must not change. */
    private static List<Object> shape(EvaluationResult r) {
        List<Object> out = new ArrayList<>();
        for (RuleEvaluation e : r.rules()) {
            out.add(List.of(e.ruleName(), e.outcome(), String.valueOf(e.reason()), e.flags().toString(),
                    e.violatedCells().toString(), e.touchedPairs().toString()));
        }
        out.add(r.headline());
        out.add(r.outcomeCounts());
        return out;
    }

    // ---- Q7 / Q10 / Q11 --------------------------------------------------------------------------------------------------

    @Test
    void q10_noFindingCarriesTheHygieneCoverFlags() {
        // The first policy denies exactly what the second then accepts: for Check Point and Palo Alto the hygiene
        // analysis would mark the second as covered. For FortiGate it is never read (Q10, ZM-25).
        EvaluationResult r = eval(config("",
                policy("1", "DENY-FIRST", "HOST-USER-10", "HOST-DB-10", "PG", "deny", "always")
                        + accept("2", "ACCEPT-AFTER-DENY", "HOST-USER-10", "HOST-DB-10", "PG")
                        + accept("3", "ACCEPT-AGAIN", "HOST-USER-10", "HOST-DB-10", "PG")));
        assertEquals(OUTCOME_VIOLATION, rule(r, "ACCEPT-AFTER-DENY").outcome());
        for (RuleEvaluation e : r.rules()) {
            assertFalse(e.flags().contains("COVERED_BY_EARLIER_DENY"), e.ruleName());
            assertFalse(e.flags().contains("INLINE_LAYER_COVER"), e.ruleName());
            assertNull(e.coveringRuleId(), e.ruleName());
        }
    }

    @Test
    void q11_anInterfaceSubnetAddressMaySupportAViolationButIsNeverCompliant() {
        // 192.0.2.1/25 is port1's address: the same range as an ordinary 192.0.2.0/25 object, but its resolution from the
        // interface is not proven, so it can show a violation and never a COMPLIANT.
        ZoneMatrixContent userToDb = new ZoneMatrixContent(zones(), new Matrix("DENY_ALL", "MEDIUM", null, List.of(),
                List.of(cell(Z_USER, Z_DB, "ALLOW_ANY", List.of()))));
        EvaluationResult allowedWithPlainAddress = eval(config("",
                accept("1", "PLAIN", "HOST-USER-10", "HOST-DB-10", "PG")), userToDb);
        assertEquals(OUTCOME_COMPLIANT, rule(allowedWithPlainAddress, "PLAIN").outcome());
        EvaluationResult subnet = eval(config("",
                accept("1", "IF-SUBNET", "IF-SUBNET-PORT1", "HOST-DB-10", "PG")), userToDb);
        assertNotEquals(OUTCOME_COMPLIANT, rule(subnet, "IF-SUBNET").outcome());
        EvaluationResult subnetViolating = eval(config("",
                accept("1", "IF-SUBNET", "IF-SUBNET-PORT1", "HOST-APP-05", "PG")), userToDb);
        assertEquals(OUTCOME_VIOLATION, rule(subnetViolating, "IF-SUBNET").outcome());
    }

    // ---- Q3: the finding key ---------------------------------------------------------------------------------------------

    @Test
    void q3_aFindingCarriesTheUuidWhenPresentElseThePolicyIdAndKeepsItWhenAPolicyIsInsertedAbove() {
        String uuid = "00000000-0000-0000-0000-0000000000a1";
        String body = accept("10", "WITH-UUID", "HOST-USER-10", "HOST-DB-10", "PG", "set uuid " + uuid)
                + accept("11", "NO-UUID", "HOST-USER-11", "HOST-DB-10", "PG");
        EvaluationResult before = eval(config("", body));
        assertEquals(uuid, rule(before, "WITH-UUID").ruleUid());
        String withoutUuid = rule(before, "NO-UUID").ruleUid();
        assertNotNull(withoutUuid);
        assertFalse(withoutUuid.isBlank());
        assertEquals(rule(before, "NO-UUID").ruleId(), withoutUuid);

        EvaluationResult after = eval(config("", accept("20", "INSERTED", "HOST-USER-10", "HOST-DB-20", "SSH") + body));
        assertEquals(uuid, rule(after, "WITH-UUID").ruleUid());
        assertEquals(withoutUuid, rule(after, "NO-UUID").ruleUid(), "the key does not move with the position");
        assertEquals(rule(before, "NO-UUID").identity(), rule(after, "NO-UUID").identity());
    }

    // ---- coverage items: counts only ------------------------------------------------------------------------------------

    @Test
    void coverage_intrazoneAllowAndOtherPolicyTablesAreCountedNeverNamedAndNeverNoViolations() {
        EvaluationResult r = eval(config("""
                config system zone
                    edit "ZONE-DMZ-NAMED"
                        set intrazone allow
                        set interface "port2"
                    next
                end
                config firewall local-in-policy
                    edit 1
                        set intf "port1"
                        set srcaddr "all"
                        set dstaddr "all"
                        set action accept
                        set service "ALL"
                        set schedule "always"
                    next
                end
                config firewall proxy-policy
                    edit 1
                    next
                end
                """, accept("1", "APP-TO-DB", "HOST-APP-05", "HOST-DB-10", "PG")));
        CoverageItem intrazone = item(r, COVERAGE_FGT_ZONE_INTRAZONE_ALLOW_NOT_EVALUATED);
        assertNotNull(intrazone);
        assertTrue(intrazone.description().contains("1 zone(s)"), intrazone.description());
        assertFalse(intrazone.description().contains("ZONE-DMZ-NAMED"), "counts only, never a zone name");
        CoverageItem tables = item(r, COVERAGE_FGT_POLICY_TABLES_NOT_ANALYSED);
        assertNotNull(tables);
        assertTrue(tables.description().contains(": 2 "), tables.description());
        assertEquals("INCOMPLETE", r.coverage());
        assertEquals(OUTCOME_COMPLIANT, rule(r, "APP-TO-DB").outcome());
        assertFalse(r.headline().exact(), "an open coverage item never reads as no violations");
        assertTrue(r.notApplicable().outsideSecurityRulebase() >= 3, "implicit, intrazone and other-table entries are counted");
    }

    @Test
    void twoVdomsGiveTwoSeparatePolicySourcesEachEvaluatedOnItsOwn() {
        String twoVdoms = HEADER + """
                config vdom
                edit root
                next
                edit VDOM-ALPHA
                next
                edit VDOM-BETA
                next
                end
                config global
                config system interface
                    edit "a1"
                        set vdom "VDOM-ALPHA"
                        set ip 192.0.2.1 255.255.255.128
                    next
                    edit "b1"
                        set vdom "VDOM-BETA"
                        set ip 198.51.100.1 255.255.255.0
                    next
                end
                end
                config vdom
                edit root
                config system settings
                end
                end
                config vdom
                edit VDOM-ALPHA
                config firewall address
                    edit "all"
                    next
                    edit "HOST-USER-10"
                        set subnet 192.0.2.10 255.255.255.255
                    next
                    edit "HOST-DB-10"
                        set subnet 203.0.113.10 255.255.255.255
                    next
                end
                config firewall service custom
                    edit "ALL"
                        set protocol ALL
                    next
                end
                config firewall policy
                    edit 1
                        set name "ALPHA-USER-TO-DB"
                        set uuid 00000000-0000-0000-0000-0000000000b1
                        set srcintf "a1"
                        set dstintf "a1"
                        set action accept
                        set srcaddr "HOST-USER-10"
                        set dstaddr "HOST-DB-10"
                        set schedule "always"
                        set service "ALL"
                    next
                end
                end
                config vdom
                edit VDOM-BETA
                config firewall address
                    edit "all"
                    next
                    edit "HOST-APP-05"
                        set subnet 198.51.100.5 255.255.255.255
                    next
                    edit "HOST-DB-10"
                        set subnet 203.0.113.10 255.255.255.255
                    next
                end
                config firewall service custom
                    edit "ALL"
                        set protocol ALL
                    next
                end
                config firewall policy
                    edit 1
                        set name "BETA-APP-TO-DB"
                        set uuid 00000000-0000-0000-0000-0000000000b1
                        set srcintf "b1"
                        set dstintf "b1"
                        set action accept
                        set srcaddr "HOST-APP-05"
                        set dstaddr "HOST-DB-10"
                        set schedule "always"
                        set service "ALL"
                    next
                end
                """;
        List<PolicySnapshot> snapshots = FortiGatePolicyMapper.map("dev-fgt-02", "FW-TANGO-04",
                "2026-11-30T08:00:00Z", "artefact-02", FortiGateConfigPolicyParser.parse(twoVdoms));
        assertEquals(3, snapshots.size());
        EvaluationResult alpha = ZoneMatrixEvaluator.evaluate(snapshots.get(1), "v-1", 1, matrix(), NOW);
        EvaluationResult beta = ZoneMatrixEvaluator.evaluate(snapshots.get(2), "v-1", 1, matrix(), NOW);
        assertNotEquals(alpha.policyId(), beta.policyId());
        assertNotEquals(alpha.containerName(), beta.containerName());
        assertEquals(OUTCOME_VIOLATION, rule(alpha, "ALPHA-USER-TO-DB").outcome());
        assertEquals(OUTCOME_VIOLATION, rule(beta, "BETA-APP-TO-DB").outcome(),
                "an ALL service in an ALLOW_LISTED cell is always a violation (ZM-5)");
        // The same policy uuid in two VDOMs is two findings: the policy source is part of the finding identity.
        assertNotEquals(rule(alpha, "ALPHA-USER-TO-DB").identity().policyId(),
                rule(beta, "BETA-APP-TO-DB").identity().policyId());
    }

    @Test
    void unprovenDefaultsMinorVersionNeverReadsAsCompliant() {
        // FortiOS 7.0 has no cited defaults table: every absent setting is unproven, so nothing is decided from it.
        String text = config("", accept("1", "APP-TO-DB", "HOST-APP-05", "HOST-DB-10", "PG"))
                .replace("FGVM64-7.4.8", "FGVM64-7.0.12");
        EvaluationResult r = eval(text);
        assertNotEquals(OUTCOME_COMPLIANT, rule(r, "APP-TO-DB").outcome());
        assertEquals("INCOMPLETE", r.coverage());
    }

    // ---- AF-1 / listing: stored snapshot only; since AFD-3 a stored FortiGate snapshot is not in the not-evaluated list ----

    @Test
    void af1_onDemandEvaluationOfAFortiGatePolicyReadsOnlyTheStoredSnapshotAndTheListingKeepsItsNotEvaluatedWording() {
        var store = new ZoneMatrixServiceTest.Memory();
        List<String> catalogCalls = new ArrayList<>();
        Map<String, PolicySnapshot> snapshots = new LinkedHashMap<>();
        PolicyCatalog catalog = new PolicyCatalog() {
            @Override public List<Map<String, Object>> catalogViews() {
                catalogCalls.add("catalogViews");
                List<Map<String, Object>> out = new ArrayList<>();
                for (PolicySnapshot s : snapshots.values()) {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("id", s.metadata().id());
                    m.put("name", s.metadata().name());
                    m.put("vendor", s.metadata().vendor());
                    m.put("sourceId", s.metadata().sourceId());
                    m.put("sourceName", s.metadata().sourceName());
                    m.put("containerId", s.metadata().containerId());
                    m.put("containerName", s.metadata().containerName());
                    m.put("collectedAt", s.metadata().collectedAt());
                    m.put("ruleCount", s.ruleCount());
                    m.put("targets", s.metadata().targets());
                    out.add(m);
                }
                return out;
            }
            @Override public Optional<PolicySnapshot> find(String policyId) {
                catalogCalls.add("find");
                return Optional.ofNullable(snapshots.get(policyId));
            }
        };
        byte[] key = "synthetic-zone-matrix-afd2-key!!".getBytes(StandardCharsets.UTF_8);
        // No device repository at all: the evaluation cannot reach one.
        var service = new ZoneMatrixService(store, new Principals() {
            @Override public boolean holdsComplianceAdmin(String actor) { return actor.startsWith("compliance"); }
            @Override public boolean isRoot(String actor) { return false; }
        }, MAPPER, Clock.fixed(NOW, ZoneOffset.UTC), catalog, null,
                new TopologyNamePseudonymizer(key), new SubnetPreservingIpMasker(key));
        service.createZone("security-1", null,
                new ZoneMatrixService.ZoneInput("Z-USER", "", "USER", List.of("192.0.2.0/25")));
        long rev = store.draft().orElseThrow().revision();
        service.createZone("security-1", rev,
                new ZoneMatrixService.ZoneInput("Z-DB", "", "DATABASE", List.of("203.0.113.0/24")));
        var draft = store.draft().orElseThrow();
        service.publish("compliance-1", false,
                new ZoneMatrixService.PublishRequest(draft.revision(), draft.contentSha256(), null));

        PolicySnapshot fgt = snapshot(config("", accept("1", "USER-TO-DB", "HOST-USER-10", "HOST-DB-10", "PG")));
        snapshots.put(fgt.metadata().id(), fgt);

        Map<String, Object> listing = service.policies(View.NAMES, true);
        @SuppressWarnings("unchecked") List<Map<String, Object>> evaluable = (List<Map<String, Object>>) listing.get("policies");
        @SuppressWarnings("unchecked") List<Map<String, Object>> notEvaluated = (List<Map<String, Object>>) listing.get("not_evaluated");
        assertEquals(1, evaluable.size(), "the Evaluate picker lists the stored FortiGate policy");
        assertEquals("FGT", evaluable.get(0).get("vendor"));
        assertEquals(0, notEvaluated.size(), "AFD-3: a stored FortiGate snapshot is no longer listed as not evaluated");

        catalogCalls.clear();
        Map<String, Object> result = service.evaluate("compliance-1", View.NAMES, false, true, true,
                fgt.metadata().id(), null, false);
        assertEquals(List.of("find"), catalogCalls, "one read of the stored snapshot, nothing else");
        assertEquals("FGT", result.get("vendor"));
        assertEquals(Boolean.TRUE, result.get("evaluated"));
        assertNull(result.get("not_evaluated_reason"));
    }

    // ---- AF-21: the other vendors' fixtures are untouched ----------------------------------------------------------------

    @Test
    void af21_theFortiGateGateOpeningLeavesAnUnknownVendorNotEvaluated() {
        PolicySnapshot other = new PolicySnapshot(
                new PolicySnapshot.Metadata("pol-x", "src-1", "FW-TANGO-04", "X", "dom-1", "DOM-BRAVO-02", "X-Policy",
                        "2026-11-30T08:00:00Z", "art-1", List.of()),
                List.of(), Map.of());
        EvaluationResult r = ZoneMatrixEvaluator.evaluate(other, "v-1", 1, matrix(), NOW);
        assertFalse(r.evaluated());
        assertEquals(POLICY_NOT_COLLECTED_REASON, r.notEvaluatedReason());
        assertEquals(Set.of("CP", "PAN", "ASA", "FGT").contains("X"), r.evaluated());
    }
}
