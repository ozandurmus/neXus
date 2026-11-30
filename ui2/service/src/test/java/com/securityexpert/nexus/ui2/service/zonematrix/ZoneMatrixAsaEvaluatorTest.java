package com.securityexpert.nexus.ui2.service.zonematrix;

import static com.securityexpert.nexus.ui2.service.zonematrix.ZoneMatrixEvaluator.*;
import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.asa.AsaConfigPolicyParser;
import com.securityexpert.nexus.ui2.policy.asa.AsaPolicyMapper;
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
import java.util.UUID;
import org.junit.jupiter.api.Test;

/**
 * Zone matrix delivery step AFD-1 (docs/design/ZONE_MATRIX_CONTRACT.md Amendment 2026-11-30, A.1 Q1/Q3/Q4/Q8/Q11, A.4,
 * A.5 step AFD-1, A.6 rows AF-1 to AF-5, AF-9, AF-10, AF-14, AF-15, AF-21): a stored Cisco ASA policy evaluated by the
 * pure engine. The policies are real ASA configuration text, built at run time, mapped by the production mapper.
 *
 * <p>Synthetic names ({@code FW-TANGO-04}) and documentation ranges only.</p>
 */
class ZoneMatrixAsaEvaluatorTest {
    private static final Instant NOW = Instant.parse("2026-11-30T09:00:00Z");
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static final String Z_USER = uuid("user"), Z_APP = uuid("app"), Z_DB = uuid("db");

    private static String uuid(String seed) {
        return UUID.nameUUIDFromBytes(seed.getBytes(StandardCharsets.UTF_8)).toString();
    }

    private static Cell cell(String from, String to, String statement, List<String> services) {
        return new Cell(from, to, statement, services, "HIGH", "", "", "EMPTY", null, null);
    }

    /** User 192.0.2.0/25, application 198.51.100.0/24, database 203.0.113.0/24; only app -> db tcp/5432 is allowed. */
    private static ZoneMatrixContent matrix() {
        return new ZoneMatrixContent(
                List.of(new Zone(Z_USER, "Z-USER", "", "USER", List.of(ZoneBlock.parse("192.0.2.0/25"))),
                        new Zone(Z_APP, "Z-APP", "", "APPLICATION", List.of(ZoneBlock.parse("198.51.100.0/24"))),
                        new Zone(Z_DB, "Z-DB", "", "DATABASE", List.of(ZoneBlock.parse("203.0.113.0/24")))),
                new Matrix("DENY_ALL", "MEDIUM", null, List.of(),
                        List.of(cell(Z_APP, Z_DB, "ALLOW_LISTED", List.of("tcp/5432")))));
    }

    /** Every source (also unassigned space) may reach the database on any service: only IPv6 can stop a COMPLIANT. */
    private static ZoneMatrixContent openToDatabase() {
        return matrix().withMatrix(new Matrix("DENY_ALL", "MEDIUM", null, List.of(),
                List.of(cell(Z_USER, Z_DB, "ALLOW_ANY", List.of()), cell(Z_APP, Z_DB, "ALLOW_ANY", List.of()),
                        cell(Z_DB, Z_DB, "ALLOW_ANY", List.of()),
                        cell(ZoneMatrixContent.UNASSIGNED, Z_DB, "ALLOW_ANY", List.of()))));
    }

    private static PolicySnapshot snapshot(String config) {
        return AsaPolicyMapper.map("dev-asa-01", "FW-TANGO-04", "2026-11-30T08:00:00Z", "artefact-01",
                AsaConfigPolicyParser.parse(config));
    }

    private static EvaluationResult eval(String config) {
        return eval(config, matrix());
    }

    private static EvaluationResult eval(String config, ZoneMatrixContent content) {
        return ZoneMatrixEvaluator.evaluate(snapshot(config), "v-1", 1, content, NOW);
    }

    private static final String INTERFACES = """
            ASA Version 9.18(4)22
            interface GigabitEthernet0/0
             nameif outside
             security-level 0
            interface GigabitEthernet0/1
             nameif inside
             security-level 100
            interface GigabitEthernet0/2
             nameif dmz
             security-level 50
            """;

    private static RuleEvaluation rule(EvaluationResult r, String name) {
        return r.rules().stream().filter(e -> e.ruleName().equals(name)).findFirst().orElseThrow();
    }

    private static CoverageItem item(EvaluationResult r, String code) {
        return r.coverageItems().stream().filter(c -> c.code().equals(code)).findFirst().orElse(null);
    }

    // ---- AF-3: permit between a DENY_ALL pair is a VIOLATION; deny and inactive produce none and are counted --------------

    @Test
    void af3_permitIsAViolationAndDenyAndInactiveAreCountedNotEvaluated() {
        EvaluationResult r = eval(INTERFACES + """
                access-list ACL-IN extended permit tcp host 192.0.2.10 host 203.0.113.10 eq 5432
                access-list ACL-IN extended deny tcp host 192.0.2.11 host 203.0.113.10 eq 22
                access-list ACL-IN extended permit tcp host 192.0.2.12 host 203.0.113.10 eq 22 inactive
                access-list ACL-IN extended permit tcp host 198.51.100.5 host 203.0.113.10 eq 5432
                access-group ACL-IN in interface inside
                """);
        assertTrue(r.evaluated());
        assertEquals(1, r.outcomeCounts().get(OUTCOME_VIOLATION));
        assertEquals(1, r.outcomeCounts().get(OUTCOME_COMPLIANT));
        assertEquals(1, r.notApplicable().denyType());
        assertEquals(1, r.notApplicable().disabled());
        RuleEvaluation violation = rule(r, "ACL-IN:1");
        assertEquals(OUTCOME_VIOLATION, violation.outcome());
        assertEquals(List.of("Z-USER->Z-DB").size(), violation.violatedCells().size());
        assertEquals(OUTCOME_COMPLIANT, rule(r, "ACL-IN:4").outcome());
        assertEquals(1, r.headline().distinctViolatingRules());
        assertEquals("ASA", r.vendor());
    }

    // ---- AF-4: a time-range is a dropped constraint; the schedule key is read -------------------------------------------

    @Test
    void af4_timeRangeGivesViolationWithTimeIgnoredAndOnlyThatRule() {
        EvaluationResult r = eval(INTERFACES + """
                access-list ACL-IN extended permit tcp host 192.0.2.10 host 203.0.113.10 eq 5432 time-range TR-MAINT
                access-list ACL-IN extended permit tcp host 192.0.2.11 host 203.0.113.10 eq 5432
                access-group ACL-IN in interface inside
                """);
        RuleEvaluation timed = rule(r, "ACL-IN:1");
        assertEquals(OUTCOME_VIOLATION, timed.outcome());
        assertTrue(timed.flags().contains("TIME_IGNORED"), "the ASA time key must be read, not the schedule key");
        RuleEvaluation untimed = rule(r, "ACL-IN:2");
        assertEquals(OUTCOME_VIOLATION, untimed.outcome());
        assertFalse(untimed.flags().contains("TIME_IGNORED"));
        assertEquals(1, r.headline().conditionalRules());
        assertEquals(2, r.headline().distinctViolatingRules());
    }

    @Test
    void af4_timeRangeNeverMakesACompliantRuleCleanerThanItsUpperBound() {
        EvaluationResult r = eval(INTERFACES + """
                access-list ACL-IN extended permit tcp host 198.51.100.5 host 203.0.113.10 eq 5432 time-range TR-MAINT
                access-group ACL-IN in interface inside
                """);
        RuleEvaluation e = rule(r, "ACL-IN:1");
        assertEquals(OUTCOME_COMPLIANT, e.outcome());
        assertFalse(e.flags().contains("TIME_IGNORED"), "a COMPLIANT result carries no dropped-constraint flag");
    }

    // ---- AF-5: user, user-group and security-group are dropped constraints ----------------------------------------------

    @Test
    void af5_userGroupAndSecurityGroupGiveIdentityIgnoredOnAViolation() {
        EvaluationResult r = eval(INTERFACES + """
                access-list ACL-IN extended permit tcp user-group GRP-ENG host 192.0.2.10 host 203.0.113.10 eq 5432
                access-list ACL-IN extended permit tcp security-group name SG-USERS host 192.0.2.11 host 203.0.113.10 eq 5432
                access-list ACL-IN extended permit tcp host 192.0.2.12 host 203.0.113.10 eq 5432
                access-group ACL-IN in interface inside
                """);
        RuleEvaluation userGroup = rule(r, "ACL-IN:1");
        assertEquals(OUTCOME_VIOLATION, userGroup.outcome());
        assertTrue(userGroup.flags().contains("IDENTITY_IGNORED"));
        RuleEvaluation securityGroup = rule(r, "ACL-IN:2");
        assertEquals(OUTCOME_VIOLATION, securityGroup.outcome());
        assertTrue(securityGroup.flags().contains("IDENTITY_IGNORED"));
        assertFalse(rule(r, "ACL-IN:3").flags().contains("IDENTITY_IGNORED"));
        assertEquals(2, r.headline().conditionalRules());
    }

    // ---- AF-2 / Q1: interface names never place an address ---------------------------------------------------------------

    @Test
    void af2_interfaceNamesEqualToZoneNamesGiveTheSameFindingsAsUnrelatedNames() {
        String body = """
                access-list ACL-IN extended permit tcp host 192.0.2.10 host 203.0.113.10 eq 5432
                access-list ACL-IN extended permit tcp host 198.51.100.5 host 203.0.113.10 eq 5432
                access-list ACL-IN extended permit tcp any4 host 203.0.113.10 eq 22
                access-group ACL-IN in interface %s
                """;
        String named = """
                ASA Version 9.18(4)22
                interface GigabitEthernet0/0
                 nameif Z-DB
                 security-level 0
                interface GigabitEthernet0/1
                 nameif Z-USER
                 security-level 100
                interface GigabitEthernet0/2
                 nameif Z-APP
                 security-level 50
                """.formatted();
        String unrelated = """
                ASA Version 9.18(4)22
                interface GigabitEthernet0/0
                 nameif edge-x1
                 security-level 0
                interface GigabitEthernet0/1
                 nameif core-x2
                 security-level 100
                interface GigabitEthernet0/2
                 nameif mid-x3
                 security-level 50
                """;
        EvaluationResult a = eval(named + body.formatted("Z-DB"));
        EvaluationResult b = eval(unrelated + body.formatted("edge-x1"));
        EvaluationResult c = eval(unrelated + body.formatted("core-x2"));
        assertEquals(shape(a), shape(b));
        assertEquals(shape(b), shape(c));
        assertTrue(a.rules().stream().anyMatch(e -> OUTCOME_VIOLATION.equals(e.outcome())));
        // The interface is context beside the finding, never a placement.
        assertEquals(List.of("Z-DB"), rule(a, "ACL-IN:1").vendorFromZones());
        assertEquals(List.of("edge-x1"), rule(b, "ACL-IN:1").vendorFromZones());
    }

    /** Everything of an evaluation that the interface names must not change. */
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

    // ---- AF-9 / Q8: the security-level default is a coverage item, never a verdict --------------------------------------

    @Test
    void af9_interfaceWithNeitherInboundNorGlobalAclIsACoverageItemAndNeverNoViolations() {
        EvaluationResult r = eval(INTERFACES + """
                access-list ACL-IN extended permit tcp host 198.51.100.5 host 203.0.113.10 eq 5432
                access-group ACL-IN in interface inside
                """);
        CoverageItem level = item(r, COVERAGE_ASA_SECURITY_LEVEL_DEFAULT_ALLOW_NOT_EVALUATED);
        assertNotNull(level);
        assertTrue(level.description().contains("2 interface(s)"), level.description());
        assertFalse(level.description().contains("outside"), "counts only, never an interface name");
        assertEquals("INCOMPLETE", r.coverage());
        assertEquals(0, r.outcomeCounts().get(OUTCOME_VIOLATION));
        assertFalse(r.headline().exact(), "no violation here must never read as a proven zero");
    }

    @Test
    void af9_aGlobalAclOrAnInboundAclOnEveryInterfaceRemovesTheItemForThoseInterfaces() {
        EvaluationResult global = eval(INTERFACES + """
                access-list ACL-GLOBAL extended permit tcp host 198.51.100.5 host 203.0.113.10 eq 5432
                access-group ACL-GLOBAL global
                """);
        assertNull(item(global, COVERAGE_ASA_SECURITY_LEVEL_DEFAULT_ALLOW_NOT_EVALUATED));
        EvaluationResult all = eval(INTERFACES + """
                access-list ACL-A extended permit tcp host 198.51.100.5 host 203.0.113.10 eq 5432
                access-group ACL-A in interface outside
                access-group ACL-A in interface inside
                access-group ACL-A in interface dmz
                """);
        assertNull(item(all, COVERAGE_ASA_SECURITY_LEVEL_DEFAULT_ALLOW_NOT_EVALUATED));
        // A control-plane binding is no transit ACL: the interface still has neither.
        EvaluationResult controlPlane = eval(INTERFACES + """
                access-list ACL-CP extended permit tcp host 192.0.2.10 host 192.0.2.1 eq 22
                access-group ACL-CP in interface outside control-plane
                """);
        assertTrue(item(controlPlane, COVERAGE_ASA_SECURITY_LEVEL_DEFAULT_ALLOW_NOT_EVALUATED)
                .description().contains("3 interface(s)"));
    }

    // ---- AF-10: an unparsed reference is use UNKNOWN, never unused ------------------------------------------------------

    @Test
    void af10_aclNamedByAnUnparsedLineIsUseUnknownNeverNotBoundAndOtherAclsAreCounted() {
        EvaluationResult r = eval(INTERFACES + """
                access-list ACL-IN extended permit tcp host 198.51.100.5 host 203.0.113.10 eq 5432
                access-list ACL-WCCP extended permit ip any any
                access-list ACL-ORPHAN extended permit ip any any
                access-list ACL-CP extended permit tcp host 192.0.2.10 host 192.0.2.1 eq 22
                access-group ACL-IN in interface inside
                access-group ACL-CP in interface outside control-plane
                wccp 91 redirect-list ACL-WCCP
                """);
        CoverageItem unknown = item(r, COVERAGE_ASA_ACL_USE_UNKNOWN);
        assertNotNull(unknown);
        assertTrue(unknown.description().contains(": 1 "), unknown.description());
        CoverageItem notBound = item(r, COVERAGE_ASA_ACL_NOT_BOUND);
        assertNotNull(notBound);
        assertTrue(notBound.description().contains(": 1 "), "only ACL-ORPHAN has no use at all: " + notBound.description());
        CoverageItem notAnalysed = item(r, COVERAGE_ASA_ACL_NOT_ANALYSED);
        assertNotNull(notAnalysed);
        assertTrue(notAnalysed.description().contains(": 1 "), notAnalysed.description());
        assertEquals("INCOMPLETE", r.coverage());
        // Each of the three ACLs is a rule of the not-evaluated section: counted as outside the security rulebase.
        assertEquals(3, r.notApplicable().outsideSecurityRulebase());
        assertFalse(r.headline().exact());
    }

    @Test
    void af10_anAclWithOnlyAnUnparsedReferenceIsNeverCountedUnbound() {
        EvaluationResult r = eval(INTERFACES + """
                access-list ACL-WCCP extended permit ip any any
                wccp 91 redirect-list ACL-WCCP
                """);
        assertNotNull(item(r, COVERAGE_ASA_ACL_USE_UNKNOWN));
        assertNull(item(r, COVERAGE_ASA_ACL_NOT_BOUND));
    }

    @Test
    void unparsedNatIsACoverageItemAndNatNeverAddsAView() {
        EvaluationResult r = eval(INTERFACES + """
                access-list ACL-IN extended permit tcp host 198.51.100.5 host 203.0.113.10 eq 5432
                access-group ACL-IN in interface inside
                nat (inside,outside) bogus-nat-syntax
                """);
        CoverageItem nat = item(r, COVERAGE_ASA_NAT_UNPARSED);
        assertNotNull(nat);
        assertTrue(nat.description().contains(": 1 "), nat.description());
        assertEquals(1, r.notApplicable().outsideSecurityRulebase(), "the NAT rule is counted as not analysed");
        // The ACE stays in the single view: the address as written (5.6).
        assertEquals(OUTCOME_COMPLIANT, rule(r, "ACL-IN:1").outcome());
        assertEquals("ORIGINAL", rule(r, "ACL-IN:1").natViewSummary());
        assertEquals("INCOMPLETE", r.coverage());
    }

    // ---- AF-14 / 5.7 step 2: any is both families, any4 IPv4 only, any6 IPv6 only ---------------------------------------

    @Test
    void af14_anyGivesIpv6NotEvaluatedForCompliantWhileAny4DoesNot() {
        EvaluationResult r = eval(INTERFACES + """
                access-list ACL-IN extended permit tcp any host 203.0.113.10 eq 5432
                access-list ACL-IN extended permit tcp any4 host 203.0.113.10 eq 5432
                access-list ACL-IN extended permit tcp any6 host 203.0.113.10 eq 5432
                access-group ACL-IN in interface inside
                """, openToDatabase());
        RuleEvaluation any = rule(r, "ACL-IN:1");
        assertEquals(OUTCOME_NOT_EVALUABLE, any.outcome());
        assertEquals("IPv6 not evaluated", any.reason());
        RuleEvaluation any4 = rule(r, "ACL-IN:2");
        assertEquals(OUTCOME_COMPLIANT, any4.outcome());
        RuleEvaluation any6 = rule(r, "ACL-IN:3");
        assertEquals(OUTCOME_NOT_EVALUABLE, any6.outcome());
        assertEquals("IPv6 not evaluated", any6.reason());
    }

    @Test
    void af14_any4StillProvesAnIpv4ViolationWhereAnyAddsTheIpv6Reason() {
        EvaluationResult r = eval(INTERFACES + """
                access-list ACL-IN extended permit tcp any4 host 203.0.113.10 eq 22
                access-list ACL-IN extended permit tcp any host 203.0.113.10 eq 22
                access-group ACL-IN in interface inside
                """);
        RuleEvaluation any4 = rule(r, "ACL-IN:1");
        RuleEvaluation any = rule(r, "ACL-IN:2");
        assertEquals(OUTCOME_VIOLATION, any4.outcome());
        assertFalse(any4.undecidedParts().contains("IPv6 not evaluated"));
        assertEquals(OUTCOME_VIOLATION, any.outcome());
        assertTrue(any.undecidedParts().contains("IPv6 not evaluated"));
    }

    // ---- 5.5 / AF-15: in and global ACE violations on a device with an out access-group -------------------------------------

    @Test
    void af15_inAndGlobalViolationsOnADeviceWithAnOutAccessGroupStayOutsideTheHeadline() {
        String acl = """
                access-list ACL-IN extended permit tcp host 192.0.2.10 host 203.0.113.10 eq 5432
                access-list ACL-OUT extended permit tcp host 192.0.2.11 host 203.0.113.10 eq 5432
                access-list ACL-GLOBAL extended permit tcp host 192.0.2.12 host 203.0.113.10 eq 5432
                access-group ACL-IN in interface inside
                access-group ACL-GLOBAL global
                """;
        EvaluationResult plain = eval(INTERFACES + acl);
        assertEquals(OUTCOME_VIOLATION, rule(plain, "ACL-IN:1").outcome());
        assertFalse(rule(plain, "ACL-IN:1").flags().contains("OTHER_ORDERED_LAYERS_UNKNOWN"));
        assertEquals(2, plain.headline().distinctViolatingRules());
        assertEquals(0, plain.headline().outsideHeadlineOrderedLayer());

        EvaluationResult withOut = eval(INTERFACES + acl + "access-group ACL-OUT out interface dmz\n");
        for (RuleEvaluation e : withOut.rules()) {
            if (e.outcome().equals(OUTCOME_VIOLATION) && !e.ruleName().startsWith("ACL-OUT")) {
                assertTrue(e.flags().contains("OTHER_ORDERED_LAYERS_UNKNOWN"), e.ruleName());
            }
        }
        assertEquals(OUTCOME_VIOLATION, rule(withOut, "ACL-OUT:1").outcome());
        assertFalse(rule(withOut, "ACL-OUT:1").flags().contains("OTHER_ORDERED_LAYERS_UNKNOWN"));
        assertEquals(1, withOut.headline().distinctViolatingRules());
        assertEquals(2, withOut.headline().outsideHeadlineOrderedLayer());
    }

    // ---- Q10: no hygiene cover flag on an ASA finding --------------------------------------------------------------------

    @Test
    void q10_neverSetsACoverFlagOnAnAsaFinding() {
        EvaluationResult r = eval(INTERFACES + """
                access-list ACL-IN extended deny tcp host 192.0.2.10 host 203.0.113.10 eq 5432
                access-list ACL-IN extended permit tcp host 192.0.2.10 host 203.0.113.10 eq 5432
                access-group ACL-IN in interface inside
                """);
        RuleEvaluation e = rule(r, "ACL-IN:2");
        assertEquals(OUTCOME_VIOLATION, e.outcome());
        assertFalse(e.flags().contains("COVERED_BY_EARLIER_DENY"));
        assertFalse(e.flags().contains("INLINE_LAYER_COVER"));
        assertNull(e.coveringRuleId());
    }

    // ---- fail closed: an ACE the parser did not read is never decided from its action ---------------------------------------

    @Test
    void anUnparsedAceIsNotEvaluableNeverADenyOrAViolation() {
        EvaluationResult r = eval(INTERFACES + """
                access-list ACL-IN extended permit tcp host 192.0.2.10 host 203.0.113.10 eq 5432
                access-list ACL-IN extended permit tcp any any bogus-token 123
                access-group ACL-IN in interface inside
                """);
        RuleEvaluation unread = rule(r, "ACL-IN:2");
        assertEquals(OUTCOME_NOT_EVALUABLE, unread.outcome());
        assertEquals("unresolved object", unread.reason());
        assertEquals(OUTCOME_VIOLATION, rule(r, "ACL-IN:1").outcome());
        assertFalse(r.headline().exact());
    }

    // ---- Q3: the rule identity key --------------------------------------------------------------------------------------

    @Test
    void q3_insertingOrMovingAnAceKeepsItsKeyAndEditingChangesIt() {
        String a = "access-list ACL-IN extended permit tcp host 192.0.2.10 host 203.0.113.10 eq 5432\n";
        String b = "access-list ACL-IN extended permit tcp host 192.0.2.11 host 203.0.113.10 eq 5432\n";
        String inserted = "access-list ACL-IN extended permit tcp host 192.0.2.99 host 203.0.113.10 eq 22\n";
        String edited = "access-list ACL-IN extended permit tcp host 192.0.2.11 host 203.0.113.10 eq 5433\n";
        String bind = "access-group ACL-IN in interface inside\n";
        List<String> base = keys(INTERFACES + a + b + bind);
        List<String> insertedAbove = keys(INTERFACES + inserted + a + b + bind);
        List<String> moved = keys(INTERFACES + b + a + bind);
        List<String> editedB = keys(INTERFACES + a + edited + bind);
        assertEquals(2, base.size());
        assertTrue(insertedAbove.containsAll(base), "an inserted ACE above keeps every key");
        assertEquals(3, insertedAbove.size());
        assertEquals(List.of(base.get(1), base.get(0)), moved, "a moved ACE keeps its key");
        assertEquals(base.get(0), editedB.get(0));
        assertNotEquals(base.get(1), editedB.get(1), "editing an ACE changes its key");
    }

    @Test
    void q3_identicalAcesOfOneAclAreToldApartByOccurrenceAndTheKeyIgnoresLogRemarksAndObjectNames() {
        String ace = "access-list ACL-IN extended permit tcp host 192.0.2.10 host 203.0.113.10 eq 5432\n";
        List<String> twice = keys(INTERFACES + ace + ace + "access-group ACL-IN in interface inside\n");
        assertEquals(2, twice.size());
        assertNotEquals(twice.get(0), twice.get(1));
        assertEquals(ZoneMatrixAsaRuleKey.key("ACL-IN", digestOf(INTERFACES + ace + "access-group ACL-IN in interface inside\n"), 0),
                twice.get(0));
        List<String> noisy = keys(INTERFACES + "access-list ACL-IN remark synthetic remark\n"
                + "access-list ACL-IN extended permit tcp host 192.0.2.10 host 203.0.113.10 eq 5432 log\n"
                + "access-group ACL-IN in interface inside\n");
        assertEquals(twice.get(0), noisy.get(0), "log and remarks are no policy content");
        List<String> viaObject = keys(INTERFACES + "object network OBJ-SRC\n host 192.0.2.10\n"
                + "access-list ACL-IN extended permit tcp object OBJ-SRC host 203.0.113.10 eq 5432\n"
                + "access-group ACL-IN in interface inside\n");
        assertEquals(twice.get(0), viaObject.get(0), "the resolved content, not the object name, is digested");
        List<String> otherAcl = keys(INTERFACES + ace.replace("ACL-IN", "ACL-OTHER")
                + "access-group ACL-OTHER in interface inside\n");
        assertNotEquals(twice.get(0), otherAcl.get(0), "the ACL name is part of the key");
    }

    @Test
    void q3_anAclBoundToTwoInterfacesGivesTheSameKeyOnBothAndOneHeadlineEntry() {
        String config = INTERFACES + """
                access-list ACL-IN extended permit tcp host 192.0.2.10 host 203.0.113.10 eq 5432
                access-group ACL-IN in interface inside
                access-group ACL-IN in interface dmz
                """;
        EvaluationResult r = eval(config);
        List<RuleEvaluation> findings = r.rules().stream().filter(e -> OUTCOME_VIOLATION.equals(e.outcome())).toList();
        assertEquals(2, findings.size());
        assertEquals(findings.get(0).ruleUid(), findings.get(1).ruleUid());
        assertEquals(1, r.headline().distinctViolatingRules(), "ZM-21: the ACE counts once");
    }

    @Test
    void q3_theEvaluatedFindingKeepsItsIdentityWhenAnAceIsInsertedAboveAndLosesItWhenEdited() {
        String a = "access-list ACL-IN extended permit tcp host 192.0.2.10 host 203.0.113.10 eq 5432\n";
        String inserted = "access-list ACL-IN extended permit tcp host 192.0.2.99 host 203.0.113.10 eq 22\n";
        String edited = "access-list ACL-IN extended permit tcp host 192.0.2.10 host 203.0.113.10 eq 5433\n";
        String bind = "access-group ACL-IN in interface inside\n";
        String before = rule(eval(INTERFACES + a + bind), "ACL-IN:1").ruleUid();
        String after = rule(eval(INTERFACES + inserted + a + bind), "ACL-IN:2").ruleUid();
        String editedUid = rule(eval(INTERFACES + edited + bind), "ACL-IN:1").ruleUid();
        assertEquals(before, after);
        assertNotEquals(before, editedUid);
        assertTrue(before.startsWith("asa-ace/"));
    }

    private static List<String> keys(String config) {
        PolicySnapshot s = snapshot(config);
        Map<String, String> byId = ZoneMatrixAsaRuleKey.keysByRuleId(s);
        List<String> out = new ArrayList<>();
        s.sections().stream().filter(x -> "ASA access-group".equals(x.source()))
                .forEach(x -> x.rules().forEach(r -> out.add(byId.get(r.id()))));
        return out;
    }

    private static String digestOf(String config) {
        PolicySnapshot s = snapshot(config);
        return ZoneMatrixAsaRuleKey.digest(s, s.sections().stream().filter(x -> "ASA access-group".equals(x.source()))
                .findFirst().orElseThrow().rules().get(0));
    }

    // ---- AF-1: a run reads only the stored snapshot, through the existing service, and issues no device call ------------

    @Test
    void af1_onDemandEvaluationOfAnAsaPolicyReadsOnlyTheStoredSnapshotAndNeverTheDeviceDirectory() {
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
        byte[] key = "synthetic-zone-matrix-afd1-key!!".getBytes(StandardCharsets.UTF_8);
        // No device repository at all: the evaluation cannot reach one.
        var service = new ZoneMatrixService(store, new Principals() {
            @Override public boolean holdsComplianceAdmin(String actor) { return actor.startsWith("compliance"); }
            @Override public boolean isRoot(String actor) { return false; }
        }, MAPPER, Clock.fixed(NOW, ZoneOffset.UTC), catalog, null,
                new TopologyNamePseudonymizer(key), new SubnetPreservingIpMasker(key));
        String zUser = (String) service.createZone("security-1", null,
                new ZoneMatrixService.ZoneInput("Z-USER", "", "USER", List.of("192.0.2.0/25"))).get("zone_id");
        long rev = store.draft().orElseThrow().revision();
        service.createZone("security-1", rev,
                new ZoneMatrixService.ZoneInput("Z-DB", "", "DATABASE", List.of("203.0.113.0/24")));
        var draft = store.draft().orElseThrow();
        service.publish("compliance-1", false,
                new ZoneMatrixService.PublishRequest(draft.revision(), draft.contentSha256(), null));
        assertNotNull(zUser);

        PolicySnapshot asa = snapshot(INTERFACES + """
                access-list ACL-IN extended permit tcp host 192.0.2.10 host 203.0.113.10 eq 5432
                access-group ACL-IN in interface inside
                """);
        snapshots.put(asa.metadata().id(), asa);

        Map<String, Object> listing = service.policies(View.NAMES, true);
        @SuppressWarnings("unchecked") List<Map<String, Object>> evaluable = (List<Map<String, Object>>) listing.get("policies");
        @SuppressWarnings("unchecked") List<Map<String, Object>> notEvaluated = (List<Map<String, Object>>) listing.get("not_evaluated");
        assertEquals(1, evaluable.size(), "the Evaluate picker lists the stored ASA policy");
        assertEquals("ASA", evaluable.get(0).get("vendor"));
        assertEquals(1, notEvaluated.size(), "the not-evaluated list and its wording stay until AFD-3");
        assertEquals(VENDOR_NOT_EVALUATED_IN_PHASE_REASON, notEvaluated.get(0).get("reason"));

        catalogCalls.clear();
        Map<String, Object> result = service.evaluate("compliance-1", View.NAMES, false, true, true,
                asa.metadata().id(), null, false);
        assertEquals(List.of("find"), catalogCalls, "one read of the stored snapshot, nothing else");
        assertEquals("ASA", result.get("vendor"));
        assertEquals(Boolean.TRUE, result.get("evaluated"));
        assertNull(result.get("not_evaluated_reason"));
    }

    // ---- not in this lane: FortiGate stays "not evaluated in this phase" -------------------------------------------------

    @Test
    void fortiGateStaysNotEvaluatedInThisPhase() {
        PolicySnapshot fgt = new PolicySnapshot(
                new PolicySnapshot.Metadata("pol-fgt", "src-1", "FW-TANGO-04", "FGT", "dom-1", "DOM-BRAVO-02", "FGT-Policy",
                        "2026-11-30T08:00:00Z", "art-1", List.of()),
                List.of(), Map.of());
        EvaluationResult r = ZoneMatrixEvaluator.evaluate(fgt, "v-1", 1, matrix(), NOW);
        assertFalse(r.evaluated());
        assertEquals(VENDOR_NOT_EVALUATED_IN_PHASE_REASON, r.notEvaluatedReason());
        assertEquals(COVERAGE_VENDOR_NOT_EVALUATED_IN_PHASE, r.coverageItems().get(0).code());
    }
}
