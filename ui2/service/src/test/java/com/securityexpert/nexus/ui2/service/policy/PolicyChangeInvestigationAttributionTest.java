package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.PolicyChangeInvestigation.*;
import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeActorRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeActorRepository.Link;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeRepository.ChainRevision;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** Contract sections 5 (grades) and 7.1 (replay of unchanged context), synthetic rows only. */
class PolicyChangeInvestigationAttributionTest {

    @Test void checkPointGrades() {
        assertEquals(new Grade(LAST_MODIFIER_ONLY, "ADMIN-X", null, 0), grade(CHECK_POINT, "modified", "ADMIN-X", OK, null));
        assertEquals(new Grade(LAST_MODIFIER_ONLY, "ADMIN-X", null, 0), grade(CHECK_POINT, "added", "ADMIN-X", TIME_INCONSISTENT, null));
        assertEquals(new Grade(NOT_ATTRIBUTABLE, null, "VENDOR_STAMP_PREDATES_WINDOW", 0), grade(CHECK_POINT, "modified", "ADMIN-X", STALE_VENDOR_STAMP, null));
        // a removed rule names no remover, even when some modifier value was stored
        assertEquals(new Grade(NOT_ATTRIBUTABLE, null, "REMOVED_RULE_NO_VENDOR_STAMP", 0), grade(CHECK_POINT, "removed", null, TIME_UNCERTAIN, null));
        assertEquals(new Grade(NOT_ATTRIBUTABLE, null, "REMOVED_RULE_NO_VENDOR_STAMP", 0), grade(CHECK_POINT, "removed", "ADMIN-X", TIME_UNCERTAIN, null));
        // NAT rules carry no modifier and no time
        assertEquals(new Grade(UNKNOWN, null, "NO_LINK_RECORDED", 0), grade(CHECK_POINT, "modified", null, TIME_UNCERTAIN, null));
        assertEquals(new Grade(UNKNOWN, null, "NO_LINK_RECORDED", 0), grade(CHECK_POINT, "modified", "  ", TIME_UNCERTAIN, null));
    }

    @Test void aRemovedCheckPointRuleWithARecordedLastModifierIsGradedAsThatAndNeverAsTheRemover() {
        assertEquals(new Grade(LAST_MODIFIER_BEFORE_REMOVAL, "ADMIN-X", null, 0),
            grade(CHECK_POINT, "removed", null, "ADMIN-X", TIME_UNCERTAIN, null));
        // The modifier is shown exactly as stored: no trimming, no case folding.
        assertEquals("Admin X ", grade(CHECK_POINT, "removed", null, "Admin X ", TIME_UNCERTAIN, null).actor());
        // Without a recorded modifier the slice 1 grade stays, whatever the row's own changed_by holds.
        assertEquals(new Grade(NOT_ATTRIBUTABLE, null, "REMOVED_RULE_NO_VENDOR_STAMP", 0), grade(CHECK_POINT, "removed", null, null, TIME_UNCERTAIN, null));
        assertEquals(new Grade(NOT_ATTRIBUTABLE, null, "REMOVED_RULE_NO_VENDOR_STAMP", 0), grade(CHECK_POINT, "removed", "ADMIN-Y", "  ", TIME_UNCERTAIN, null));
        // The new grade is a closed grade word whose actor is a picker value (the contract's "Actor shown" column).
        assertTrue(GRADES.contains(LAST_MODIFIER_BEFORE_REMOVAL));
        assertTrue(ATTRIBUTED_GRADES.contains(LAST_MODIFIER_BEFORE_REMOVAL));
        // A modified or added row never takes it: its before-stamp only feeds the stale-stamp test.
        assertEquals(new Grade(LAST_MODIFIER_ONLY, "ADMIN-Y", null, 0), grade(CHECK_POINT, "modified", "ADMIN-Y", "ADMIN-X", OK, null));
        assertEquals(new Grade(UNKNOWN, null, "NO_LINK_RECORDED", 0), grade(CHECK_POINT, "modified", null, "ADMIN-X", TIME_UNCERTAIN, null));
    }

    @Test void aPaloAltoRemovedRowNeverTakesTheLastModifierGrade() {
        assertEquals(new Grade(UNKNOWN, null, "NO_LINK_RECORDED", 0), grade(PALO_ALTO, "removed", null, "ADMIN-X", TIME_UNCERTAIN, null));
        assertEquals(new Grade(UNKNOWN, null, "VENDOR_RECORDS_NO_RULE_AUTHOR", 0), grade(null, "removed", null, "ADMIN-X", TIME_UNCERTAIN, null));
    }

    @Test void theLastModifierGradeCarriesNoTimeAtAll() {
        // A grade is {grade, actor, reason, count}: there is no field in which a removal time could travel.
        assertEquals(4, Grade.class.getRecordComponents().length);
        assertEquals(List.of("grade", "actor", "actorReason", "ambiguousCount"),
            java.util.Arrays.stream(Grade.class.getRecordComponents()).map(java.lang.reflect.RecordComponent::getName).toList());
    }

    @Test void paloAltoRowsAreUnknownWithoutASyntheticLink() {
        // Until G2550 lands no stored link names anybody; a row is never graded from a guess.
        assertEquals(new Grade(UNKNOWN, null, "NO_LINK_RECORDED", 0), grade(PALO_ALTO, "modified", null, TIME_UNCERTAIN, null));
        assertEquals(new Grade(UNKNOWN, null, "NO_LINK_RECORDED", 0), grade(PALO_ALTO, "modified", "ADMIN-X", OK, null),
            "a Palo Alto row is graded from its config-log link only");
        assertEquals(new Grade(UNKNOWN, null, "RULE_REF_UNAVAILABLE", 0),
            grade(PALO_ALTO, "modified", null, TIME_UNCERTAIN, new Link(1, PolicyChangeActorRepository.UNKNOWN, "RULE_REF_UNAVAILABLE", List.of())));
        assertEquals(new Grade(UNKNOWN, null, "UNCLASSIFIED", 0),
            grade(PALO_ALTO, "modified", null, TIME_UNCERTAIN, new Link(1, PolicyChangeActorRepository.UNKNOWN, "SOMETHING_NEW", List.of())));
    }

    @Test void syntheticPaloAltoLinksGiveTheAuditGradesAndPendingStaysSeparate() {
        assertEquals(new Grade(AUDIT_MATCHED, "ADMIN-X", null, 0),
            grade(PALO_ALTO, "modified", null, TIME_UNCERTAIN, new Link(1, PolicyChangeActorRepository.MATCHED, null, List.of("ADMIN-X"))));
        assertEquals(new Grade(AUDIT_SUBMITTED_PENDING, "ADMIN-Y", null, 0), grade(PALO_ALTO, "modified", null, TIME_UNCERTAIN,
            new Link(1, PolicyChangeActorRepository.MATCHED, null, List.of(PolicyChangeActorRepository.pendingOutcomeActor("ADMIN-Y")))));
        Grade ambiguous = grade(PALO_ALTO, "modified", null, TIME_UNCERTAIN,
            new Link(1, PolicyChangeActorRepository.AMBIGUOUS, null, List.of("ADMIN-X", "ADMIN-Y")));
        assertEquals(AUDIT_AMBIGUOUS, ambiguous.grade());
        assertNull(ambiguous.actor(), "candidate names are never a row's actor");
        assertEquals(2, ambiguous.ambiguousCount());
    }

    @Test void otherVendorsAreUnsupported() {
        assertEquals(new Grade(UNKNOWN, null, "VENDOR_RECORDS_NO_RULE_AUTHOR", 0), grade(null, "modified", "ADMIN-X", OK, null));
        assertNull(PolicyChangeInvestigation.vendor("ASA"));
        assertNull(PolicyChangeInvestigation.vendor("FGT"));
        assertEquals(CHECK_POINT, PolicyChangeInvestigation.vendor("CP"));
        assertEquals(PALO_ALTO, PolicyChangeInvestigation.vendor("PAN"));
    }

    // ---------------------------------------------------------------- replay (section 7.1)

    private static final ObjectMapper JSON = new ObjectMapper();

    private static List<Map<String, Object>> parse(String text) {
        try { return JSON.readValue(text, new TypeReference<>() {}); } catch (Exception invalid) { throw new IllegalStateException(invalid); }
    }

    private static String cell(String... ids) {
        StringBuilder refs = new StringBuilder();
        for (String id : ids) refs.append(refs.length() == 0 ? "" : ",").append("{\"id\":\"").append(id).append("\",\"name\":\"NAME-").append(id).append("\"}");
        return "{\"negated\":false,\"refs\":[" + refs + "]}";
    }

    private static String added(String source, String service) {
        return "[{\"field\":\"action\",\"before\":null,\"after\":\"Accept\"},{\"field\":\"name\",\"before\":null,\"after\":\"RULE-SYN-1\"},"
            + "{\"field\":\"service\",\"before\":null,\"after\":" + service + "},{\"field\":\"source\",\"before\":null,\"after\":" + source + "}]";
    }

    private static String modified(String field, String before, String after) {
        return "[{\"field\":\"" + field + "\",\"before\":" + before + ",\"after\":" + after + "}]";
    }

    private static Map<String, Object> fields(String source, String service) {
        Map<String, Object> out = new java.util.TreeMap<>();
        out.put("action", "Accept"); out.put("name", "RULE-SYN-1");
        out.put("source", parse("[" + source + "]").get(0)); out.put("service", parse("[" + service + "]").get(0));
        return out;
    }

    @Test void forwardAndBackwardFromTheBaselineAgree() {
        var chain = List.of(new ChainRevision(1, "added", false, added(cell("a"), cell("s1"))),
            new ChainRevision(2, "modified", false, modified("service", cell("s1"), cell("s2"))),
            new ChainRevision(3, "modified", false, modified("source", cell("a"), cell("a", "b"))));
        Replay replay = PolicyChangeInvestigation.replay(chain, 2, fields(cell("a", "b"), cell("s2")), true, PolicyChangeInvestigationAttributionTest::parse);
        assertEquals(REPLAYED, replay.status());
        assertEquals(parse("[" + cell("a") + "]").get(0), replay.state().get("source"), "the source after revision 2, before revision 3");
    }

    @Test void aLaterRemovedRowIsTheBackwardAnchorNotTheBaselineAndNeverTheSnapshot() {
        var chain = List.of(new ChainRevision(1, "added", false, added(cell("a"), cell("s1"))),
            new ChainRevision(2, "modified", false, modified("service", cell("s1"), cell("s2"))),
            new ChainRevision(3, "removed", false, "[{\"field\":\"action\",\"before\":\"Accept\",\"after\":null},{\"field\":\"name\",\"before\":\"RULE-SYN-1\",\"after\":null},"
                + "{\"field\":\"service\",\"before\":" + cell("s2") + ",\"after\":null},{\"field\":\"source\",\"before\":" + cell("a") + ",\"after\":null}]"));
        // a baseline that disagrees is ignored: the later removal is the anchor
        Replay replay = PolicyChangeInvestigation.replay(chain, 2, fields(cell("zzz"), cell("zzz")), true, PolicyChangeInvestigationAttributionTest::parse);
        assertEquals(REPLAYED, replay.status());
    }

    @Test void aRulePredatingHistoryIsReplayedFromTheBaselineOnly() {
        var chain = List.of(new ChainRevision(5, "modified", false, modified("service", cell("s1"), cell("s2"))),
            new ChainRevision(6, "modified", false, modified("source", cell("a"), cell("b"))));
        Replay replay = PolicyChangeInvestigation.replay(chain, 5, fields(cell("b"), cell("s2")), true, PolicyChangeInvestigationAttributionTest::parse);
        assertEquals(FROM_BASELINE, replay.status());
        assertEquals(parse("[" + cell("a") + "]").get(0), replay.state().get("source"));
    }

    @Test void refOrderAndNameDriftAreNotInconsistentButAnIdDifferenceIs() {
        var chain = List.of(new ChainRevision(1, "added", false, added(cell("a", "b"), cell("s1"))),
            new ChainRevision(2, "modified", false, modified("service", cell("s1"), cell("s2"))));
        Map<String, Object> drifted = fields("{\"negated\":false,\"refs\":[{\"id\":\"a\",\"name\":\"RENAMED-A\"},{\"id\":\"b\",\"name\":\"NAME-b\"}]}", cell("s2"));
        assertEquals(REPLAYED, PolicyChangeInvestigation.replay(chain, 2, drifted, true, PolicyChangeInvestigationAttributionTest::parse).status());
        Replay inconsistent = PolicyChangeInvestigation.replay(chain, 2, fields(cell("a", "c"), cell("s2")), true, PolicyChangeInvestigationAttributionTest::parse);
        assertEquals(INCONSISTENT, inconsistent.status());
        assertNotNull(inconsistent.forward());
        assertNotNull(inconsistent.backward(), "both sides are kept so both can be shown");
        // the position number is left out of the comparison: renumber-only changes are not recorded (V150)
        Map<String, Object> renumbered = fields(cell("a", "b"), cell("s2"));
        renumbered.put("number", 99);
        assertEquals(REPLAYED, PolicyChangeInvestigation.replay(chain, 2, renumbered, true, PolicyChangeInvestigationAttributionTest::parse).status());
    }

    @Test void aBrokenChainIsUnavailable() {
        // name-fallback rename: the old key ends without a removal anchor in the baseline (the new name is another key)
        var chain = List.of(new ChainRevision(1, "added", false, added(cell("a"), cell("s1"))),
            new ChainRevision(2, "modified", false, modified("service", cell("s1"), cell("s2"))));
        assertEquals(UNAVAILABLE, PolicyChangeInvestigation.replay(chain, 2, null, false, PolicyChangeInvestigationAttributionTest::parse).status());
        // a key that is ambiguous in the baseline is never guessed into one identity
        var older = List.of(new ChainRevision(7, "modified", false, modified("service", cell("s1"), cell("s2"))));
        assertEquals(UNAVAILABLE, PolicyChangeInvestigation.replay(older, 7, null, true, PolicyChangeInvestigationAttributionTest::parse).status());
        assertEquals(UNAVAILABLE, PolicyChangeInvestigation.replay(older, 8, null, false, PolicyChangeInvestigationAttributionTest::parse).status());
    }
}
