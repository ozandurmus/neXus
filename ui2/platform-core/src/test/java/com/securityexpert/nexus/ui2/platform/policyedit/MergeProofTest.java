package com.securityexpert.nexus.ui2.platform.policyedit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.List;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.platform.policyedit.Containment.Part;
import com.securityexpert.nexus.ui2.platform.policyedit.Containment.State;

/** A merged rule is not wider than its old rules together, for any number of rules and of differing cells. */
class MergeProofTest {

    private static final ResolvedObject A = ResolvedObject.host("198.51.100.1"), B = ResolvedObject.host("198.51.100.2");
    private static final ResolvedObject X = ResolvedObject.host("192.0.2.1"), Y = ResolvedObject.host("192.0.2.2");
    private static final ResolvedObject WEB = ResolvedObject.tcp("443"), SSH = ResolvedObject.tcp("22");

    private record Rule(List<ResolvedObject> source, List<ResolvedObject> destination, List<ResolvedObject> service) {
        private List<ResolvedObject> cell(Part part) {
            return switch (part) {
                case SOURCE -> source;
                case DESTINATION -> destination;
                case SERVICE -> service;
                default -> throw new IllegalArgumentException(part.name());
            };
        }
    }

    private static Rule rule(List<ResolvedObject> source, List<ResolvedObject> destination, ResolvedObject... service) {
        return new Rule(source, destination, List.of(service));
    }

    private static MergeProof.Answer prove(Rule merged, Rule... old) {
        return MergeProof.notWider(List.of(old), (part, named) -> MergeProof.inside(part,
                Containment.Cell.of(merged.cell(part)),
                Containment.Cell.of(named.stream().flatMap(rule -> rule.cell(part).stream()).toList())));
    }

    @Test
    void rulesThatDifferInOneCellMergeExactly() {
        var answer = prove(rule(List.of(A, B), List.of(X), WEB), rule(List.of(A), List.of(X), WEB),
                rule(List.of(B), List.of(X), WEB));

        assertEquals(State.INSIDE, answer.state());
        assertEquals(List.of(), answer.cells());
    }

    @Test
    void aCombinationNoOldRuleAllowsIsWiderAndItsCellsAreNamed() {
        var answer = prove(rule(List.of(A, B), List.of(X, Y), WEB), rule(List.of(A), List.of(X), WEB),
                rule(List.of(B), List.of(Y), WEB));

        assertEquals(State.WIDER, answer.state());
        assertEquals(List.of(Part.SOURCE, Part.DESTINATION), answer.cells());
    }

    @Test
    void oneCellThatIsWiderAloneIsNamedAlone() {
        var answer = prove(rule(List.of(A), List.of(X), WEB, SSH), rule(List.of(A), List.of(X), WEB));

        assertEquals(new MergeProof.Answer(State.WIDER, List.of(Part.SERVICE)), answer);
    }

    @Test
    void aThirdRuleCanCloseTheCombinationTheFirstTwoLeaveOpen() {
        var merged = rule(List.of(A, B), List.of(X, Y), WEB);

        assertEquals(State.WIDER, prove(merged, rule(List.of(A), List.of(X, Y), WEB), rule(List.of(B), List.of(X), WEB))
                .state());
        assertEquals(State.INSIDE, prove(merged, rule(List.of(A), List.of(X, Y), WEB), rule(List.of(B), List.of(X), WEB),
                rule(List.of(B), List.of(Y), WEB)).state());
    }

    /** Unreadable is never proven, and a certain answer beside it still counts. */
    @Test
    void anUnreadableObjectIsCannotTellUnlessAnotherWayIsCertain() {
        var unread = ResolvedObject.UNKNOWN;

        var open = prove(rule(List.of(A, B), List.of(X), WEB), rule(List.of(A), List.of(X), WEB),
                rule(List.of(B), List.of(unread), WEB));
        assertEquals(new MergeProof.Answer(State.CANNOT_TELL, List.of(Part.DESTINATION)), open);

        assertEquals(State.WIDER, prove(rule(List.of(A), List.of(X), WEB, SSH), rule(List.of(A), List.of(X), WEB),
                rule(List.of(B), List.of(unread), WEB)).state());
    }

    @Test
    void theOrderOfTheOldRulesChangesNothing() {
        var first = rule(List.of(A), List.of(X, Y), WEB);
        var second = rule(List.of(B), List.of(X), WEB);
        var merged = rule(List.of(A, B), List.of(X, Y), WEB);

        assertEquals(prove(merged, first, second).state(), prove(merged, second, first).state());
        assertThrows(IllegalArgumentException.class, () -> prove(merged));
    }
}
