package com.securityexpert.nexus.ui2.service.change;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleIndexRepository.Found;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleIndexRepository.Policy;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleIndexRepository.Rule;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.testsupport.TestTimeouts;

/** RULE_CHANGE_JOBS_DESIGN_2026_12_26.md section 3: what a pasted list of rule UIDs or names answers. */
class RuleListResolverTest {

    private static final String AT = "2026-12-26T06:00:00Z";
    private static final String UID_A = "aaaaaaaa-0000-4000-8000-000000000001";
    private static final String UID_B = "aaaaaaaa-0000-4000-8000-000000000002";

    private final List<Policy> policies = new ArrayList<>();
    private final List<Rule> rules = new ArrayList<>();

    private void cp(String id, String name) {
        policies.add(new Policy(id, "CP", "mgr-cp", "manager-cp", "domain-1", "domain-one", name, true, 0, AT));
    }

    private void pan(String id, String group) {
        policies.add(new Policy(id, "PAN", "mgr-pan", "manager-pan", group, group, group, true, 0, AT));
    }

    private void cpRule(String policy, int number, String uid, String name) {
        rules.add(new Rule(policy, rules.size(), uid, name, number, true, "Accept", "Network", "CP access layer"));
    }

    private void panRule(String policy, String owner, int number, String uid, String name) {
        rules.add(new Rule(policy, rules.size(), uid, name, number, true, "allow", "Pre rules", owner));
    }

    private RuleListResolver.Answer resolve(String chosen, String... lines) {
        return RuleListResolver.resolve(RuleListResolver.parse(List.of(lines)), chosen, new Found(policies, rules), Map.of());
    }

    @Test
    void aUidInOnePolicyIsFoundAndDecidesByItself() {
        cp("p1", "standard");
        cp("p2", "branch");
        cpRule("p1", 3, UID_A, "allow-web");
        cpRule("p2", 1, UID_B, "allow-web");

        var answer = resolve(null, UID_A);

        var line = answer.lines().get(0);
        assertEquals(RuleListResolver.Kind.UID, line.kind());
        assertEquals(RuleListResolver.Result.FOUND, line.result());
        assertEquals("p1", line.matches().get(0).policies().get(0).policyId());
        assertEquals(3, line.matches().get(0).policies().get(0).number());
        assertEquals("ACCESS", line.matches().get(0).rulebase());
        assertEquals("p1", answer.proposed());
        assertEquals(RuleListResolver.Result.NOT_FOUND, resolve(null, "aaaaaaaa-0000-4000-8000-00000000ffff").lines().get(0).result());
        // Exact match only.
        assertEquals(RuleListResolver.Result.NOT_FOUND, resolve(null, "Allow-Web").lines().get(0).result());
        assertEquals(RuleListResolver.Result.NOT_FOUND, resolve(null, "allow").lines().get(0).result());
    }

    @Test
    void aNameInFiveGroupsProposesTheOnlyGroupThatHoldsTheWholeList() {
        for (int i = 1; i <= 5; i++) {
            pan("g" + i, "group-" + i);
            panRule("g" + i, "group-" + i, 1, "uid-web-" + i, "allow-web");
        }
        panRule("g3", "group-3", 2, "uid-db-3", "allow-db");

        var answer = resolve(null, "allow-web", "allow-db");

        assertEquals(RuleListResolver.Result.FOUND_IN_SEVERAL, answer.lines().get(0).result());
        assertEquals(5, answer.lines().get(0).matches().size());
        assertEquals(RuleListResolver.Result.FOUND, answer.lines().get(1).result());
        assertEquals(5, answer.candidates().size());
        assertEquals("g3", answer.candidates().get(0).candidateId());
        assertEquals(2, answer.candidates().get(0).lineCount());
        assertEquals("g3", answer.proposed());

        var chosen = resolve("g3", "allow-web", "allow-db");
        assertEquals(RuleListResolver.Result.FOUND, chosen.lines().get(0).result(), "narrowed to the chosen policy");
        assertEquals(5, chosen.candidates().size(), "the candidates do not depend on the choice");
    }

    @Test
    void noPolicyIsProposedWhenNoGroupHoldsEveryName() {
        pan("g1", "group-1");
        pan("g2", "group-2");
        panRule("g1", "group-1", 1, "uid-1", "allow-web");
        panRule("g2", "group-2", 1, "uid-2", "allow-db");

        var answer = resolve(null, "allow-web", "allow-db", "not-there");

        assertNull(answer.proposed());
        assertEquals(List.of(1, 1), answer.candidates().stream().map(RuleListResolver.Candidate::lineCount).toList());
        assertEquals(RuleListResolver.Result.NOT_FOUND, answer.lines().get(2).result());
    }

    @Test
    void anInheritedRuleIsOneRuleOwnedByTheParentGroup() {
        pan("parent", "group-parent");
        pan("child-1", "group-child-1");
        pan("child-2", "group-child-2");
        panRule("child-1", "group-parent", 9, UID_A, "allow-dns");
        panRule("child-2", "group-parent", 12, UID_A, "allow-dns");
        panRule("parent", "group-parent", 4, UID_A, "allow-dns");

        var answer = resolve(null, "allow-dns");

        assertEquals(RuleListResolver.Result.FOUND, answer.lines().get(0).result());
        var match = answer.lines().get(0).matches().get(0);
        assertEquals("group-parent", match.container());
        assertEquals("parent", match.policies().get(0).policyId());
        assertEquals(4, match.policies().get(0).number(), "numbered as the owner shows it");
        assertEquals("parent", answer.proposed());

        // Without the owner's stored policy the rule is still one rule; its number is unknown.
        policies.removeIf(p -> p.policyId().equals("parent"));
        rules.removeIf(r -> r.policyId().equals("parent"));
        var orphan = resolve(null, "allow-dns").lines().get(0);
        assertEquals(RuleListResolver.Result.FOUND, orphan.result());
        assertNull(orphan.matches().get(0).policies().get(0).policyId());
        assertNull(orphan.matches().get(0).policies().get(0).number());
    }

    @Test
    void aSharedLayerRuleListsEveryPackageThatHoldsIt() {
        cp("a", "package-a");
        cp("b", "package-b");
        cpRule("a", 2, UID_A, "allow-ntp");
        cpRule("b", 7, UID_A, "allow-ntp");
        cpRule("a", 3, UID_B, "allow-mail");

        var shared = resolve(null, "allow-ntp");
        assertEquals(RuleListResolver.Result.FOUND, shared.lines().get(0).result());
        assertEquals(List.of("a", "b"), shared.lines().get(0).matches().get(0).policies().stream()
                .map(RuleListResolver.Place::policyId).toList());
        assertNull(shared.proposed(), "two packages hold it");

        assertEquals("a", resolve(null, "allow-ntp", "allow-mail").proposed());
    }

    @Test
    void aLineOfDigitsIsANameAndHashDigitsIsARuleNumber() {
        cp("p1", "standard");
        cpRule("p1", 1, UID_A, "12");
        cpRule("p1", 12, UID_B, "allow-web");

        var without = resolve(null, "12", "#12");
        assertEquals(RuleListResolver.Kind.NAME, without.lines().get(0).kind());
        assertEquals(UID_A, without.lines().get(0).matches().get(0).uid());
        assertEquals(RuleListResolver.Result.NUMBER_NEEDS_POLICY, without.lines().get(1).result());
        assertTrue(without.lines().get(1).matches().isEmpty());

        var chosen = resolve("p1", "12", "#12", "#99");
        assertEquals(UID_A, chosen.lines().get(0).matches().get(0).uid());
        assertEquals(RuleListResolver.Kind.NUMBER, chosen.lines().get(1).kind());
        assertEquals(UID_B, chosen.lines().get(1).matches().get(0).uid());
        assertEquals(RuleListResolver.Result.NOT_FOUND, chosen.lines().get(2).result());
    }

    @Test
    void duplicateLinesAreSaidAndCountedOnce() {
        cp("p1", "standard");
        cpRule("p1", 1, UID_A, "allow-web");

        var answer = resolve(null, "allow-web", "  allow-web ", "", "allow-web");

        assertEquals(List.of(1, 2, 4), answer.lines().stream().map(RuleListResolver.LineAnswer::line).toList());
        assertEquals(RuleListResolver.Result.DUPLICATE_LINE, answer.lines().get(1).result());
        assertEquals(1, answer.lines().get(2).duplicateOf());
        assertEquals(1, answer.candidates().get(0).lineCount());
    }

    @Test
    void aListThatCannotBeReadIsRefused() {
        assertEquals("LINES_REQUIRED", refusal(() -> RuleListResolver.parse(List.of("", "  "))));
        assertEquals("LINES_REQUIRED", refusal(() -> RuleListResolver.parse(null)));
        List<String> many = new ArrayList<>();
        for (int i = 0; i <= RuleListResolver.MAX_LINES; i++) many.add("rule-" + i);
        assertEquals("TOO_MANY_LINES", refusal(() -> RuleListResolver.parse(many)));
        assertEquals(RuleListResolver.MAX_LINES, RuleListResolver.parse(many.subList(1, many.size())).size());
        cp("p1", "standard");
        assertEquals("UNKNOWN_CANDIDATE", refusal(() -> resolve("not-a-policy", "allow-web")));
    }

    @Test
    void twoThousandTwoThousandAndOneAndTwentyThousandLinesAreAllResolved() {
        cp("p1", "standard");
        for (int i = 1; i <= 20_000; i++) cpRule("p1", i, "uid-" + i, "rule-" + i);
        Runtime runtime = Runtime.getRuntime();
        for (int size : new int[] { 2_000, 2_001, 20_000 }) {
            String[] lines = java.util.stream.IntStream.rangeClosed(1, size).mapToObj(i -> "rule-" + i)
                    .toArray(String[]::new);
            System.gc();
            long before = runtime.totalMemory() - runtime.freeMemory();
            long started = System.nanoTime();
            var answer = resolve(null, lines);
            long millis = (System.nanoTime() - started) / 1_000_000;
            System.gc();
            long mebibytes = (runtime.totalMemory() - runtime.freeMemory() - before) >> 20;
            assertEquals(size, answer.lines().size());
            assertTrue(answer.lines().stream().allMatch(line -> line.result() == RuleListResolver.Result.FOUND));
            assertEquals("p1", answer.proposed());
            assertTrue(mebibytes < 256, mebibytes + " MiB held by the answer");
            assertTrue(millis < TestTimeouts.scaledSeconds(5).toMillis(), millis + " ms");
        }
    }

    private static String refusal(org.junit.jupiter.api.function.Executable call) {
        return assertThrows(RuleListResolver.Refusal.class, call).code();
    }

    @Test
    void theMaskedAnswerCarriesNoRealName() {
        policies.add(new Policy("p1", "CP", "mgr-cp", "zzmanager-real", "domain-1", "zzdomain-real", "zzpackage-real", false,
                1, AT));
        rules.add(new Rule("p1", 0, UID_A, "zzrule-real", 1, true, "zzaction-real", "zzsection-real", "CP access layer"));
        var answer = resolve(null, "zzrule-real", UID_A, "zzunknown-typed", "zzrule-real");

        String masked = new RuleListView(new TopologyNamePseudonymizer(new byte[32]), null).render(answer).toString();
        String plain = new RuleListView(null, null).render(answer).toString();

        assertTrue(plain.contains("zzrule-real") && plain.contains("zzunknown-typed"), plain);
        assertFalse(masked.toLowerCase(java.util.Locale.ROOT).contains("zz"), masked);
        assertTrue(masked.contains(UID_A), "a UID is not a name");
        assertTrue(masked.contains(RuleListView.WITHHELD), "an unknown action word is withheld");
    }
}
