package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.CoverageWord;
import com.securityexpert.nexus.ui2.persistence.rouledger.RouLedgerRepository.Dimension;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Cell;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Metadata;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Target;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerRemovedRules.Removal;
import com.securityexpert.nexus.ui2.service.policy.RouLedgerRuleDetailTest.Ledger;

/**
 * Amendment 7.4 "Rule re-created" on the rule detail: a rule whose exact trimmed name equals the name of a removed ledger rule with another key
 * says so ({@code earlierRemovedRuleSameName}: a ledger day and a count), as presentation only. The removed rule's history is never attached, a
 * name-fallback record never counts, and a history that cannot be read gives no hint. Synthetic data only; no code reads the clock.
 */
class RouLedgerRuleDetailSameNameHintTest {
    private static final String SCOPE = "policy-1", NAME = "RULE-SYNTH-SHARED";
    private static final Instant NOW = Instant.parse("2026-12-12T08:00:00Z");
    private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
    private static final LocalDate FIRST = LocalDate.parse("2026-05-01");
    private static final String UID_OLD = "uid-old-1", UID_OLD_2 = "uid-old-2";
    private static final String OWN_KEY = PolicySnapshot.ref("cp", SCOPE, "uid-new");

    private final InMemoryRouLedger removedLedger = new InMemoryRouLedger();
    private final List<Removal> removals = new ArrayList<>();
    private RuntimeException historyFailure;
    private final RouLedgerRemovedRules.History history = (policy, to) -> {
        if (historyFailure != null) throw historyFailure;
        return List.copyOf(removals);
    };

    @BeforeEach void setUp() { removals.clear(); historyFailure = null; }

    private static String keyOf(String uid) { return RouLedgerRuleKeys.key("CP", SCOPE, uid, "rule-id-" + uid, null, null).orElseThrow().key(); }

    private void removed(String uid, String name, String removedOn) {
        removedLedger.recordRule("actor-synth", SCOPE, keyOf(uid), false, LocalDate.parse("2026-01-01"));
        removedLedger.markRuleRemoved("actor-synth", SCOPE, keyOf(uid), LocalDate.parse(removedOn));
        removals.add(new Removal("uuid:" + uid, "rule-id-" + uid, "3", name, null));
    }

    private static Rule rule(String name) {
        return new Rule("r-new", "uid-new", 1, name, true, new Cell(List.of("host-1"), false), new Cell(List.of("host-d"), false),
            new Cell(List.of("svc-1"), false), new Cell(List.of(), false), "Accept", "Log", "", Map.of());
    }

    private static PolicySnapshot snapshot(Rule rule) {
        Map<String, PolicyObject> objects = new LinkedHashMap<>();
        for (String id : List.of("host-1", "host-d")) objects.put(id, new PolicyObject(id, "OBJ-" + id.toUpperCase(), "host", List.of(), List.of(), "RESOLVED"));
        objects.put("svc-1", new PolicyObject("svc-1", "OBJ-SVC-1", "service-tcp", List.of(), List.of(), "RESOLVED"));
        var meta = new Metadata(SCOPE, "src-1", "SRC", "CP", "c-1", "C", "POLICY-ALPHA", "2026-11-01T00:00:00Z", "a",
            List.of(new Target("dev-1", "FW-TANGO-04", "", "IN_SYNC")));
        return new PolicySnapshot(meta, List.of(new Section("s-1", "S", "CP access layer", null, List.of(rule))), objects, List.of());
    }

    private Ledger ownLedger() {
        var ledger = new Ledger();
        ledger.days(OWN_KEY, FIRST, 30, CoverageWord.COVERED);
        ledger.member(OWN_KEY, Dimension.SOURCE, "host-1", FIRST);
        return ledger;
    }

    private Map<String, Object> run(Ledger ledger, String name, boolean hintsWired) {
        var coverage = new RouCoverageService(ledger.port(), id -> Optional.empty(), (id, from, to) -> List.of(), new RouLogSettingTable(), 0.0);
        var removedRules = hintsWired ? new RouLedgerRemovedRules(removedLedger, history, () -> 400) : null;
        return new RouLedgerRuleDetail(ledger.port(), coverage, removedRules, CLOCK).detail(snapshot(rule(name)), "r-new").orElseThrow();
    }

    private Map<String, Object> run(String name) { return run(ownLedger(), name, true); }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> hint(Map<String, Object> body) { return (Map<String, Object>) body.get("earlierRemovedRuleSameName"); }

    @Test void aRemovedRuleWithTheSameTrimmedNameGivesTheRemovalDayAndTheCountAndNoName() {
        removed(UID_OLD, "  " + NAME + " ", "2026-11-03");
        var hint = hint(run(NAME));
        assertEquals(Map.of("removedOn", "2026-11-03", "count", 1), hint);
        assertFalse(hint.toString().contains(NAME), "the hint carries no name");
        assertFalse(hint.toString().contains(keyOf(UID_OLD)), "the hint carries no ledger key");
    }

    @Test void aNameThatDiffersOnlyInCaseOrInnerSpacingGivesNoHint() {
        removed(UID_OLD, NAME.toLowerCase(), "2026-11-03");
        removed(UID_OLD_2, NAME.replace("-", "- "), "2026-11-04");
        assertNull(hint(run(NAME)));
    }

    @Test void aNameFallbackRemovedRecordNeverGivesAHint() {
        removedLedger.recordRule("actor-synth", SCOPE, keyOf(UID_OLD), true, LocalDate.parse("2026-01-01"));
        removedLedger.markRuleRemoved("actor-synth", SCOPE, keyOf(UID_OLD), LocalDate.parse("2026-11-03"));
        removals.add(new Removal("uuid:" + UID_OLD, "rule-id-" + UID_OLD, "3", NAME, null));
        assertNull(hint(run(NAME)));
        // A history revision that only carries a name key (no stable identity) matches no ledger record either.
        removals.clear();
        removals.add(new Removal("name:[\"Shared\",\"Pre rules\",\"" + NAME + "\"]", "r1", "3", NAME, null));
        assertNull(hint(run(NAME)));
    }

    @Test void theRulesOwnKeyBeingTheRemovedOneGivesNoHint() {
        // The rule was removed and added back with the same identity: it is the same rule, not "an earlier rule".
        removed("uid-new", NAME, "2026-11-03");
        assertNull(hint(run(NAME)));
    }

    @Test void twoRemovedRulesWithTheNameGiveCountTwoAndTheLaterDay() {
        removed(UID_OLD, NAME, "2026-11-20");
        removed(UID_OLD_2, NAME, "2026-11-03");
        assertEquals(Map.of("removedOn", "2026-11-20", "count", 2), hint(run(NAME)));
    }

    @Test void aHistoryThatCannotBeReadGivesNoHintAndTheRestOfTheAnswerIsUnchanged() {
        removed(UID_OLD, NAME, "2026-11-03");
        var without = run(ownLedger(), NAME, false);
        historyFailure = new IllegalStateException("history unreadable");
        var failed = run(NAME);
        assertTrue(failed.containsKey("earlierRemovedRuleSameName"));
        assertNull(failed.get("earlierRemovedRuleSameName"));
        assertEquals(without, failed);
    }

    @Test void aRuleWithABlankNameGivesNoHint() {
        removed(UID_OLD, "", "2026-11-03");
        assertNull(hint(run("")));
        assertNull(hint(run("   ")));
    }

    @Test void theHintAttachesNoHistory_everyEntryStateCountAndWindowIsTheSameWithAndWithoutIt() {
        removed(UID_OLD, NAME, "2026-11-03");
        var ledger = ownLedger();
        var with = new LinkedHashMap<>(run(ledger, NAME, true));
        var without = new LinkedHashMap<>(run(ledger, NAME, false));
        assertEquals(Map.of("removedOn", "2026-11-03", "count", 1), with.remove("earlierRemovedRuleSameName"));
        assertTrue(without.containsKey("earlierRemovedRuleSameName"));
        assertNull(without.remove("earlierRemovedRuleSameName"));
        assertEquals(without, with, "states, counts, windows and members are identical");
        assertEquals("NOT_SEEN", ((List<?>) with.get("members")).stream().map(m -> ((Map<?, ?>) m).get("ledgerState")).findFirst().orElseThrow());
    }

    @Test void aRuleDetailWithoutTheReadWiredHasTheKeyAsNull() {
        removed(UID_OLD, NAME, "2026-11-03");
        var body = run(ownLedger(), NAME, false);
        assertTrue(body.containsKey("earlierRemovedRuleSameName"));
        assertNull(body.get("earlierRemovedRuleSameName"));
    }
}
