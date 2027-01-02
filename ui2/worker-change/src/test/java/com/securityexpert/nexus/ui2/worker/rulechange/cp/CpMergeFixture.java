package com.securityexpert.nexus.ui2.worker.rulechange.cp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;

import org.junit.jupiter.api.AfterEach;

import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLines;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;
import com.securityexpert.nexus.ui2.policy.RuleChangeDigest;
import com.securityexpert.nexus.ui2.testsupport.TestTimeouts;
import com.securityexpert.nexus.ui2.testsupport.rulechange.CheckPointSimulator;
import com.securityexpert.nexus.ui2.testsupport.rulechange.CpBehaviour;
import com.securityexpert.nexus.ui2.testsupport.rulechange.RuleChangeRequestKind;
import com.securityexpert.nexus.ui2.testsupport.rulechange.SimulatedManager;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.Action;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.ApprovedBatch;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.ApprovedJob;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.Settings;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.TakeBackOrder;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.WriteItem;
import com.securityexpert.nexus.ui2.worker.rulechange.run.ApprovedJobs.WriteOrder;

/**
 * Two rules that differ in their source, for the tests of a merge and of its take back. Between them stand an accept rule and
 * a drop rule for another source. The destination of the second one is another object with the same network, so a changed
 * object can make the rules differ. Only the gate rows of a merge and its take back exist.
 */
abstract class CpMergeFixture extends CpWriteFixture {

    static final String MERGED = "merged-1";
    static final String TEXT = "Disabled by Overwatch job Merge rules " + NUMBER;
    static final String OLD_NOTE = "opened for juliet";
    static final List<String> BEFORE = List.of("rule-above", "rule-wide", "rule-below", "merge-a", "between-accept",
            "between-drop", "merge-b", "rule-last");

    /** What a merge and its take back may send; {@code show-objects}, a new object and a comment alone are not in it. */
    static final Set<RuleChangeRequestKind> LISTED = EnumSet.of(RuleChangeRequestKind.CP_LOGIN,
            RuleChangeRequestKind.CP_LOGOUT, RuleChangeRequestKind.CP_SHOW_RULE, RuleChangeRequestKind.CP_SHOW_RULEBASE,
            RuleChangeRequestKind.CP_SHOW_PACKAGE, RuleChangeRequestKind.CP_SHOW_TASK,
            RuleChangeRequestKind.CP_SHOW_OBJECT, RuleChangeRequestKind.CP_SHOW_SESSIONS, RuleChangeRequestKind.CP_ADD,
            RuleChangeRequestKind.CP_DISABLE, RuleChangeRequestKind.CP_ENABLE, RuleChangeRequestKind.CP_DELETE,
            RuleChangeRequestKind.CP_PUBLISH, RuleChangeRequestKind.CP_DISCARD);

    String first;
    String second;
    String between;
    String drop;
    String hostA;
    String hostB;
    String hostDrop;
    String twinNet;

    @Override
    void world(CpBehaviour behaviour) {
        super.world(behaviour);
        hostA = manager.host("host-tango-a", "192.0.2.11");
        hostB = manager.host("host-tango-b", "192.0.2.12");
        hostDrop = manager.host("host-tango-drop", "192.0.2.200");
        twinNet = manager.network("net-juliet-twin", "198.51.100.0", 24);
        first = manager.rule(layer, "Servers", "merge-a");
        between = manager.rule(layer, "Servers", "between-accept");
        drop = manager.rule(layer, "Servers", "between-drop");
        second = manager.rule(layer, "Servers", "merge-b");
        manager.rule(layer, "Servers", "rule-last");
        cells(first, hostA, destinationNet);
        cells(second, hostB, twinNet);
        manager.comment(layer, second, OLD_NOTE);
        manager.action(layer, drop, "Drop");
        manager.references(layer, drop, "source", hostDrop);
        manager.references(layer, drop, "destination", destinationNet);
        List<String> approved = Stream.concat(RuleChangeRequestLines.merge().stream(),
                RuleChangeRequestLines.mergeTakeBack().stream()).toList();
        Stream.of(RuleChangeRequestLine.values()).filter(line -> !approved.contains(line.gateId()))
                .forEach(missingRows::add);
        // What the rehearsal of this order shows (CpMergeRunTest proves that it does).
        for (String fact : List.of("T6 DISABLED_BESIDE_NEW_RULE", "T6 OLD_RULES_ONLY_DISABLED")) {
            records.rehearsalFacts.put(fact, "YES");
        }
        records.rehearsed.add(MANAGER);
    }

    @AfterEach
    void onlyListedRequests() {
        assertTrue(LISTED.containsAll(manager.kinds()), () -> manager.kinds().toString());
    }

    private void cells(String rule, String source, String destination) {
        manager.references(layer, rule, "source", source);
        manager.references(layer, rule, "destination", destination);
        manager.references(layer, rule, "service", https);
    }

    /** The approval as the service makes it from what stands on the manager now. */
    ApprovedJob merge(String jobId, boolean rehearsal) {
        return merge(jobId, rehearsal, List.of("same:host-tango-a", "same:host-tango-b"), Duration.ofSeconds(60));
    }

    ApprovedJob merge(String jobId, boolean rehearsal, List<String> source, Duration commitWait) {
        CpRuleChangeClient client = client(gates(Set.of()), () -> true);
        CpSession session = client.login(ACCOUNT, PASSWORD.toCharArray(), "approval", "approval", true)
                .accepted().orElseThrow();
        List<RuleChangeDigest.OldRule> old = new ArrayList<>();
        for (String uid : List.of(first, second)) {
            CpRule now = client.showAccessRule(session, layer, uid).accepted().orElseThrow();
            old.add(new RuleChangeDigest.OldRule(uid, now.name(), now.comparisonDigest().orElseThrow(),
                    now.comments().isEmpty() ? TEXT : now.comments() + " " + TEXT));
        }
        client.logout(session);
        List<WriteItem> items = List.of(new WriteItem(1, "RULE", MERGED), new WriteItem(2, "OLD_RULE", "merge-a"),
                new WriteItem(3, "OLD_RULE", "merge-b"));
        RuleChangeDigest.Write order = new RuleChangeDigest.Write(MANAGER, DOMAIN, NUMBER, first,
                old.get(0).contentDigest(),
                List.of(new RuleChangeDigest.NewRule(MERGED, first, NUMBER, source, List.of("same:net-juliet"),
                        List.of("same:svc-https"), "Accept", List.of(), List.of())),
                List.of(), TEXT, null, List.of(), 3, List.of(),
                new RuleChangeDigest.Merge("source", old, List.of(between, drop)));
        return new ApprovedJob(jobId, Action.WRITE, RuleChangeVendor.CHECK_POINT, MANAGER, "credential-1",
                new Settings(Optional.empty(), false, TestTimeouts.scaled(commitWait), 5), Optional.empty(),
                List.of(new ApprovedBatch(1, DOMAIN, List.of())), Optional.of(new WriteOrder(rehearsal, layer, "Standard",
                        "merge-a", lines(RuleChangeRequestLines.merge()), order, items)));
    }

    /** The take back as the service makes it from the records of the merge. */
    ApprovedJob takeBack(String jobId, ApprovedJob source) {
        RuleChangeDigest.Write merge = source.write().orElseThrow().order();
        RuleChangeDigest.TakeBack order = new RuleChangeDigest.TakeBack(MANAGER, DOMAIN, source.jobId(), "0".repeat(64),
                first, null, List.of(new RuleChangeDigest.CreatedRule(records.item(source.jobId(), 1).managerUid(), MERGED)),
                merge.merge());
        return new ApprovedJob(jobId, Action.TAKE_BACK, RuleChangeVendor.CHECK_POINT, MANAGER, "credential-1",
                new Settings(Optional.empty(), false, TestTimeouts.scaled(Duration.ofSeconds(60)), 5),
                Optional.of(source.jobId()), List.of(new ApprovedBatch(1, DOMAIN, List.of())), Optional.empty(),
                Optional.of(new TakeBackOrder(layer, "merge-a", lines(RuleChangeRequestLines.mergeTakeBack()), order,
                        source.write().orElseThrow().items())));
    }

    private static List<RuleChangeRequestLine> lines(List<String> gateIds) {
        return Stream.of(RuleChangeRequestLine.values()).filter(line -> gateIds.contains(line.gateId())).toList();
    }

    List<RuleChangeRequestKind> changes() {
        return changing().stream().map(SimulatedManager.Request::kind).toList();
    }

    /** No rule of ours is published or left in a session, and both old rules are as they were and free. */
    void asItWas() {
        assertEquals(BEFORE, names());
        assertEquals(BEFORE.size(), manager.candidate(layer).size());
        oldRulesEnabled();
    }

    void oldRulesEnabled() {
        for (String name : List.of("merge-a", "merge-b")) {
            CheckPointSimulator.Rule rule = running(name);
            assertTrue(rule.enabled(), name);
            assertEquals("merge-a".equals(name) ? "" : OLD_NOTE, rule.comments());
        }
        assertFalse(manager.locked(first));
        assertFalse(manager.locked(second));
    }

    /** The merge stands published and no session holds a lock on its rules. */
    void merged() {
        mergePublished();
        assertFalse(manager.locked(first));
        assertFalse(manager.locked(second));
    }

    /** The merged rule above the first old rule, both old rules disabled with their new comments. */
    void mergePublished() {
        List<String> expected = new ArrayList<>(BEFORE);
        expected.add(expected.indexOf("merge-a"), MERGED);
        assertEquals(expected, names());
        CheckPointSimulator.Rule rule = running(MERGED);
        assertTrue(rule.enabled());
        assertEquals(NUMBER, rule.comments());
        assertEquals(Set.of(hostA, hostB), Set.copyOf(rule.source()));
        assertEquals(List.of(destinationNet), rule.destination());
        assertEquals(List.of(https), rule.service());
        assertFalse(running("merge-a").enabled());
        assertFalse(running("merge-b").enabled());
        assertEquals(TEXT, running("merge-a").comments());
        assertEquals(OLD_NOTE + " " + TEXT, running("merge-b").comments());
    }

    boolean told(String words) {
        return said.stream().anyMatch(line -> line.contains(words));
    }
}
