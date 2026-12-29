package com.securityexpert.nexus.ui2.service.change;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeRunRepository;

/** Contract section 5: when a delete needs a reason. */
class RuleChangeDeleteRuleTest {

    private static final Instant COMMIT = Instant.parse("2026-12-01T10:00:00Z");
    private static final Instant INSTALL = COMMIT.plusSeconds(600);

    private static Map<String, Object> row(String state, Instant installedAt) {
        Map<String, Object> row = new HashMap<>();
        row.put("state", state);
        row.put("installed_at", installedAt == null ? null : installedAt.toString());
        return row;
    }

    private static String reason(boolean disableJob, Instant committed, List<Map<String, Object>> rows, Instant now) {
        return RuleChangeRunService.deleteRule(disableJob, Optional.ofNullable(committed), rows, now).reasonCode();
    }

    @Test
    void theFreeDayIsNamedWhileWaitingAndAfterwards() {
        var installed = List.of(row("INSTALLED", INSTALL));
        Instant week = INSTALL.plus(Duration.ofDays(7));
        for (Instant now : List.of(INSTALL.plusSeconds(1), week.plusSeconds(1))) {
            assertEquals(week, RuleChangeRunService.deleteRule(true, Optional.of(COMMIT), installed, now).freeFrom());
        }
        assertEquals(null, RuleChangeRunService.deleteRule(true, Optional.of(COMMIT), List.of(), week).freeFrom());
    }

    @Test
    void anUnclearJobIsComparedBeforeItCanBeSettled() {
        assertEquals(List.of("COMPARE"), decisions(run("RUN", "COMPLETED")));
        assertEquals(List.of(), decisions(run("RUN", "COMPLETED"), run("COMPARE", "REQUESTED")));
        assertEquals(List.of(), decisions(run("COMPARE", "EXECUTING")));
        // A comparison that could not read still frees the job to be settled.
        for (String ended : List.of("COMPLETED", "FAILED", "REJECTED")) {
            assertEquals(List.of("COMPARE", "SETTLE_UNCLEAR"), decisions(run("COMPARE", ended)), ended);
        }
    }

    private static List<String> decisions(RuleChangeRunRepository.EngineRun... runs) {
        return RuleChangeRunService.decisions("UNCLEAR", List.of(), List.of(runs));
    }

    private static RuleChangeRunRepository.EngineRun run(String kind, String state) {
        return new RuleChangeRunRepository.EngineRun("engine-" + kind, kind, COMMIT, state);
    }

    @Test
    void aSettledDisableJobWithUnprovenRulesMayBeComparedAgain() {
        assertEquals(List.of("COMPARE"), settled("DISABLE", "SETTLED", "UNCLEAR", run("COMPARE", "COMPLETED")));
        assertEquals(List.of("COMPARE"), settled("DISABLE", "SETTLED", "WRITTEN"));
        assertEquals(List.of(), settled("DISABLE", "SETTLED", "UNCLEAR", run("COMPARE", "EXECUTING")));
        // Proven or never sent: nothing a read could still prove.
        assertEquals(List.of(), settled("DISABLE", "SETTLED", "PROVEN"));
        assertEquals(List.of(), settled("DISABLE", "SETTLED", "SKIPPED"));
        assertEquals(List.of(), settled("DISABLE", "TAKEN_BACK", "UNCLEAR"));
        assertEquals(List.of(), settled("DELETE", "SETTLED", "UNCLEAR"));
    }

    @Test
    void aRefusedCommitOffersTheCommitOfEverythingBesideCommitAgainAndTakeBack() {
        assertEquals(List.of("COMMIT_ALL", "COMMIT_AGAIN", "TAKE_BACK"), waiting("FULL_COMMIT_NEEDED", "STOPPED"));
        assertEquals(List.of("COMMIT_ALL", "COMMIT_AGAIN", "TAKE_BACK"), waiting("FULL_COMMIT_REFUSED", "STOPPED"));
        assertEquals(List.of("COMMIT_AGAIN", "TAKE_BACK"), waiting("COMMIT_FAILED", "STOPPED"));
        // Nothing is left to commit.
        assertEquals(List.of("CONTINUE"), waiting("FULL_COMMIT_NEEDED", "DONE"));
    }

    private static List<String> waiting(String reason, String batchState) {
        var job = new RuleChangeRunRepository.RunJob("job", "DISABLE", "WAITING_FOR_PERSON", 1, "d", 1, 1, "",
                "GO_ON", 30, 5, null, 1, "manager", null, false, reason);
        return RuleChangeRunService.decisions(job, List.of(rule(1, "WRITTEN")),
                List.of(new RuleChangeRunRepository.Batch(1, "DG-TANGO", batchState, 2)), List.of());
    }

    private static List<String> settled(String action, String reason, String ruleState,
            RuleChangeRunRepository.EngineRun... runs) {
        var job = new RuleChangeRunRepository.RunJob("job", action, "STOPPED", 1, "d", 1, 1, "", "GO_ON", 30, 5,
                null, 1, "manager", null, false, reason);
        return RuleChangeRunService.decisions(job, List.of(rule(1, ruleState)), List.of(), List.of(runs));
    }

    private static RuleChangeRunRepository.RunRule rule(int batch, String state) {
        return new RuleChangeRunRepository.RunRule(batch, 1, 1, "uid", "rule", "access", "layer", "manager", "d1",
                "CP", "d", state, null, null);
    }

    private static RuleChangeRunRepository.Request commit(int batch, String outcome) {
        return new RuleChangeRunRepository.Request(batch, "job", batch, "", "COMMIT", false, 0, "sha", outcome, "",
                COMMIT);
    }

    @Test
    void anEarlierBatchesCommitNeverStandsInForRulesProvenByAReadAlone() {
        var last = Optional.of(COMMIT);
        var both = List.of(rule(1, "PROVEN"), rule(2, "PROVEN"));
        assertEquals(last, RuleChangeRunService.committedAt(last,
                List.of(commit(1, "ACCEPTED"), commit(2, "ACCEPTED")), both));
        assertEquals(Optional.empty(), RuleChangeRunService.committedAt(last,
                List.of(commit(1, "ACCEPTED"), commit(2, "UNCLEAR")), both));
        assertEquals(last, RuleChangeRunService.committedAt(last, List.of(commit(1, "ACCEPTED")),
                List.of(rule(1, "PROVEN"), rule(2, "UNCLEAR"))));
    }

    @Test
    void theSevenDayTable() {
        var installed = List.of(row("INSTALLED", INSTALL));
        Instant week = INSTALL.plus(Duration.ofDays(7));
        assertEquals("NO_DISABLE_JOB", reason(false, null, List.of(), week));
        assertEquals("WITHIN_7_DAYS", reason(true, COMMIT, installed, INSTALL.plusSeconds(1)));
        assertEquals("WITHIN_7_DAYS", reason(true, COMMIT, installed, week.minusSeconds(1)));
        assertEquals(null, reason(true, COMMIT, installed, week));
        assertEquals("NOT_PROVEN_ON_FIREWALL", reason(true, null, installed, week));
        assertEquals("NOT_PROVEN_ON_FIREWALL", reason(true, COMMIT, List.of(), week));
        assertEquals("NOT_PROVEN_ON_FIREWALL", reason(true, COMMIT, List.of(row("OUT_OF_DATE", INSTALL)), week));
        assertEquals("NOT_PROVEN_ON_FIREWALL", reason(true, COMMIT, List.of(row("UNKNOWN", null)), week));
        // Installed before our commit does not carry the disable.
        assertEquals("NOT_PROVEN_ON_FIREWALL",
                reason(true, COMMIT, List.of(row("INSTALLED", COMMIT.minusSeconds(1))), week));
        // Every firewall of the policy, and the seven days count from the last of them.
        var two = List.of(row("INSTALLED", INSTALL), row("INSTALLED", INSTALL.plus(Duration.ofDays(2))));
        assertEquals("WITHIN_7_DAYS", reason(true, COMMIT, two, week));
        assertEquals("NOT_PROVEN_ON_FIREWALL",
                reason(true, COMMIT, List.of(row("INSTALLED", INSTALL), row("NOT_INSTALLED", null)), week));
    }
}
