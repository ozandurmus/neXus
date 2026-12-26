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
