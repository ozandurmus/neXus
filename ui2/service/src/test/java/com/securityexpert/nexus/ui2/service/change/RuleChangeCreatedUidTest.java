package com.securityexpert.nexus.ui2.service.change;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.stream.IntStream;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.policy.RuleChangeJobRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeRunRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeSettingsRepository;
import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLock;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/** The run view of a create job hands on the UIDs the manager gave the rules; made-up UIDs only. */
class RuleChangeCreatedUidTest {

    private static final String JOB = "00000000-0000-4000-a000-000000000001";

    private final RuleChangeRunRepository runs = mock(RuleChangeRunRepository.class);

    @Test
    void aCreateJobShowsTheNewUidOfTheLastAcceptedAnswer() {
        when(runs.requests(JOB)).thenReturn(List.of(
                row(1, 1, "RULE_CREATE", "ACCEPTED", newUid(9)),
                row(2, 1, "RULE_CREATE", "ACCEPTED", newUid(1)),
                row(3, 1, "RULE_CREATE", "REFUSED", newUid(8)),
                row(4, 2, "RULE_CREATE", "REFUSED", "REFUSED_BY_MANAGER"),
                row(5, 3, "RULE_CREATE", "ACCEPTED", " "),
                row(6, 4, "COMMIT", "ACCEPTED", newUid(7))));

        for (boolean masked : new boolean[] { false, true }) {
            var rules = view("CREATE", 4, masked);

            assertEquals(Arrays.asList(newUid(1), null, null, null),
                    rules.stream().map(RuleChangeJobApi.RuleStateView::createdUid).toList());
            assertEquals(oldUid(1), rules.get(0).uid(), "the old UID stays");
        }
    }

    @Test
    void anotherActionHasNoNewUidAndReadsNoLedger() {
        var rules = view("DISABLE", 1, false);

        assertNull(rules.get(0).createdUid());
        verify(runs, never()).requests(JOB);
    }

    private List<RuleChangeJobApi.RuleStateView> view(String action, int size, boolean masked) {
        when(runs.job(JOB)).thenReturn(Optional.of(new RuleChangeRunRepository.RunJob(JOB, action, "RUNNING", 1,
                "d1", 10, 500, "", "GO_ON", 30, 5, null, size, null, null, false, null)));
        when(runs.rules(JOB)).thenReturn(IntStream.rangeClosed(1, size).mapToObj(n ->
                new RuleChangeRunRepository.RunRule(1, n, n, oldUid(n), "rule-" + n, "access", "Network", "mgr",
                        "DOM-TANGO-01", "CHECK_POINT", "digest", "PROVEN", null, null)).toList());
        var records = mock(RuleChangeJobRepository.class);
        var service = new RuleChangeRunService(mock(RuleChangeJobService.class), records, runs,
                mock(RuleChangeSettingsRepository.class), null, packages -> List.of(),
                new TopologyNamePseudonymizer(new byte[32]),
                new JobWindowPolicy(Clock.fixed(Instant.parse("2026-12-27T06:00:00Z"), ZoneOffset.UTC), 360),
                new RuleChangeLock(true));
        return service.run(JOB, masked).rules();
    }

    private static RuleChangeRunRepository.Request row(long id, int rule, String step, String outcome, String detail) {
        return new RuleChangeRunRepository.Request(id, JOB, 1, oldUid(rule), step, false, 1, "sha", outcome, detail,
                null);
    }

    private static String oldUid(int n) {
        return String.format("00000000-0000-4000-8000-%012d", n);
    }

    private static String newUid(int n) {
        return String.format("00000000-0000-4000-9000-%012d", n);
    }
}
