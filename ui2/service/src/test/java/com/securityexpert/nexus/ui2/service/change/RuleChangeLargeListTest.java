package com.securityexpert.nexus.ui2.service.change;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTimeout;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.IntStream;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleIndexRepository;
import com.securityexpert.nexus.ui2.persistence.policy.RuleChangeJobRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeRunRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeSettingsRepository;
import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLock;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.testsupport.TestTimeouts;

/**
 * PO 2026-12-28: a large list is warned about on the screen and never refused. The check of a list against the stored
 * policy and the approval preview at 2,000, 2,001, 20,000 and (the technical ceiling) 50,000 made-up rules.
 */
class RuleChangeLargeListTest {

    private static final String GROUP = "DG-TANGO-01";
    private static final String AT = "2026-12-26T06:00:00Z";

    @ParameterizedTest
    @ValueSource(ints = { 2_000, 2_001, 20_000, RuleListResolver.MAX_LINES })
    void aJobTakesEveryRuleOfALargeList(int size) throws Exception {
        List<PolicyRuleIndexRepository.Rule> indexed = IntStream.rangeClosed(1, size).mapToObj(n ->
                new PolicyRuleIndexRepository.Rule("p1", n - 1, uid(n), "rule-" + n, n, true, "allow", "Pre rules", GROUP))
                .toList();
        var index = mock(PolicyRuleIndexRepository.class);
        when(index.search(any(), any(), any())).thenReturn(new PolicyRuleIndexRepository.Found(List.of(
                new PolicyRuleIndexRepository.Policy("p1", "PAN", "mgr", "MGR-TANGO-01", GROUP, GROUP, GROUP, true, size, AT)),
                indexed));
        var jobs = mock(RuleChangeJobRepository.class);
        var names = new TopologyNamePseudonymizer(new byte[32]);
        PolicySnapshot snapshot = snapshot(size);
        var service = new RuleChangeJobService(jobs, index, () -> Map.of("p1", "DELIVERED"), id -> Optional.of(snapshot),
                names);
        var stored = ArgumentCaptor.forClass(RuleChangeJobRepository.Stored.class);
        when(jobs.find(anyString())).thenAnswer(call -> Optional.of(stored.getValue()));
        org.mockito.Mockito.doNothing().when(jobs).create(stored.capture(), eq("person"));
        List<String> lines = IntStream.rangeClosed(1, size).mapToObj(RuleChangeLargeListTest::uid).toList();

        // Generous: it guards against a search of the whole policy for every line, which took minutes.
        var job = assertTimeout(TestTimeouts.scaled(Duration.ofSeconds(60)), () -> service.create(
                new RuleChangeJobApi.JobRequest("synthetic-large", "DISABLE", lines, null, null, null), "person"));

        assertEquals("CHECKED", job.state());
        assertEquals(size, job.lineCount());
        assertEquals(size, job.selectedRules(), "every rule is selected: nothing is cut off");
        assertEquals(size, job.items().size());
        assertEquals(size, job.parts().get(0).selectedRules());
        // What the browser holds: under 1 kB a line with one object per cell, so under 50 MB at the ceiling.
        int bytes = new ObjectMapper().writeValueAsBytes(job).length;
        assertTrue(bytes < size * 1_000, bytes + " bytes");

        var runs = mock(RuleChangeRunRepository.class);
        var settings = mock(RuleChangeSettingsRepository.class);
        var record = stored.getValue().job();
        when(runs.job(record.jobId())).thenReturn(Optional.of(new RuleChangeRunRepository.RunJob(record.jobId(), "DISABLE",
                "CHECKED", 1, record.digest(), 10, 500, "", "GO_ON", 30, 5, null, size, null, null, false, null)));
        when(runs.plan(any())).thenReturn(stored.getValue().items().stream().map(i -> new RuleChangeRunRepository.RunRule(
                1, i.lineNo(), i.lineNo(), i.uid(), i.name(), "pre", GROUP, "mgr", GROUP, "PAN", i.contentDigest(), null,
                null, null)).toList());
        when(settings.targetAllowed("mgr", GROUP)).thenReturn(true);
        var run = new RuleChangeRunService(service, jobs, runs, settings, null, packages -> List.of(), names,
                new JobWindowPolicy(Clock.fixed(Instant.parse("2026-12-27T06:00:00Z"), ZoneOffset.UTC), 360),
                new RuleChangeLock(true));

        var preview = run.preview(record.jobId(), null);

        assertEquals(size, preview.ruleCount());
        verify(settings, times(1)).targetAllowed("mgr", GROUP);
    }

    private static String uid(int n) {
        return String.format("aaaaaaaa-0000-4000-8000-%012d", n);
    }

    private static PolicySnapshot snapshot(int size) {
        var cell = new PolicySnapshot.Cell(List.of("any"), false);
        List<PolicySnapshot.Rule> rules = new ArrayList<>(size);
        for (int n = 1; n <= size; n++) {
            rules.add(new PolicySnapshot.Rule("r" + n, uid(n), n, "rule-" + n, true, cell, cell, cell, cell, "allow",
                    "Log at end", "", Map.of(), null));
        }
        return new PolicySnapshot(new PolicySnapshot.Metadata("p1", "mgr", "MGR-TANGO-01", "PAN", GROUP, GROUP, GROUP, AT,
                null, List.of()), List.of(new PolicySnapshot.Section("s1", "Pre rules", GROUP, null, rules)),
                Map.of("any", new PolicySnapshot.PolicyObject("any", "ANY", "any", List.of(), List.of(), "RESOLVED")),
                List.of());
    }
}
