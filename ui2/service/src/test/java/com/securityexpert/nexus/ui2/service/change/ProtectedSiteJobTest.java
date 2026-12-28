package com.securityexpert.nexus.ui2.service.change;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleIndexRepository;
import com.securityexpert.nexus.ui2.persistence.policy.RuleChangeJobRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.ProtectedSiteSettingsRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/** The protected site warning in the check of a job, and leaving such rules out. Made-up names and addresses only. */
class ProtectedSiteJobTest {

    private static final String GROUP = "DG-TANGO-01";
    private static final String AT = "2026-12-26T06:00:00Z";
    private static final String WARNING = "PROTECTED_SITE_NETWORK";

    private final AtomicReference<RuleChangeJobRepository.Stored> kept = new AtomicReference<>();
    private Optional<ProtectedSiteSettingsRepository.Stored> settings = Optional.of(
            new ProtectedSiteSettingsRepository.Stored(List.of(), 1, "standby", "person", null));
    private List<IpamNetworkRepository.Network> siteRows =
            List.of(ProtectedSitesTest.network("192.0.2.0/24", "Site-B", false, false));
    private boolean unreadable;

    @Test
    void aProtectedRuleStartsUnticked() {
        var job = create(service(), "DISABLE", uid(1), uid(2), uid(1));

        var protectedRule = job.items().get(0);
        assertEquals(List.of(WARNING), protectedRule.warnings());
        assertEquals("NEEDS_A_LOOK", protectedRule.result());
        assertTrue(!protectedRule.selected(), "approving without action never changes it");
        assertEquals(List.of(new RuleChangeJobApi.ProtectedSiteView("DESTINATION", "standby-host", "192.0.2.0/24",
                "Site-B")), protectedRule.protectedSites());
        assertEquals(List.of(), job.items().get(1).warnings(), "any does not count");
        assertEquals(Integer.valueOf(1), job.warnings().get(WARNING));
        assertEquals(1, job.selectedRules());
    }

    @Test
    void thePersonMayTickProtectedRulesOnPurpose() {
        var service = service();
        var job = create(service, "DISABLE", uid(1), uid(2));

        var ticked = service.tick(job.jobId(), new RuleChangeJobApi.TickRequest(WARNING, true), "person");

        assertTrue(ticked.items().get(0).selected());
        assertEquals(2, ticked.selectedRules());
        assertEquals(List.of(WARNING), ticked.items().get(0).warnings(), "the warning stays");
    }

    @Test
    void aProtectedRuleWithAnotherWarningNeedsBothTicks() {
        var service = service();
        var job = create(service, "DELETE", uid(3));

        assertEquals("NEEDS_A_LOOK", job.items().get(0).result());
        assertTrue(job.items().get(0).warnings().contains(WARNING));
        var ticked = service.tick(job.jobId(), new RuleChangeJobApi.TickRequest("BLOCKING", true), "person");
        ticked = service.tick(job.jobId(), new RuleChangeJobApi.TickRequest("STILL_ENABLED", true), "person");
        assertTrue(!ticked.items().get(0).selected());
        ticked = service.tick(job.jobId(), new RuleChangeJobApi.TickRequest(WARNING, true), "person");
        assertTrue(ticked.items().get(0).selected());
    }

    @Test
    void leavingOutTakesTheProtectedRulesAndTheirRepeatsAway() {
        var service = service();
        var job = create(service, "DISABLE", uid(1), uid(2), uid(1));

        var smaller = service.change(job.jobId(), leaveOut(), "person");

        assertEquals(List.of(uid(2)), smaller.items().stream().map(RuleChangeJobApi.ItemView::uid).toList());
        assertEquals(1, smaller.lineCount());
        assertEquals(1, smaller.selectedRules());
        assertEquals(job.digest(), smaller.digest(), "the digest covers the selected rules, which did not change");
    }

    @Test
    void aJobOfOnlyProtectedRulesIsNotEmptied() {
        var service = service();
        var job = create(service, "DISABLE", uid(1));

        var refusal = assertThrows(RuleChangeJobService.Refusal.class,
                () -> service.change(job.jobId(), leaveOut(), "person"));
        assertEquals("ONLY_PROTECTED_RULES", refusal.body().get("error"));
    }

    @Test
    void theReplayViewerSeesTheWarningWithoutNamesOrNetworks() {
        var service = service();
        var job = create(service, "DISABLE", uid(1));

        var masked = service.read(job.jobId(), true).items().get(0);

        assertEquals(List.of(WARNING), masked.warnings());
        assertEquals(List.of(), masked.protectedSites());
    }

    @Test
    void withNothingStoredNothingIsWarnedAndACopiedItemIsJudgedAgain() {
        settings = Optional.empty();
        siteRows = List.of();
        var service = service();
        var job = create(service, "DISABLE", uid(1));
        assertEquals(List.of(), job.items().get(0).warnings());

        settings = Optional.of(new ProtectedSiteSettingsRepository.Stored(List.of("192.0.2.0/24"), 1,
                "standby", "person", null));
        var marked = service.markProtected(kept.get().parts(), kept.get().items());

        assertEquals(List.of(WARNING), marked.get(0).warningClasses());
        assertEquals("NEEDS_A_LOOK", marked.get(0).result());
        assertTrue(!marked.get(0).ticked(), "ticked for the disable, unticked for the delete");
        assertEquals(List.of(), RuleChangeJobService.withoutProtected(marked).get(0).warningClasses());
    }

    @Test
    void aCheckThatCannotReadTheProtectedSitesIsRefused() {
        unreadable = true;
        var service = service();

        var refusal = assertThrows(RuleChangeJobService.Refusal.class, () -> create(service, "DISABLE", uid(1)));

        assertEquals("PROTECTED_SITES_NOT_READABLE", refusal.body().get("error"));
    }

    private static RuleChangeJobApi.JobRequest leaveOut() {
        return new RuleChangeJobApi.JobRequest(null, null, null, null, null, null, true);
    }

    private static RuleChangeJobApi.JobView create(RuleChangeJobService service, String action, String... lines) {
        return service.create(new RuleChangeJobApi.JobRequest("synthetic", action, List.of(lines), null, null, null),
                "person");
    }

    private RuleChangeJobService service() {
        List<PolicyRuleIndexRepository.Rule> indexed = List.of(indexed(1, "allow"), indexed(2, "allow"), indexed(3, "deny"));
        var index = mock(PolicyRuleIndexRepository.class);
        when(index.search(any(), any(), any())).thenReturn(new PolicyRuleIndexRepository.Found(List.of(
                new PolicyRuleIndexRepository.Policy("p1", "PAN", "mgr", "MGR-TANGO-01", GROUP, GROUP, GROUP, true, 3, AT)),
                indexed));
        var jobs = mock(RuleChangeJobRepository.class);
        org.mockito.Mockito.doAnswer(call -> {
            kept.set(call.getArgument(0));
            return null;
        }).when(jobs).create(any(), anyString());
        when(jobs.replace(any(), anyString(), anyString())).thenAnswer(call -> {
            kept.set(call.getArgument(0));
            return true;
        });
        when(jobs.find(anyString())).thenAnswer(call -> Optional.ofNullable(kept.get()));
        ProtectedSiteSettingsRepository repository = new ProtectedSiteSettingsRepository() {
            @Override
            public Optional<Stored> current() {
                return settings;
            }

            @Override
            public boolean save(List<String> extraNetworks, int revision, String reason, String actor) {
                throw new UnsupportedOperationException();
            }
        };
        var snapshot = snapshot();
        return RuleChangeJobService.withProtectedSites(jobs, index, () -> Map.of("p1", "DELIVERED"),
                id -> Optional.of(snapshot), new TopologyNamePseudonymizer(new byte[32]), () -> null, () -> {
                    if (unreadable) throw new IllegalStateException("no network list");
                    return siteRows;
                }, repository);
    }

    private static PolicyRuleIndexRepository.Rule indexed(int n, String action) {
        return new PolicyRuleIndexRepository.Rule("p1", n - 1, uid(n), "rule-" + n, n, true, action, "Pre rules", GROUP);
    }

    private static String uid(int n) {
        return String.format("aaaaaaaa-0000-4000-8000-%012d", n);
    }

    private static PolicySnapshot snapshot() {
        var any = new PolicySnapshot.Cell(List.of("any"), false);
        var standby = new PolicySnapshot.Cell(List.of("h"), false);
        List<PolicySnapshot.Rule> rules = List.of(
                new PolicySnapshot.Rule("r1", uid(1), 1, "rule-1", true, any, standby, any, any, "allow", "Log at end", "",
                        Map.of(), null),
                new PolicySnapshot.Rule("r2", uid(2), 2, "rule-2", true, any, any, any, any, "allow", "Log at end", "",
                        Map.of(), null),
                new PolicySnapshot.Rule("r3", uid(3), 3, "rule-3", true, standby, any, any, any, "deny", "Log at end", "",
                        Map.of(), null));
        return new PolicySnapshot(new PolicySnapshot.Metadata("p1", "mgr", "MGR-TANGO-01", "PAN", GROUP, GROUP, GROUP, AT,
                null, List.of()), List.of(new PolicySnapshot.Section("s1", "Pre rules", GROUP, null, rules)),
                Map.of("any", new PolicySnapshot.PolicyObject("any", "ANY", "any", List.of(), List.of(), "RESOLVED"),
                        "h", new PolicySnapshot.PolicyObject("h", "standby-host", "address", List.of(),
                                List.of("ip-netmask: 192.0.2.10"), "RESOLVED")),
                List.of());
    }
}
