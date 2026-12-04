package com.securityexpert.nexus.ui2.worker.policy;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import static org.mockito.ArgumentMatchers.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;

class PolicyUnitResumeTest {
    @Test void sameRequestAndPublishedVersionReuseOnlyCompletedPackages() throws Exception {
        var repository = mock(PolicyCollectionRepository.class);
        var json = new ObjectMapper();
        var request = new PolicyCollectionRepository.Request("source-1", "", false,
            PolicyCollectionRepository.Mode.FULL, "job-current", 2);
        String signalText = "{\"uid\":\"published-001\",\"publish-time\":{\"posix\":1791158400000,\"iso-8601\":\"2026-10-05T00:00Z\"}}";
        var signal = json.readTree(signalText);
        var metadata = new PolicySnapshot.Metadata("policy-1", "source-1", "MGR-TANGO-01", "CP", "domain-1",
            "DOM-TANGO-01", "OBJ-POLICY-01", "2026-10-05T00:00:00Z", "", List.of());
        var completed = new PolicySnapshot(metadata, List.of(), Map.of());
        when(repository.domainForRequest(request, "domain-1")).thenReturn(Optional.of(new PolicyCollectionRepository.DomainRun(
            false, json.writeValueAsString(CpDomainReuse.signal(signal)), json.writeValueAsString(List.of(completed)))));
        when(repository.saveDomain(any(), anyString(), anyString(), anyBoolean(), any(), anyString(), anyInt(), any(), anyString())).thenReturn(true);
        var reuse = new CpDomainReuse(repository, request);
        reuse.begin("domain-1");
        assertNull(reuse.decide("domain-1", signal), "the unfinished domain still needs collection");
        assertEquals(completed, reuse.resumedPackage("domain-1", "policy-1"));
        assertNull(reuse.resumedPackage("domain-1", "unfinished-policy"));
        var changed = json.readTree(signalText.replace("published-001", "published-002"));
        reuse.begin("domain-1");
        // Deploy-freeze Phase 1: a domain changed between yield and resume is read again from scratch, not failed.
        assertNull(reuse.decide("domain-1", changed));
        assertNull(reuse.resumedPackage("domain-1", "policy-1"));
    }

    @Test void cpCompletedUnitsResumeWithPendingDomainAndDatabaseGapsPreventCompletion() throws Exception {
        var json = new ObjectMapper();
        var repository = mock(PolicyCollectionRepository.class);
        var request = new PolicyCollectionRepository.Request("source-1", "", false, PolicyCollectionRepository.Mode.FULL, "job-current", 2);
        var signal = json.readTree("{\"uid\":\"published-001\",\"publish-time\":{\"posix\":1791158400000,\"iso-8601\":\"2026-10-05T00:00Z\"}}");
        var metadata = new PolicySnapshot.Metadata("policy-1", "source-1", "MGR-TANGO-01", "CP", "domain-1",
            "DOM-TANGO-01", "OBJ-POLICY-01", "2026-10-05T00:00:00Z", "", List.of());
        var completed = new PolicySnapshot(metadata, List.of(), Map.of());
        when(repository.domainForRequest(request, "domain-1")).thenReturn(Optional.of(new PolicyCollectionRepository.DomainRun(false, null, "[]")));
        when(repository.saveDomain(any(), anyString(), anyString(), anyBoolean(), any(), anyString(), anyInt(), any(), anyString())).thenReturn(true);
        when(repository.saveUnit(any(), anyString(), anyString(), anyString())).thenReturn(true);
        var reuse = new CpDomainReuse(repository, request);
        reuse.begin("domain-1"); reuse.decide("domain-1", signal); reuse.planned("domain-1", 1); reuse.snapshot(completed);
        String version = json.writeValueAsString(CpDomainReuse.signal(signal));
        verify(repository).saveUnit(request, "policy-1", version, json.writeValueAsString(completed));
        when(repository.resumedUnit(request, "policy-1", version)).thenReturn(Optional.of(json.writeValueAsString(completed)));
        reuse.begin("domain-1"); reuse.decide("domain-1", signal);
        assertEquals(completed, reuse.resumedPackage("domain-1", "policy-1"));
        var changed = json.readTree(signal.toString().replace("published-001", "published-002"));
        reuse.begin("domain-1"); reuse.decide("domain-1", changed);
        assertNull(reuse.resumedPackage("domain-1", "policy-1"));
        // Earlier gap-free attempts completed legitimately; inspect only the failing attempt below.
        verify(repository, atLeastOnce()).saveDomain(any(), anyString(), eq("COLLECTED"), eq(true),
            any(), anyString(), anyInt(), any(), anyString());
        clearInvocations(repository);
        doThrow(new com.securityexpert.nexus.ui2.persistence.policy.PolicyDatabaseFailure("synthetic", "CHUNK_INSERT", 100))
            .when(repository).saveUnit(any(), anyString(), anyString(), anyString());
        var gaps = new java.util.ArrayList<PolicySnapshot.CollectionFailure>();
        reuse.onDatabaseGap(gaps::add); reuse.planned("domain-1", 1); reuse.snapshot(completed); reuse.finish();
        assertEquals(1, gaps.size());
        verify(repository, never()).saveDomain(any(), anyString(), anyString(), eq(true), any(), anyString(), anyInt(), any(), anyString());
    }

    @Test void pendingPackagesAndPendingRuleEvidencePreventDomainCompletion() throws Exception {
        var repository = mock(PolicyCollectionRepository.class);
        var request = new PolicyCollectionRepository.Request("source-1", "", false,
            PolicyCollectionRepository.Mode.FULL, "job-current", 2);
        when(repository.saveDomain(any(), anyString(), anyString(), anyBoolean(), nullable(String.class),
            anyString(), anyInt(), nullable(String.class), anyString())).thenReturn(true);
        var metadata = new PolicySnapshot.Metadata("policy-1", "source-1", "MGR-TANGO-01", "CP", "domain-1",
            "DOM-TANGO-01", "OBJ-POLICY-01", "2026-10-05T00:00:00Z", "", List.of());
        for (boolean pendingRules : List.of(false, true)) {
            var reuse = new CpDomainReuse(repository, request);
            reuse.begin("domain-1");
            reuse.planned("domain-1", pendingRules ? 1 : 2);
            reuse.snapshot(new PolicySnapshot(metadata, List.of(), Map.of(), pendingRules
                ? List.of(new PolicySnapshot.CollectionFailure("layer-1", "COLLECTION_PENDING")) : List.of()));
            reuse.finish();
        }
        verify(repository, never()).saveDomain(any(), anyString(), anyString(), eq(true), nullable(String.class),
            anyString(), anyInt(), nullable(String.class), anyString());
    }

    @Test void panContentVersionIncludesConfigMembershipAndHierarchy() throws Exception {
        var factory = javax.xml.parsers.DocumentBuilderFactory.newInstance();
        var first = factory.newDocumentBuilder().parse(new java.io.ByteArrayInputStream("<config><shared/></config>".getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        var second = factory.newDocumentBuilder().parse(new java.io.ByteArrayInputStream("<config><shared><entry name='synthetic-rule'/></shared></config>".getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        String version = PanoramaPolicyCollector.contentVersion(first, "member-ref", "parent-ref");
        assertEquals(version, PanoramaPolicyCollector.contentVersion(first, "member-ref", "parent-ref"));
        assertNotEquals(version, PanoramaPolicyCollector.contentVersion(second, "member-ref", "parent-ref"));
        assertNotEquals(version, PanoramaPolicyCollector.contentVersion(first, "another-member", "parent-ref"));
        assertNotEquals(version, PanoramaPolicyCollector.contentVersion(first, "member-ref", "another-parent"));
    }

    // ------------------------------------------------------------------------------------------------------------
    // Palo Alto inventory links in the unit checkpoint (PAN_POLICY_OBJECT_INVENTORY_CONTRACT 3.4 G-4; PANINV-11).

    private static final PolicyCollectionRepository.Request JOB = new PolicyCollectionRepository.Request("manager-1", "", false,
        PolicyCollectionRepository.Mode.FULL, "job-current", 2);
    private static final com.securityexpert.nexus.ui2.persistence.discovery.DiscoveryRun RUN = new com.securityexpert.nexus.ui2.persistence.discovery.DiscoveryRun(
        "run-1", "palo_alto", "192.0.2.10", "synthetic-ref", "synthetic-actor",
        com.securityexpert.nexus.ui2.persistence.discovery.DiscoveryRunState.FINISHED, Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
    private static final String CHILD = PolicySnapshot.ref("manager-1", "device-group", "Synthetic child");

    private static final class Published implements PanoramaPolicyCollector.LinkedPublish {
        final Map<String, PolicySnapshot> snapshots = new LinkedHashMap<>();
        final Map<String, List<com.securityexpert.nexus.ui2.policy.PanScopeLink>> links = new LinkedHashMap<>();
        @Override public void accept(PolicySnapshot snapshot, List<com.securityexpert.nexus.ui2.policy.PanScopeLink> chain) {
            snapshots.put(snapshot.metadata().containerName(), snapshot); links.put(snapshot.metadata().containerName(), chain);
        }
    }
    private static com.securityexpert.nexus.ui2.persistence.policy.PanPolicyInventoryRepository inventory(boolean generationsPresent) {
        var store = mock(com.securityexpert.nexus.ui2.persistence.policy.PanPolicyInventoryRepository.class);
        when(store.publish(anyString(), any(), anyString(), anyString(), anyList())).thenAnswer(call -> {
            com.securityexpert.nexus.ui2.persistence.policy.PanPolicyInventoryRepository.Scope scope = call.getArgument(1);
            List<com.securityexpert.nexus.ui2.policy.PanScopeItem> items = call.getArgument(4);
            return new com.securityexpert.nexus.ui2.policy.PanScopeLink(scope.depth(), scope.ref(), "generation-" + scope.depth(),
                com.securityexpert.nexus.ui2.policy.PanScopeInventory.hash(items));
        });
        when(store.generationsPresent(anyList())).thenReturn(generationsPresent);
        return store;
    }
    private static PanoramaPolicyCollector collector(PolicyCollectionRepository repository,
            com.securityexpert.nexus.ui2.persistence.policy.PanPolicyInventoryRepository inventory) throws Exception {
        return PanoramaPolicyCollectorTest.fixtureCollector(PanoramaPolicyCollectorTest.panoramaResponses("panorama.xml"), new ArrayList<>(), repository)
            .withInventory(inventory);
    }

    @Test void aCheckpointCarriesTheLinksOfItsSnapshotAndResumeRepublishesExactlyThose() throws Exception {
        var json = new ObjectMapper();
        var repository = mock(PolicyCollectionRepository.class);
        when(repository.saveUnit(any(), anyString(), anyString(), anyString(), anyList())).thenReturn(true);
        var first = new Published();
        collector(repository, inventory(true)).collect(RUN, JOB, () -> true, first);
        // One checkpoint per device group, each with the links of its chain and the snapshot's rule closure only.
        var saved = org.mockito.ArgumentCaptor.forClass(String.class);
        @SuppressWarnings("unchecked") var chain = (org.mockito.ArgumentCaptor<List<com.securityexpert.nexus.ui2.policy.PanScopeLink>>) (org.mockito.ArgumentCaptor<?>) org.mockito.ArgumentCaptor.forClass(List.class);
        verify(repository).saveUnit(eq(JOB), eq(CHILD), anyString(), saved.capture(), chain.capture());
        assertEquals(first.links.get("Synthetic child"), chain.getValue());
        assertEquals(3, chain.getValue().size());
        assertEquals(first.snapshots.get("Synthetic child"), json.readValue(saved.getValue(), PolicySnapshot.class));
        // A later attempt of the same job resumes that unit: the same snapshot and the same links reach the publisher.
        var resumed = mock(PolicyCollectionRepository.class);
        when(resumed.saveUnit(any(), anyString(), anyString(), anyString(), anyList())).thenReturn(true);
        when(resumed.resumedUnitLinked(eq(JOB), eq(CHILD), anyString())).thenReturn(Optional.of(
            new PolicyCollectionRepository.ResumedUnit(saved.getValue(), chain.getValue())));
        var second = new Published();
        collector(resumed, inventory(true)).collect(RUN, JOB, () -> true, second);
        assertEquals(first.snapshots.get("Synthetic child"), second.snapshots.get("Synthetic child"));
        assertEquals(chain.getValue(), second.links.get("Synthetic child"));
        verify(resumed, never()).saveUnit(any(), eq(CHILD), anyString(), anyString(), anyList());
    }

    @Test void aDanglingLinkForcesTheUnitToBeMappedAgainInsteadOfBeingPublished() throws Exception {
        var json = new ObjectMapper();
        var repository = mock(PolicyCollectionRepository.class);
        when(repository.saveUnit(any(), anyString(), anyString(), anyString(), anyList())).thenReturn(true);
        var first = new Published();
        collector(repository, inventory(true)).collect(RUN, JOB, () -> true, first);
        // The checkpoint names a generation that no longer exists: its stale link is never published.
        var stale = List.of(new com.securityexpert.nexus.ui2.policy.PanScopeLink(0, "shared", "gone-generation", "a".repeat(64)),
            new com.securityexpert.nexus.ui2.policy.PanScopeLink(1, "parent", "gone-generation-2", "b".repeat(64)),
            new com.securityexpert.nexus.ui2.policy.PanScopeLink(2, CHILD, "gone-generation-3", "c".repeat(64)));
        var resumed = mock(PolicyCollectionRepository.class);
        when(resumed.saveUnit(any(), anyString(), anyString(), anyString(), anyList())).thenReturn(true);
        when(resumed.resumedUnitLinked(eq(JOB), eq(CHILD), anyString())).thenReturn(Optional.of(
            new PolicyCollectionRepository.ResumedUnit(json.writeValueAsString(first.snapshots.get("Synthetic child")), stale)));
        var second = new Published();
        collector(resumed, inventory(false)).collect(RUN, JOB, () -> true, second);
        assertEquals(first.links.get("Synthetic child"), second.links.get("Synthetic child"), "the unit was mapped again from this run");
        assertNotEquals(stale, second.links.get("Synthetic child"));
        // And it is checkpointed again with the fresh links.
        verify(resumed).saveUnit(eq(JOB), eq(CHILD), anyString(), anyString(), eq(second.links.get("Synthetic child")));
    }

    @Test void aCheckpointWithLinksIsNeverPublishedThroughAPublisherThatCannotCarryThem() throws Exception {
        var json = new ObjectMapper();
        var first = new Published();
        var firstRepository = mock(PolicyCollectionRepository.class);
        when(firstRepository.saveUnit(any(), anyString(), anyString(), anyString(), anyList())).thenReturn(true);
        collector(firstRepository, inventory(true)).collect(RUN, JOB, () -> true, first);
        var resumed = mock(PolicyCollectionRepository.class);
        when(resumed.saveUnit(any(), anyString(), anyString(), anyString(), anyList())).thenReturn(true);
        when(resumed.resumedUnitLinked(eq(JOB), eq(CHILD), anyString())).thenReturn(Optional.of(new PolicyCollectionRepository.ResumedUnit(
            json.writeValueAsString(first.snapshots.get("Synthetic child")), first.links.get("Synthetic child"))));
        var plain = new ArrayList<PolicySnapshot>();
        collector(resumed, inventory(true)).collect(RUN, JOB, () -> true, plain::add);
        var child = plain.stream().filter(s -> s.metadata().containerName().equals("Synthetic child")).findFirst().orElseThrow();
        assertEquals(first.snapshots.get("Synthetic child").sections(), child.sections());
        assertTrue(child.objects().size() > first.snapshots.get("Synthetic child").objects().size(), "re-mapped with its full object map, no link lost");
    }
}
