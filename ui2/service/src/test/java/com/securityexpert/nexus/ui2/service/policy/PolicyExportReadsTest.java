package com.securityexpert.nexus.ui2.service.policy;

import static com.securityexpert.nexus.ui2.service.policy.PolicyExportContentsTest.*;
import static com.securityexpert.nexus.ui2.service.policy.PolicyRulesCsvTest.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PanPolicyInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;
import com.securityexpert.nexus.ui2.policy.CpObjectInventory;
import com.securityexpert.nexus.ui2.policy.PolicySchedule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.*;
import com.securityexpert.nexus.ui2.service.privacy.*;
import java.io.ByteArrayOutputStream;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.function.BiConsumer;
import java.util.zip.ZipInputStream;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

/** The reads of {@code export.zip}: the same bytes as the analysed file, and no read repeated per policy. Synthetic names only. */
class PolicyExportReadsTest {
    static final ObjectMapper MAPPER = new ObjectMapper().findAndRegisterModules();
    final PolicySnapshotRepository repository = mock(PolicySnapshotRepository.class);
    final PanPolicyInventoryRepository panInventory = mock(PanPolicyInventoryRepository.class);
    final LocalFirewallPolicyService local = mock(LocalFirewallPolicyService.class);
    /** A fixed clock: the file states the instant its schedules were judged at. */
    final PolicyQueryService query = new PolicyQueryService(mock(TransactionBoundary.class), MAPPER,
        new TopologyNamePseudonymizer(new byte[32]), local, new SubnetPreservingIpMasker(new byte[32]),
        java.time.Clock.fixed(java.time.Instant.parse(NOW), java.time.ZoneOffset.UTC));
    { ReflectionTestUtils.setField(query, "repository", repository); ReflectionTestUtils.setField(query, "panInventory", panInventory);
      ReflectionTestUtils.setField(query, "hydrator", new PanSnapshotHydrator(panInventory)); }

    static PolicySnapshot of(String id, String vendor, PolicySnapshot body) {
        var m = body.metadata();
        return new PolicySnapshot(new Metadata(id, "s1", m.sourceName(), vendor, "c1", m.containerName(), "POLICY-PLANT-" + id, NOW, "a1", List.of()),
            body.sections(), body.objects());
    }

    void stored(PolicySnapshot... snapshots) throws Exception {
        for (var s : snapshots) when(repository.findVersioned(s.metadata().id()))
            .thenReturn(Optional.of(new PolicySnapshotRepository.Versioned("v1", MAPPER.writeValueAsString(s))));
    }

    /** A Check Point domain inventory that names the member the rulebase dictionary does not carry. */
    void inventory() throws Exception {
        // A time object the rulebase dictionary does not carry: only the inventory has its (ended) schedule.
        var item = new CpObjectInventory.Item("inv-1", "uid-inv-1", "TIME-PLANT-INVENTORY", "time", List.of(), List.of(),
            new PolicySchedule("one-time", null, "2020-01-01T00:00", List.of(), "UTC", true), List.of());
        String json = MAPPER.writeValueAsString(new CpObjectInventory("s1", "c1", "times", NOW, "RESOLVED", "", List.of(item), 1, 0));
        doAnswer(call -> {
            BiConsumer<String, java.io.Reader> consume = call.getArgument(2);
            consume.accept(null, new StringReader(json));
            return null;
        }).when(repository).streamInventoryChunks(anyString(), anyString(), any());
    }

    static PolicySnapshot withInventoryTime(String id) {
        Map<String, PolicyObject> objects = fixture();
        String missing = PolicySnapshot.ref(id, "object", "uid-inv-1");
        objects.put(missing, new PolicyObject(missing, "uid-inv-1", "unresolved", List.of(), List.of(), "UNRESOLVED"));
        var rule = new Rule("r1", "uid-r1-0000", 1, "Rule PLANT", true, cell("grp"), cell("net"), cell("tcp"), cell(), "Accept", "Log", "",
            Map.of("time", List.of(missing)), null);
        var metadata = new Metadata(id, "s1", "MGR-PLANT-01", "CP", "c1", "DOM-PLANT-01", "POLICY-PLANT-" + id, NOW, "a1", List.of());
        return new PolicySnapshot(metadata, List.of(new Section("sec1", "SECTION-PLANT", "CP access layer", null, List.of(rule))), objects);
    }

    Map<String, String> export(List<Metadata> catalog, boolean masked, boolean contents) throws Exception {
        var out = new ByteArrayOutputStream();
        new PolicyExportZip(query, null).write(out, catalog, masked, contents, 90);
        Map<String, String> entries = new LinkedHashMap<>();
        try (var zip = new ZipInputStream(new java.io.ByteArrayInputStream(out.toByteArray()), StandardCharsets.UTF_8)) {
            for (var e = zip.getNextEntry(); e != null; e = zip.getNextEntry()) entries.put(e.getName(), new String(zip.readAllBytes(), StandardCharsets.UTF_8));
        }
        assertFalse(entries.get("index.csv").contains("Not rendered"), entries.get("index.csv"));
        return entries;
    }

    @Test void everyEntryHasTheBytesOfTheAnalysedFile() throws Exception {
        var snapshots = List.of(of("p1", "CP", nested()), of("p2", "CP", huge()), withInventoryTime("p3"));
        stored(snapshots.toArray(PolicySnapshot[]::new));
        inventory();
        var jsons = new ArrayList<String>();
        for (var s : snapshots) jsons.add(MAPPER.writeValueAsString(s));
        when(repository.domainSnapshots("s1", "c1")).thenReturn(jsons);
        var catalog = snapshots.stream().map(PolicySnapshot::metadata).toList();
        for (boolean masked : List.of(false, true)) for (boolean contents : List.of(false, true)) {
            var files = List.copyOf(export(catalog, masked, contents).values());
            assertEquals(snapshots.size() + 1, files.size());
            for (int i = 0; i < snapshots.size(); i++) {
                when(repository.version(snapshots.get(i).metadata().id())).thenReturn(Optional.of("v1"));
                var found = query.find(snapshots.get(i).metadata().id()).orElseThrow();
                // A sorted file runs the whole hygiene analysis; with one rule its order is the stored order.
                var analysed = query.rulesCsv(found, "", masked, "", 90, "number", "asc", null, "", contents);
                assertEquals(new String(analysed.body(), StandardCharsets.UTF_8), files.get(i), "entry " + i + " " + masked + " " + contents);
            }
        }
        var joined = List.copyOf(export(catalog, false, false).values()).get(2);
        assertTrue(joined.contains("expired") && joined.contains("1 Jan 2020"), joined);
    }

    @Test void theInventoryOfADomainAndTheLocalPoliciesAreReadOnceAndNothingIsCachedOrAnalysed() throws Exception {
        query.setHygieneComputer((s, days, now) -> { throw new AssertionError("the file needs no analysis"); });
        var snapshots = new ArrayList<PolicySnapshot>();
        for (int i = 0; i < 5; i++) snapshots.add(withInventoryTime("p" + i));
        stored(snapshots.toArray(PolicySnapshot[]::new));
        inventory();
        var catalog = new ArrayList<>(snapshots.stream().map(PolicySnapshot::metadata).toList());
        var derived = List.of(of("asa1", "ASA", nested()), of("asa2", "ASA", nested()));
        when(local.snapshots()).thenReturn(derived);
        derived.forEach(s -> catalog.add(s.metadata()));
        assertEquals(8, export(catalog, false, true).size());
        verify(repository, times(1)).streamInventoryChunks(anyString(), anyString(), any());
        verify(local, times(1)).snapshots();
        verify(repository, never()).domainSnapshots(anyString(), anyString());
        verify(repository, never()).inventoryRevision(anyString(), anyString());
        assertEquals(0, query.snapshotCache().size());
    }

    @Test void theDeviceGroupTreeOfASourceIsReadOnce() throws Exception {
        var snapshots = new ArrayList<PolicySnapshot>();
        for (int i = 0; i < 5; i++) snapshots.add(of("pan" + i, "PAN", nested()));
        stored(snapshots.toArray(PolicySnapshot[]::new));
        export(snapshots.stream().map(PolicySnapshot::metadata).toList(), false, false);
        verify(panInventory, times(1)).sourceScopes("s1");
        verify(repository, atMost(1)).panSnapshots("s1");
    }
}
