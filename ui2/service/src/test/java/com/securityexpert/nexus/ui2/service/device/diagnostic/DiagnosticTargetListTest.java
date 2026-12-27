package com.securityexpert.nexus.ui2.service.device.diagnostic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockingDetails;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.when;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.capability.GateRegistryFixtureLoader;
import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.jobs.capability.SnapshotGateRegistryPort;
import com.securityexpert.nexus.ui2.jobs.diagnostic.DiagnosticRead;
import com.securityexpert.nexus.ui2.persistence.device.CpviewTarget;
import com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFactsRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.inventory.DeviceInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JobRecordDao;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * The target list (2026-12-27): the reads and the masking of command text do not grow with the number of devices, and a
 * device offers exactly what the per-device rule offered, for a masked and an unmasked reader. Synthetic data only.
 */
class DiagnosticTargetListTest {

    private static final byte[] KEY = "synthetic-test-key".getBytes();
    private static final List<GateRow> ROWS = rows();

    /** The fixture's rows, with the CPView row signed off so that its eligibility rule is exercised. */
    private static List<GateRow> rows() {
        return GateRegistryFixtureLoader.loadFromStream(DiagnosticTargetListTest.class.getClassLoader()
                .getResourceAsStream("capabilities/gate_registry_fixture.yaml")).stream()
                .map(r -> DiagnosticRead.CPVIEW_GATE.equals(r.gateId())
                        ? new GateRow(r.gateId(), r.vendor(), r.platformRoleScope(), r.shellContext(), r.transportKind(),
                                r.canonicalCommandKey(), r.actionClass(), SignOffState.SIGNED_OFF, 30, r.retryRule(),
                                r.maxFrequency(), r.sessionReuseRule(), r.unsupportedBehaviorRef(), r.secretOutputRisk(),
                                r.safeTelemetryFields(), r.sourceDocumentPointer())
                        : r)
                .toList();
    }

    private static GateRegistryPort live() {
        return key -> ROWS.stream().filter(r -> r.key().equals(key)).toList();
    }

    /** One kind of device; the estate repeats the kinds. */
    private record Kind(String role, String vendor, DeviceEnrollmentState state, String model, String cluster,
            String reportedVs, List<String> contexts) {
    }

    private static final List<Kind> KINDS = List.of(
            new Kind("gateway", "check_point", DeviceEnrollmentState.ENROLLED, "synthetic-gaia", "cluster-a", null,
                    List.of("physical")),
            new Kind("gateway", "check_point", DeviceEnrollmentState.ENROLLED, "synthetic-gaia", "cluster-b", null,
                    List.of("001", "physical")),
            new Kind("gateway", "check_point", DeviceEnrollmentState.ENROLLED, "synthetic-gaia", "cluster-c", "2",
                    List.of("physical")),
            new Kind("gateway", "check_point", DeviceEnrollmentState.ENROLLED, "synthetic-gaia", "cluster-d", null,
                    List.of()),
            new Kind("gateway", "check_point", DeviceEnrollmentState.DEGRADED, "synthetic-gaia", "cluster-e", null,
                    List.of("physical")),
            new Kind("gateway", "check_point", DeviceEnrollmentState.ENROLLED, "synthetic-gaia", null, null,
                    List.of("physical")),
            new Kind("management_server", "check_point", DeviceEnrollmentState.ENROLLED, null, null, null,
                    List.of("physical")),
            new Kind("gateway", "fortinet", DeviceEnrollmentState.ENROLLED, null, null, null, List.of("physical")),
            new Kind("gateway", "palo_alto", DeviceEnrollmentState.ENROLLED, null, null, null, List.of()));

    /** A service over {@code count} devices whose repositories are mocks, so every read they get can be counted. */
    private static final class Estate {
        final DeviceRepository devices = mock(DeviceRepository.class);
        final DeviceInventoryRepository inventory = mock(DeviceInventoryRepository.class);
        final DevicePlatformFactsRepository platform = mock(DevicePlatformFactsRepository.class);
        final AtomicInteger snapshots = new AtomicInteger();
        final AtomicInteger liveLookups = new AtomicInteger();
        final TopologyNamePseudonymizer names = spy(new TopologyNamePseudonymizer(KEY));
        final List<DeviceSummaryRecord> summaries = new ArrayList<>();
        final Map<String, Kind> kinds = new LinkedHashMap<>();
        final DiagnosticService service;

        Estate(int count) {
            Map<String, List<String>> contexts = new LinkedHashMap<>();
            for (int i = 0; i < count; i++) {
                Kind kind = KINDS.get(i % KINDS.size());
                String id = "device-" + i;
                kinds.put(id, kind);
                summaries.add(new DeviceSummaryRecord(id, kind.role(), kind.vendor(), kind.state(),
                        Optional.of("synthetic-host-" + i), Optional.ofNullable(kind.model()), Optional.empty(),
                        Optional.empty(), Optional.ofNullable(kind.cluster()), Optional.empty(), Optional.empty(),
                        Optional.empty(), Optional.ofNullable(kind.reportedVs())));
                if (!kind.contexts().isEmpty()) {
                    contexts.put(id, kind.contexts());
                }
            }
            when(devices.listReadCollectionTargets("ssh_exec")).thenReturn(summaries);
            when(inventory.findLatestContextIdsByDevice()).thenReturn(contexts);
            when(inventory.findLatestRunHeaders(anyList())).thenAnswer(call -> {
                List<String> ids = call.getArgument(0);
                return ids.stream().filter(contexts::containsKey).map(id -> new InventoryRun("run-" + id, id, "job-1",
                        Instant.EPOCH, 1, List.of(), List.of(), Optional.ofNullable(kinds.get(id).reportedVs()))).toList();
            });
            SnapshotGateRegistryPort gates = new SnapshotGateRegistryPort() {
                @Override
                public GateRegistryPort snapshot() {
                    snapshots.incrementAndGet();
                    return live();
                }

                @Override
                public List<GateRow> findByCanonicalKey(com.securityexpert.nexus.ui2.capability.CanonicalCommandKey key) {
                    liveLookups.incrementAndGet();
                    return live().findByCanonicalKey(key);
                }
            };
            service = new DiagnosticService(devices, inventory, null, mock(JobRecordDao.class), names, gates,
                    new com.securityexpert.nexus.ui2.service.boot.DeviceCompositionConfiguration.ArtefactStoreAccess(null),
                    null, null, platform);
        }

        int reads() {
            return mockingDetails(devices).getInvocations().size() + mockingDetails(inventory).getInvocations().size()
                    + mockingDetails(platform).getInvocations().size();
        }
    }

    @Test
    void theNumberOfReadsDoesNotGrowWithTheNumberOfDevices() {
        var small = new Estate(KINDS.size());
        var large = new Estate(KINDS.size() * 40);

        assertEquals(KINDS.size(), small.service.targets(true).targets().size());
        var list = large.service.targets(true);

        assertEquals(KINDS.size() * 40, list.targets().size());
        assertEquals(4, small.reads(), "list, context names, platform facts, candidate run headers");
        assertEquals(small.reads(), large.reads());
        assertEquals(1, large.snapshots.get(), "one gate registry read per request");
        assertEquals(0, large.liveLookups.get(), "no query per command");
        assertTrue(list.commandSets().size() <= KINDS.size(), "a command list is sent once, not once per device");
    }

    @Test
    void everyDeviceOffersWhatThePerDeviceRuleOffersToBothReaders() {
        var estate = new Estate(KINDS.size() * 3);
        var masked = estate.service.targets(true);
        var unmasked = estate.service.targets(false);
        var expectedNames = new TopologyNamePseudonymizer(KEY);
        int cpviewDevices = 0;

        for (int i = 0; i < estate.summaries.size(); i++) {
            var summary = estate.summaries.get(i);
            Kind kind = estate.kinds.get(summary.deviceId());
            var expected = new ArrayList<>(DiagnosticRead.commands(kind.vendor(), kind.role(), kind.model(), live()));
            if (kind.contexts().stream().allMatch(InventoryContext.PHYSICAL::equals)) {
                expected.removeIf(c -> c.commandTemplate().contains("<VSID>"));
            }
            // The admission rule itself (device row, summary, full run), as submitRead applies it.
            var device = new DeviceRecord(summary.deviceId(), kind.role(), kind.vendor(), "manual", Instant.EPOCH, false,
                    kind.state(), false, "credential-ref");
            Optional<InventoryRun> run = kind.contexts().isEmpty() ? Optional.empty()
                    : Optional.of(new InventoryRun("run-" + i, summary.deviceId(), "job-1", Instant.EPOCH, 1,
                            kind.contexts().stream().map(c -> new InventoryContext(c, List.of(), List.of())).toList(),
                            List.of(), Optional.ofNullable(kind.reportedVs())));
            if (!CpviewTarget.eligible(device, Optional.of(summary), run)) {
                expected.removeIf(c -> DiagnosticRead.CPVIEW_GATE.equals(c.gateId()));
            } else if (expected.stream().anyMatch(c -> DiagnosticRead.CPVIEW_GATE.equals(c.gateId()))) {
                cpviewDevices++;
            }
            List<String> gateIds = expected.stream().map(DiagnosticRead.Command::gateId).toList();

            var raw = unmasked.targets().get(i);
            var pseudonym = masked.targets().get(i);
            assertEquals(gateIds, unmasked.commands(raw).stream().map(c -> c.get("gate_id")).toList(), summary.deviceId());
            assertEquals(unmasked.commands(raw), masked.commands(pseudonym), summary.deviceId());
            assertEquals("synthetic-host-" + i, raw.target());
            assertEquals(kind.cluster(), raw.cluster());
            assertEquals(expectedNames.maskDeviceName("synthetic-host-" + i, kind.cluster(), summary.deviceId()),
                    pseudonym.target());
            assertEquals(kind.cluster() == null ? null : expectedNames.maskClusterName(kind.cluster()),
                    pseudonym.cluster());
            assertEquals(raw.virtualSystems(), pseudonym.virtualSystems());
        }
        assertEquals(3, cpviewDevices, "only the plain enrolled cluster member is offered CPView");
    }

    @Test
    void theReplayViewersCommandTextIsMaskedOncePerSetAndNeverCarriesARawName() throws Exception {
        var small = new Estate(KINDS.size());
        var large = new Estate(KINDS.size() * 10);

        var smallRun = maskedAnswer(small);
        var largeRun = maskedAnswer(large);

        assertTrue(smallRun.commandTextCalls() > 0);
        assertEquals(smallRun.commandTextCalls(), largeRun.commandTextCalls(),
                "masking of command text does not grow with the number of devices");
        assertFalse(largeRun.json().contains("synthetic-host-"));
        assertFalse(largeRun.json().contains("cluster-a"));
    }

    private record Masked(long commandTextCalls, String json) {
    }

    private static Masked maskedAnswer(Estate estate) throws Exception {
        var list = estate.service.targets(true);
        var templates = list.commandSets().stream().flatMap(List::stream)
                .map(c -> (String) c.get("command_template")).collect(java.util.stream.Collectors.toSet());
        var advice = new PrivacyMaskingResponseBodyAdvice(new SubnetPreservingIpMasker(KEY), estate.names);
        Object answer = advice.maskObject(
                new DiagnosticController.TargetsBody(list.targets(), list.commandSets(), true), null);
        long calls = mockingDetails(estate.names).getInvocations().stream()
                .filter(i -> "maskText".equals(i.getMethod().getName()) && templates.contains((String) i.getArgument(0)))
                .count();
        return new Masked(calls, new ObjectMapper().writeValueAsString(answer));
    }
}
