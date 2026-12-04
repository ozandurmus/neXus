package com.securityexpert.nexus.ui2.worker.configuration;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.executor.JobOutcome;
import com.securityexpert.nexus.ui2.jobs.transport.ApiTarget;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectionTarget;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactRef;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore;
import com.securityexpert.nexus.ui2.persistence.artefact.FileArtefactStore;
import com.securityexpert.nexus.ui2.persistence.device.configuration.ChangeState;
import com.securityexpert.nexus.ui2.persistence.device.configuration.ConfigurationReadKind;
import com.securityexpert.nexus.ui2.persistence.device.configuration.ConfigurationRun;
import com.securityexpert.nexus.ui2.platform.ArtefactStoreCipher;
import com.securityexpert.nexus.ui2.worker.configuration.cp.CheckPointGaiaConfigProcessor;
import com.securityexpert.nexus.ui2.worker.configuration.pan.GeneratedPanConfigInputStream;
import com.securityexpert.nexus.ui2.worker.configuration.pan.PaloAltoConfigStreamProcessor;
import com.securityexpert.nexus.ui2.worker.configuration.pan.PanoramaCrossCheckPort;
import com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialMaterial;

/**
 * <b>AC-1, the decisive test.</b> An admitted {@code configuration_collect}
 * job is claimed and, over a fake transport and a real {@link
 * FileArtefactStore} (a temp directory, never a real device or a shared
 * artefact root), records exactly what 14G CG-3/CG-6 describe -- for Check
 * Point's one {@code show_configuration} run, and separately for Palo
 * Alto's three read kinds sharing one job id. Mirrors {@code
 * worker.inventory.InventoryJobExecutorEndToEndTest}'s own shape; proves
 * the executor's wiring against the already-unit-tested processors
 * ({@code CheckPointGaiaConfigProcessorTest}, {@code
 * PaloAltoConfigStreamProcessorTest}), never a second implementation of
 * either.
 */
class ConfigurationJobExecutorEndToEndTest {

    private static final String JOB_ID = "job-configuration-1";
    private static final long LEASE_EPOCH = 7L;
    private static final String DEVICE_ID = "device-enrolled-cfg-1";
    /** A synthetic type=version serial, built at runtime so no literal looks like a real one. */
    private static final String TV_SERIAL = "TESTSER" + "0001";

    private static String typeVersionXml(String serial) {
        return "<response status=\"success\"><result><sw-version>9.9.9-test</sw-version><multi-vsys>off</multi-vsys>"
                + "<model>PA-TESTMODEL</model>" + (serial == null ? "" : "<serial>" + serial + "</serial>")
                + "</result></response>";
    }

    /** One firewall configuration collect against a scripted type=version answer and an optional recorded baseline. */
    private JobOutcome panCollect(Path tempDir, String typeVersionAnswer, java.util.Optional<String> recordedSerial,
            boolean strict, ScriptedPaloAltoConfigTransport[] transportOut, List<String> crossCheckSerials)
            throws Exception {
        String xml = "<response><result><config><devices><entry name=\"localhost.localdomain\"/></devices></config></result></response>";
        ScriptedPaloAltoConfigTransport transport = new ScriptedPaloAltoConfigTransport(
                Map.of(ConfigurationReadPlan.PAN_MERGED, xml), xml, () -> new GeneratedPanConfigInputStream(2, 1));
        if (typeVersionAnswer != null) {
            transport.typeVersionOutput = typeVersionAnswer;
        }
        transportOut[0] = transport;
        ConfigurationJobExecutorFakes.FakeDeviceRepository deviceRepository =
                new ConfigurationJobExecutorFakes.FakeDeviceRepository();
        recordedSerial.ifPresent(serial -> deviceRepository.confirmFacts = java.util.Optional.of(
                new com.securityexpert.nexus.ui2.persistence.device.DeviceConfirmFacts(java.util.Optional.empty(),
                        java.util.Optional.empty(), java.util.Optional.empty(), java.util.Optional.empty(),
                        java.util.Optional.of(serial), java.util.Optional.empty(),
                        com.securityexpert.nexus.ui2.persistence.device.DeviceConfirmFacts.IDENTITY_MISMATCH_NONE,
                        java.util.Optional.empty(), java.util.Optional.empty(), java.util.Optional.empty(),
                        java.util.Optional.empty(),
                        com.securityexpert.nexus.ui2.persistence.device.DeviceConfirmFacts.PEER_FOLLOW_CORROBORATED,
                        java.util.Optional.empty())));
        ConfigurationCapabilityExecutor capabilityExecutor = new ConfigurationCapabilityExecutor(transport,
                ref -> new PanCredentialMaterial("user", "pw".toCharArray()), newArtefactStore(tempDir),
                (serial, overrides) -> {
                    crossCheckSerials.add(serial);
                    return overrides;
                });
        ConfigurationJobExecutor executor = new ConfigurationJobExecutor(
                new ConfigurationJobExecutorFakes.FakeLeaseRepository(JOB_ID, LEASE_EPOCH, JobState.CLAIMED),
                new ConfigurationJobExecutorFakes.FakeStepAttemptRepository(),
                new ConfigurationJobExecutorFakes.FakeDeviceEnrollmentReadPort(), deviceRepository,
                new ConfigurationJobExecutorFakes.FakeDeviceConfigurationRepository(),
                new ConfigurationJobExecutorFakes.FakeConfigurationNotificationRepository(), capabilityExecutor,
                new RecordingManifestRepository(), testFingerprint(), tempDir.toString());
        return executor.execute(JOB_ID, LEASE_EPOCH, DEVICE_ID,
                ConfigurationRequest.paloAlto(new ApiTarget("ep-2", "https://fw.example"), "cred-2"), strict);
    }

    /** PO 2026-10-21: the type=version serial is compared with the baseline; no usable serial is NOT_EVALUABLE, never a match. */
    @Test
    void paloAltoIdentityComesFromTypeVersionAndNoSerialIsNotEvaluable(@TempDir Path tempDir) throws Exception {
        ScriptedPaloAltoConfigTransport[] transport = new ScriptedPaloAltoConfigTransport[1];
        List<String> crossCheck = new java.util.ArrayList<>();
        // A matching serial completes even under the strict posture.
        assertTrue(panCollect(tempDir, typeVersionXml(TV_SERIAL), java.util.Optional.of(TV_SERIAL), true, transport, crossCheck)
                instanceof JobOutcome.Completed);
        assertEquals(List.of(TV_SERIAL), crossCheck);
        // A different serial is refused under the strict posture (before any configuration read) ...
        JobOutcome mismatch = panCollect(tempDir, typeVersionXml(TV_SERIAL), java.util.Optional.of("OTHER" + "SER0002"), true,
                transport, new java.util.ArrayList<>());
        assertTrue(mismatch instanceof JobOutcome.Failed failed && failed.terminalReason().contains("does not match"),
                "expected a mismatch refusal, got " + mismatch);
        assertEquals(1, transport[0].sentTypeVersionSpecs.size());
        assertTrue(transport[0].sentOpCmds.isEmpty(), "refused before any configuration read");
        // ... and a warning otherwise.
        assertTrue(panCollect(tempDir, typeVersionXml(TV_SERIAL), java.util.Optional.of("OTHER" + "SER0002"), false, transport,
                new java.util.ArrayList<>()) instanceof JobOutcome.Completed);
        // An unusable answer: the strict posture refuses with the NOT_EVALUABLE reason; the default posture continues and
        // the cross-check gets no serial (it names no override source).
        for (String unusable : java.util.Arrays.asList(null, "not xml", typeVersionXml(null))) {
            JobOutcome refused = panCollect(tempDir, unusable, java.util.Optional.of(TV_SERIAL), true, transport,
                    new java.util.ArrayList<>());
            assertTrue(refused instanceof JobOutcome.Failed failed && failed.terminalReason().contains("NOT_EVALUABLE"),
                    "expected a NOT_EVALUABLE refusal, got " + refused);
            List<String> serials = new java.util.ArrayList<>();
            assertTrue(panCollect(tempDir, unusable, java.util.Optional.of(TV_SERIAL), false, transport, serials)
                    instanceof JobOutcome.Completed);
            assertEquals(List.of(""), serials);
        }
    }

    private static ArtefactStore newArtefactStore(Path tempDir) {
        String base64Key = Base64.getEncoder().encodeToString(new byte[32]);
        return new FileArtefactStore(tempDir, ArtefactStoreCipher.fromBase64Key(base64Key));
    }

    /** A few hundred {@code set} lines behind a {@code #} header, five of them secret-bearing (14G CG-3). */
    private static String checkPointRawConfiguration() {
        StringBuilder text = new StringBuilder();
        text.append("#\n# Configuration of gw-a\n# Language version: 20.0\n#\n");
        for (int i = 0; i < 295; i++) {
            text.append("set arp static-arp ip-address 10.0.").append(i / 256).append('.').append(i % 256)
                    .append(" hw-address 00:11:22:33:44:").append(String.format("%02x", i % 256)).append('\n');
        }
        for (int i = 0; i < 5; i++) {
            text.append("set user admin").append(i).append(" password-hash abcdef").append(i).append('\n');
        }
        return text.toString();
    }

    @Test
    void checkPointRecordsOneRunWithTheCanonicalHashWithheldCountSectionIndexAndBothArtefacts(@TempDir Path tempDir)
            throws Exception {
        String rawConfig = checkPointRawConfiguration();
        CheckPointGaiaConfigProcessor.Processed expected = CheckPointGaiaConfigProcessor.process(rawConfig);

        Map<String, String> outputByCommand = Map.of(
                ConfigurationReadPlan.CP_SHOW_HOSTNAME, "gw-a\n",
                ConfigurationReadPlan.CP_SHOW_VERSION_ALL, "Version R81.20\n",
                ConfigurationReadPlan.CP_CPSTAT_OS_HW_INFO, "Model Quantum\n",
                ConfigurationReadPlan.CP_SHOW_CONFIGURATION, rawConfig);
        ScriptedCheckPointConfigTransport transport = new ScriptedCheckPointConfigTransport(outputByCommand);

        ConfigurationJobExecutorFakes.FakeLeaseRepository leaseRepo =
                new ConfigurationJobExecutorFakes.FakeLeaseRepository(JOB_ID, LEASE_EPOCH, JobState.CLAIMED);
        ConfigurationJobExecutorFakes.FakeStepAttemptRepository attemptRepo =
                new ConfigurationJobExecutorFakes.FakeStepAttemptRepository();
        ConfigurationJobExecutorFakes.FakeDeviceEnrollmentReadPort devicePort =
                new ConfigurationJobExecutorFakes.FakeDeviceEnrollmentReadPort();
        ConfigurationJobExecutorFakes.FakeDeviceRepository deviceRepository =
                new ConfigurationJobExecutorFakes.FakeDeviceRepository();
        ConfigurationJobExecutorFakes.FakeDeviceConfigurationRepository configurationRepository =
                new ConfigurationJobExecutorFakes.FakeDeviceConfigurationRepository();
        ConfigurationJobExecutorFakes.FakeConfigurationNotificationRepository notificationRepository =
                new ConfigurationJobExecutorFakes.FakeConfigurationNotificationRepository();
        ArtefactStore artefactStore = newArtefactStore(tempDir);

        ConfigurationCapabilityExecutor capabilityExecutor = new ConfigurationCapabilityExecutor(transport,
                ref -> { throw new IllegalStateException("not used"); }, artefactStore, PanoramaCrossCheckPort.NONE);
        ConfigurationJobExecutor executor = new ConfigurationJobExecutor(leaseRepo, attemptRepo, devicePort,
                deviceRepository, configurationRepository, notificationRepository, capabilityExecutor,
                new RecordingManifestRepository(), testFingerprint(), tempDir.toString());

        ConfigurationRequest request =
                ConfigurationRequest.checkPoint(new ConnectionTarget("ep-1", "gw-a-host", 22), "cred-1", "trust-1");

        JobOutcome outcome = executor.execute(JOB_ID, LEASE_EPOCH, DEVICE_ID, request, false);

        assertTrue(outcome instanceof JobOutcome.Completed, "expected Completed, got " + outcome);
        assertTrue(leaseRepo.transitions.contains("CLAIMED->EXECUTING"));
        assertTrue(leaseRepo.transitions.contains("EXECUTING->COMPLETED"));
        assertTrue(configurationRepository.recordRunCalled);
        assertEquals(1, configurationRepository.recordedRuns.size(), "Check Point records exactly one run");

        ConfigurationRun run = configurationRepository.recordedRuns.get(0);
        assertEquals(DEVICE_ID, run.deviceId());
        assertEquals(JOB_ID, run.jobId());
        assertEquals("check_point", run.vendor());
        assertEquals(ConfigurationReadKind.SHOW_CONFIGURATION, run.readKind());
        assertTrue(run.primary());
        assertEquals(ChangeState.FIRST_RUN, run.changeState(), "no previous run for this device existed");
        assertTrue(run.deviationSummary().isEmpty(), "AC-4: first run carries no deviation summary");

        assertEquals(expected.canonicalHash(), run.canonicalHash(), "AC-1: the canonical hash over set lines only");
        assertEquals(expected.withheldLineCount(), run.withheldLineCount());
        assertEquals(5, run.withheldLineCount(), "the five password-hash lines");
        assertEquals(expected.index(), run.index(), "AC-1: the section index");
        assertEquals(expected.sanitizedText(), run.sanitizedText().orElseThrow(), "artefact #1: the sanitized view");

        assertEquals(1, configurationRepository.recordedArtefacts.size());
        var artefactRecord = configurationRepository.recordedArtefacts.get(0);
        assertEquals(run.artefactRef(), artefactRecord.artefactRef());
        try (InputStream retrieved = artefactStore.retrieve(new ArtefactRef(artefactRecord.artefactRef()), artefactRecord.wrappedDataKey(), false)) {
            assertArrayEquals(rawConfig.getBytes(StandardCharsets.UTF_8), retrieved.readAllBytes(),
                    "artefact #2: the untouched raw bytes, round-tripped through encryption");
        }
    }

    @Test
    void paloAltoRecordsThreeRunsSharingOneJobIdWithTheCategoryIndexOverridesAndTheGzipEncryptedArtefact(
            @TempDir Path tempDir) throws Exception {
        int localOverrideCount = 5_000; // ~40 bytes/entry -> a couple MB of generated XML (still "multi-megabyte").
        int otherSourceCount = 100;

        String activeOutput = "<response><result><config><devices><entry name=\"localhost.localdomain\"/></devices>"
                + "</config></result></response>";
        String mergedOutput = "<response><result><config><devices><entry name=\"localhost.localdomain\"/></devices>"
                + "</config></result></response>";
        // No show system info is scripted: retired for firewalls by the PO on 2026-10-21 -- sending it would throw.
        // The identity refresh is type=version (same day): the serial feeds the Panorama cross-check.
        Map<String, String> outputByOpCmd = Map.of(ConfigurationReadPlan.PAN_MERGED, mergedOutput);
        ScriptedPaloAltoConfigTransport transport = new ScriptedPaloAltoConfigTransport(outputByOpCmd, activeOutput,
                () -> new GeneratedPanConfigInputStream(localOverrideCount, otherSourceCount));
        transport.typeVersionOutput = typeVersionXml(TV_SERIAL);
        List<String> crossCheckSerials = new java.util.ArrayList<>();

        ConfigurationJobExecutorFakes.FakeLeaseRepository leaseRepo =
                new ConfigurationJobExecutorFakes.FakeLeaseRepository(JOB_ID, LEASE_EPOCH, JobState.CLAIMED);
        ConfigurationJobExecutorFakes.FakeStepAttemptRepository attemptRepo =
                new ConfigurationJobExecutorFakes.FakeStepAttemptRepository();
        ConfigurationJobExecutorFakes.FakeDeviceEnrollmentReadPort devicePort =
                new ConfigurationJobExecutorFakes.FakeDeviceEnrollmentReadPort();
        ConfigurationJobExecutorFakes.FakeDeviceRepository deviceRepository =
                new ConfigurationJobExecutorFakes.FakeDeviceRepository();
        ConfigurationJobExecutorFakes.FakeDeviceConfigurationRepository configurationRepository =
                new ConfigurationJobExecutorFakes.FakeDeviceConfigurationRepository();
        ConfigurationJobExecutorFakes.FakeConfigurationNotificationRepository notificationRepository =
                new ConfigurationJobExecutorFakes.FakeConfigurationNotificationRepository();
        ArtefactStore artefactStore = newArtefactStore(tempDir);

        ConfigurationCapabilityExecutor capabilityExecutor = new ConfigurationCapabilityExecutor(transport,
                ref -> new PanCredentialMaterial("user", "pw".toCharArray()), artefactStore, (serial, overrides) -> {
                    crossCheckSerials.add(serial);
                    return overrides;
                });
        ConfigurationJobExecutor executor = new ConfigurationJobExecutor(leaseRepo, attemptRepo, devicePort,
                deviceRepository, configurationRepository, notificationRepository, capabilityExecutor,
                new RecordingManifestRepository(), testFingerprint(), tempDir.toString());

        ConfigurationRequest request = ConfigurationRequest.paloAlto(new ApiTarget("ep-2", "https://fw.example"), "cred-2");

        JobOutcome outcome = executor.execute(JOB_ID, LEASE_EPOCH, DEVICE_ID, request, false);

        assertTrue(outcome instanceof JobOutcome.Completed, "expected Completed, got " + outcome);
        assertFalse(transport.sentOpCmds.contains("<show><system><info/></system></show>"),
                "PO 2026-10-21: a firewall's configuration collect never sends show system info");
        assertEquals(1, transport.sentTypeVersionSpecs.size(), "one identity refresh, as the first read");
        assertEquals("version", transport.sentTypeVersionSpecs.get(0).type());
        assertTrue(transport.sentTypeVersionSpecs.get(0).formParams().isEmpty(), "type=version carries no cmd");
        assertEquals(List.of(TV_SERIAL), crossCheckSerials, "the type=version serial keys the Panorama cross-check");
        assertTrue(configurationRepository.recordRunCalled);
        assertEquals(3, configurationRepository.recordedRuns.size(), "active, effective_running and merged");
        assertTrue(configurationRepository.recordedRuns.stream().allMatch(r -> r.jobId().equals(JOB_ID)),
                "AC-1: all three runs share one job id");
        assertTrue(configurationRepository.recordedRuns.stream().allMatch(r -> r.vendor().equals("palo_alto")));

        List<String> readKinds = configurationRepository.recordedRuns.stream().map(ConfigurationRun::readKind).toList();
        assertEquals(List.of(ConfigurationReadKind.ACTIVE, ConfigurationReadKind.EFFECTIVE_RUNNING,
                ConfigurationReadKind.MERGED), readKinds);

        ConfigurationRun active = configurationRepository.recordedRuns.get(0);
        ConfigurationRun effectiveRunning = configurationRepository.recordedRuns.get(1);
        ConfigurationRun merged = configurationRepository.recordedRuns.get(2);
        assertTrue(effectiveRunning.primary(), "CG-11: effective-running is the primary read kind");
        assertTrue(!active.primary() && !merged.primary(), "active and merged are supplementary");
        assertEquals(effectiveRunning.rawHash(), effectiveRunning.canonicalHash(),
                "no CG-2 header to strip for a structured XML read: canonical hash equals raw hash");

        PaloAltoConfigStreamProcessor.Processed expected =
                PaloAltoConfigStreamProcessor.process(new GeneratedPanConfigInputStream(localOverrideCount, otherSourceCount));
        assertEquals(expected.index(), effectiveRunning.index(), "AC-1: the category index per vsys");
        assertEquals(expected.overrides(), effectiveRunning.overrides(), "AC-1: the override rows for src=local elements");
        assertEquals(localOverrideCount, effectiveRunning.overrides().size());
        assertTrue(effectiveRunning.overrides().stream().allMatch(o -> o.category().equals("address")));

        var effectiveRunningArtefact = configurationRepository.recordedArtefacts.get(1);
        assertEquals("gzip", effectiveRunningArtefact.compression());
        byte[] expectedBytes = new GeneratedPanConfigInputStream(localOverrideCount, otherSourceCount).readAllBytes();
        try (InputStream retrieved = artefactStore.retrieve(new ArtefactRef(effectiveRunningArtefact.artefactRef()),
                effectiveRunningArtefact.wrappedDataKey(), true)) {
            assertArrayEquals(expectedBytes, retrieved.readAllBytes(),
                    "AC-1: the gzip+encrypted artefact round-trips the untouched streamed bytes");
        }

        assertEquals(0, active.withheldLineCount());
        assertEquals(0, effectiveRunning.withheldLineCount());
        assertEquals(0, merged.withheldLineCount());
    }

    @Test
    void changedRunCarriesDeviationSummaryNamingChangedSectionsAndCounts(@TempDir Path tempDir) throws Exception {
        String rawConfigOld = checkPointRawConfiguration();
        // New configuration has one static ARP entry removed and one added with different IP
        StringBuilder textNew = new StringBuilder();
        textNew.append("#\n# Configuration of gw-a\n# Language version: 20.0\n#\n");
        for (int i = 0; i < 290; i++) { // 290 instead of 295 -> arp count changes
            textNew.append("set arp static-arp ip-address 10.0.").append(i / 256).append('.').append(i % 256)
                    .append(" hw-address 00:11:22:33:44:").append(String.format("%02x", i % 256)).append('\n');
        }
        for (int i = 0; i < 5; i++) {
            textNew.append("set user admin").append(i).append(" password-hash abcdef").append(i).append('\n');
        }
        String rawConfigNew = textNew.toString();

        Map<String, String> outputByCommandOld = Map.of(
                ConfigurationReadPlan.CP_SHOW_HOSTNAME, "gw-a\n",
                ConfigurationReadPlan.CP_SHOW_VERSION_ALL, "Version R81.20\n",
                ConfigurationReadPlan.CP_CPSTAT_OS_HW_INFO, "Model Quantum\n",
                ConfigurationReadPlan.CP_SHOW_CONFIGURATION, rawConfigOld);

        Map<String, String> outputByCommandNew = Map.of(
                ConfigurationReadPlan.CP_SHOW_HOSTNAME, "gw-a\n",
                ConfigurationReadPlan.CP_SHOW_VERSION_ALL, "Version R81.20\n",
                ConfigurationReadPlan.CP_CPSTAT_OS_HW_INFO, "Model Quantum\n",
                ConfigurationReadPlan.CP_SHOW_CONFIGURATION, rawConfigNew);

        ConfigurationJobExecutorFakes.FakeLeaseRepository leaseRepo =
                new ConfigurationJobExecutorFakes.FakeLeaseRepository(JOB_ID, LEASE_EPOCH, JobState.CLAIMED);
        ConfigurationJobExecutorFakes.FakeStepAttemptRepository attemptRepo =
                new ConfigurationJobExecutorFakes.FakeStepAttemptRepository();
        ConfigurationJobExecutorFakes.FakeDeviceEnrollmentReadPort devicePort =
                new ConfigurationJobExecutorFakes.FakeDeviceEnrollmentReadPort();
        ConfigurationJobExecutorFakes.FakeDeviceRepository deviceRepository =
                new ConfigurationJobExecutorFakes.FakeDeviceRepository();
        ConfigurationJobExecutorFakes.FakeDeviceConfigurationRepository configurationRepository =
                new ConfigurationJobExecutorFakes.FakeDeviceConfigurationRepository();
        ConfigurationJobExecutorFakes.FakeConfigurationNotificationRepository notificationRepository =
                new ConfigurationJobExecutorFakes.FakeConfigurationNotificationRepository();
        ArtefactStore artefactStore = newArtefactStore(tempDir);

        ScriptedCheckPointConfigTransport transportOld = new ScriptedCheckPointConfigTransport(outputByCommandOld);
        ConfigurationCapabilityExecutor capabilityExecutorOld = new ConfigurationCapabilityExecutor(transportOld,
                ref -> { throw new IllegalStateException("not used"); }, artefactStore, PanoramaCrossCheckPort.NONE);
        ConfigurationJobExecutor executorOld = new ConfigurationJobExecutor(leaseRepo, attemptRepo, devicePort,
                deviceRepository, configurationRepository, notificationRepository, capabilityExecutorOld,
                new RecordingManifestRepository(), testFingerprint(), tempDir.toString());

        ConfigurationRequest request =
                ConfigurationRequest.checkPoint(new ConnectionTarget("ep-1", "gw-a-host", 22), "cred-1", "trust-1");

        executorOld.execute(JOB_ID, LEASE_EPOCH, DEVICE_ID, request, false);
        assertEquals(1, configurationRepository.recordedRuns.size());
        assertEquals(ChangeState.FIRST_RUN, configurationRepository.recordedRuns.get(0).changeState());

        // Second run: changed configuration
        String job2 = "job-configuration-2";
        long leaseEpoch2 = 8L;
        ConfigurationJobExecutorFakes.FakeLeaseRepository leaseRepo2 =
                new ConfigurationJobExecutorFakes.FakeLeaseRepository(job2, leaseEpoch2, JobState.CLAIMED);
        ScriptedCheckPointConfigTransport transportNew = new ScriptedCheckPointConfigTransport(outputByCommandNew);
        ConfigurationCapabilityExecutor capabilityExecutorNew = new ConfigurationCapabilityExecutor(transportNew,
                ref -> { throw new IllegalStateException("not used"); }, artefactStore, PanoramaCrossCheckPort.NONE);
        ConfigurationJobExecutor executorNew = new ConfigurationJobExecutor(leaseRepo2, attemptRepo, devicePort,
                deviceRepository, configurationRepository, notificationRepository, capabilityExecutorNew,
                new RecordingManifestRepository(), testFingerprint(), tempDir.toString());

        JobOutcome outcome = executorNew.execute(job2, leaseEpoch2, DEVICE_ID, request, false);
        assertTrue(outcome instanceof JobOutcome.Completed);

        assertEquals(2, configurationRepository.recordedRuns.size());
        ConfigurationRun secondRun = configurationRepository.recordedRuns.get(1);
        assertEquals(ChangeState.CHANGED, secondRun.changeState());
        assertTrue(secondRun.deviationSummary().isPresent(), "changed run carries deviation summary");

        var summary = secondRun.deviationSummary().get();
        assertEquals(com.securityexpert.nexus.ui2.persistence.device.configuration.ConfigurationDeviationSummary.Status.COMPUTED,
                summary.status());
        assertEquals(1, summary.entries().size());
        var entry = summary.entries().get(0);
        assertEquals("physical", entry.context());
        assertEquals("arp", entry.section());
        assertEquals(com.securityexpert.nexus.ui2.persistence.device.configuration.ConfigurationDeviationEntry.DeviationKind.RECOUNTED,
                entry.kind());
        assertEquals(295, entry.oldCount());
        assertEquals(290, entry.newCount());
    }

    /** NXS-LOCAL-0170 BK-16: the manifest row every artefact now carries; this test only needs it to exist. */
    private static final class RecordingManifestRepository
            implements com.securityexpert.nexus.ui2.persistence.artefact.BackupArtefactManifestRepository {
        int recorded;

        @Override
        public void record(com.securityexpert.nexus.ui2.persistence.artefact.BackupArtefactManifestRecord manifest,
                String actorFingerprint, String actionId) {
            recorded++;
        }

        @Override
        public java.util.Optional<PlaintextDigestSummary> findLatestPlaintextDigest(String deviceId,
                String artefactClass) {
            return java.util.Optional.empty();
        }

        @Override
        public java.util.List<BackupArtefactSummary> findByDevice(String deviceId, String artefactClass) {
            return java.util.List.of();
        }

        @Override
        public java.util.List<BackupArtefactSummary> findAll(String artefactClass) {
            return java.util.List.of();
        }

        @Override
        public java.util.Optional<RetrievalManifest> findForRetrieval(String artefactId) {
            return java.util.Optional.empty();
        }
    }

    /** BK-16: the hostname is fingerprinted, never stored raw; any 32-byte key proves the shape. */
    private static com.securityexpert.nexus.ui2.platform.HostnameFingerprint testFingerprint() {
        byte[] key = new byte[32];
        java.util.Arrays.fill(key, (byte) 7);
        return com.securityexpert.nexus.ui2.platform.HostnameFingerprint.fromBase64Key(
                java.util.Base64.getEncoder().encodeToString(key));
    }


    /** Records every replace the executor asks for; a configured failure proves a failed write never fails the run. */
    private static final class RecordingAdminAccountRepository
            implements com.securityexpert.nexus.ui2.persistence.device.configuration.DeviceAdminAccountRepository {
        final List<com.securityexpert.nexus.ui2.persistence.device.configuration.AdminAccountSnapshot> snapshots =
                new java.util.ArrayList<>();
        final List<String> vendors = new java.util.ArrayList<>();
        final List<String> deviceIds = new java.util.ArrayList<>();
        boolean fail;

        @Override
        public void replace(String deviceId, String vendor,
                com.securityexpert.nexus.ui2.persistence.device.configuration.AdminAccountSnapshot snapshot,
                java.time.Instant collectedAt, String actorFingerprint, String actionId) {
            if (fail) throw new IllegalStateException("synthetic store failure");
            deviceIds.add(deviceId);
            vendors.add(vendor);
            snapshots.add(snapshot);
        }

        @Override
        public List<com.securityexpert.nexus.ui2.persistence.device.configuration.StoredAdminAccount> listAll() {
            return List.of();
        }

        @Override
        public List<com.securityexpert.nexus.ui2.persistence.device.configuration.StoredAdminAccount> listForDevice(String id) {
            return List.of();
        }
    }

    private JobOutcome checkPointCollectWithAdminStore(Path tempDir, RecordingAdminAccountRepository admins) throws Exception {
        String rawConfig = checkPointRawConfiguration() + "add user synthetic-gaia uid 0 homedir /home/synthetic-gaia\n"
                + "add rba user synthetic-gaia roles adminRole\n";
        Map<String, String> outputByCommand = Map.of(
                ConfigurationReadPlan.CP_SHOW_HOSTNAME, "gw-a\n",
                ConfigurationReadPlan.CP_SHOW_VERSION_ALL, "Version R81.20\n",
                ConfigurationReadPlan.CP_CPSTAT_OS_HW_INFO, "Model Quantum\n",
                ConfigurationReadPlan.CP_SHOW_CONFIGURATION, rawConfig);
        ConfigurationCapabilityExecutor capabilityExecutor = new ConfigurationCapabilityExecutor(
                new ScriptedCheckPointConfigTransport(outputByCommand), ref -> { throw new IllegalStateException("not used"); },
                newArtefactStore(tempDir), PanoramaCrossCheckPort.NONE);
        ConfigurationJobExecutor executor = new ConfigurationJobExecutor(
                new ConfigurationJobExecutorFakes.FakeLeaseRepository(JOB_ID, LEASE_EPOCH, JobState.CLAIMED),
                new ConfigurationJobExecutorFakes.FakeStepAttemptRepository(),
                new ConfigurationJobExecutorFakes.FakeDeviceEnrollmentReadPort(),
                new ConfigurationJobExecutorFakes.FakeDeviceRepository(),
                new ConfigurationJobExecutorFakes.FakeDeviceConfigurationRepository(),
                new ConfigurationJobExecutorFakes.FakeConfigurationNotificationRepository(), capabilityExecutor,
                new RecordingManifestRepository(), testFingerprint(), tempDir.toString())
                .withAdminAccountRepository(admins);
        return executor.execute(JOB_ID, LEASE_EPOCH, DEVICE_ID,
                ConfigurationRequest.checkPoint(new ConnectionTarget("ep-1", "gw-a-host", 22), "cred-1", "trust-1"), false);
    }

    @Test
    void aCollectionReplacesTheDevicesParsedAdministratorAccountsAndNeverStoresAHash(@TempDir Path tempDir) throws Exception {
        RecordingAdminAccountRepository admins = new RecordingAdminAccountRepository();
        assertTrue(checkPointCollectWithAdminStore(tempDir, admins) instanceof JobOutcome.Completed);
        assertEquals(List.of(DEVICE_ID), admins.deviceIds);
        assertEquals(List.of("check_point"), admins.vendors);
        var snapshot = admins.snapshots.get(0);
        assertEquals("GAIA_USER", snapshot.source());
        assertEquals(6, snapshot.accounts().size(), "five password-hash users and one added user");
        assertTrue(snapshot.accounts().stream().anyMatch(a -> a.accountName().equals("synthetic-gaia")
                && a.role().equals("adminRole")));
        assertFalse(snapshot.accounts().toString().contains("abcdef"), "no password hash value is stored");
    }

    @Test
    void aFailedAdministratorAccountWriteNeverFailsTheConfigurationRun(@TempDir Path tempDir) throws Exception {
        RecordingAdminAccountRepository admins = new RecordingAdminAccountRepository();
        admins.fail = true;
        assertTrue(checkPointCollectWithAdminStore(tempDir, admins) instanceof JobOutcome.Completed,
                "derived data: the configuration evidence is already stored");
    }
}
