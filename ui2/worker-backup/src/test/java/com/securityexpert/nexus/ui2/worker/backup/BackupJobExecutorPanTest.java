package com.securityexpert.nexus.ui2.worker.backup;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.admission.BackupCapabilityIds;
import com.securityexpert.nexus.ui2.jobs.executor.JobOutcome;
import com.securityexpert.nexus.ui2.jobs.transport.ApiTarget;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectResult;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectSpec;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectionTarget;
import com.securityexpert.nexus.ui2.jobs.transport.DeviceTransport;
import com.securityexpert.nexus.ui2.jobs.transport.ExecResult;
import com.securityexpert.nexus.ui2.jobs.transport.ExecSpec;
import com.securityexpert.nexus.ui2.jobs.transport.FetchResult;
import com.securityexpert.nexus.ui2.jobs.transport.FetchSpec;
import com.securityexpert.nexus.ui2.jobs.transport.TransportSession;
import com.securityexpert.nexus.ui2.jobs.transport.XmlApiResult;
import com.securityexpert.nexus.ui2.jobs.transport.XmlApiSpec;
import com.securityexpert.nexus.ui2.jobs.transport.XmlApiStreamHandler;
import com.securityexpert.nexus.ui2.jobs.transport.XmlApiStreamOutcome;
import com.securityexpert.nexus.ui2.persistence.artefact.CredentialFailureAlertRepository;
import com.securityexpert.nexus.ui2.persistence.artefact.FileArtefactStore;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.EndpointRecord;
import com.securityexpert.nexus.ui2.platform.ArtefactStoreCipher;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.platform.HostnameFingerprint;
import com.securityexpert.nexus.ui2.worker.backup.diff.SemanticDeviationEngine;
import com.securityexpert.nexus.ui2.worker.backup.pan.PaloAltoBackupExecutor;
import com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialMaterial;

/**
 * The Palo Alto branch of {@link BackupJobExecutor}: the XML API target it builds keeps the endpoint's configured port,
 * and a rejected SSH sign-in reaches the credential failure alert of the device's own credential.
 */
class BackupJobExecutorPanTest {

    private static final String JOB_ID = "job-pan-1";
    private static final long LEASE_EPOCH = 1L;
    private static final String DEVICE_ID = "device-fw-tango-04";
    private static final String DEVICE_CREDENTIAL = "cred-device-1";
    private static final String BACKUP_CREDENTIAL = "cred-backup-1";
    private static final byte[] GZIP_ARCHIVE = {(byte) 0x1f, (byte) 0x8b, 8, 0, 0, 0, 0, 0, 0, 3, 1, 2, 3};

    private static final class ScriptedTransport implements DeviceTransport {
        final List<ApiTarget> apiTargets = new ArrayList<>();
        final List<ConnectionTarget> sshTargets = new ArrayList<>();
        ConnectResult sshResult = new ConnectResult.AuthenticationFailed("AUTH_FAILED");

        @Override public ConnectResult connect(ConnectionTarget target, ConnectSpec spec, Duration timeout) {
            sshTargets.add(target);
            return sshResult;
        }
        @Override public ExecResult execInteractive(TransportSession s, ExecSpec e, Duration d) {
            return "show config running".equals(e.command())
                    ? new ExecResult.Completed("set deviceconfig system hostname fw\n".repeat(6), 0)
                    : new ExecResult.ChannelFailed("empty output");
        }
        @Override public ExecResult exec(TransportSession s, ExecSpec e, Duration d) { throw new UnsupportedOperationException(); }
        @Override public FetchResult fetch(TransportSession s, FetchSpec f, Duration d) { throw new UnsupportedOperationException(); }
        @Override public void disconnect(TransportSession s) { }

        @Override public XmlApiResult xmlApiCall(ApiTarget target, XmlApiSpec spec, Duration timeout) {
            apiTargets.add(target);
            return new XmlApiResult.Completed(200, "keygen".equals(spec.type())
                    ? "<response status=\"success\"><result><key>K-1</key></result></response>"
                    : "<response status=\"success\"><result><config/></result></response>");
        }

        @Override public <T> XmlApiStreamOutcome<T> xmlApiCallStreaming(ApiTarget target, XmlApiSpec spec, Duration timeout,
                XmlApiStreamHandler<T> handler) {
            apiTargets.add(target);
            try {
                return new XmlApiStreamOutcome.Completed<>(200, handler.handle(new ByteArrayInputStream(GZIP_ARCHIVE)));
            } catch (IOException e) {
                return new XmlApiStreamOutcome.Failed<>(e.getMessage());
            }
        }
    }

    private static final class RecordingAlerts implements CredentialFailureAlertRepository {
        final List<String> failed = new ArrayList<>();
        final List<String> closed = new ArrayList<>();

        @Override public Recorded recordAuthenticationFailure(String credentialRef, String vendor, String jobId, String deviceId) {
            failed.add(credentialRef + "/" + vendor);
            return new Recorded(true, true, 1, 0, Optional.empty());
        }
        @Override public boolean closeOnSuccess(String credentialRef) {
            closed.add(credentialRef);
            return true;
        }
        @Override public boolean hasOpenAlert(String credentialRef) { return false; }
        @Override public int holdScheduledBackups(String credentialRef, String vendor, LocalDate day) { return 0; }
    }

    private record Run(JobOutcome outcome, ScriptedTransport transport, RecordingAlerts alerts,
            BackupJobExecutorFakes.FakeLeaseRepository lease) {
    }

    private static Run run(Path dir, String addressRef, String requestHost, String role, ConnectResult sshResult) {
        var lease = new BackupJobExecutorFakes.FakeLeaseRepository(JOB_ID, LEASE_EPOCH, JobState.CLAIMED);
        var devices = new BackupJobExecutorFakes.FakeDeviceRepository();
        devices.confirmFacts = Optional.of(BackupJobExecutorFakes.confirmFactsWithSoftwareVersion("11.1.0"));
        devices.deviceRecord = Optional.of(new DeviceRecord(DEVICE_ID, role, "palo_alto", "manual", Instant.EPOCH, false,
                DeviceEnrollmentState.ENROLLED, false, DEVICE_CREDENTIAL));
        devices.endpointRecord = Optional.of(new EndpointRecord("endpoint-1", DEVICE_ID, "pan_xml_api", addressRef, Instant.EPOCH));

        var transport = new ScriptedTransport();
        if (sshResult != null) transport.sshResult = sshResult;
        var store = new FileArtefactStore(dir, ArtefactStoreCipher.fromBase64Key(Base64.getEncoder().encodeToString(new byte[32])));
        var alerts = new RecordingAlerts();
        var executor = new BackupJobExecutor(lease, new BackupJobExecutorFakes.FakeStepAttemptRepository(),
                new BackupJobExecutorFakes.FakeDeviceEnrollmentReadPort(), devices,
                new BackupCapabilityExecutor(transport, store, 1L, Duration.ofMillis(5), Duration.ofSeconds(5)), null,
                new PaloAltoBackupExecutor(transport, store, ref -> new PanCredentialMaterial("backup-user", "pw".toCharArray())),
                new SemanticDeviationEngine(), new BackupJobExecutorFakes.FakeBackupArtefactManifestRepository(),
                new BackupJobExecutorFakes.FakeBackupEndpointEligibilityRepository(),
                HostnameFingerprint.fromBase64Key(Base64.getEncoder().encodeToString(new byte[32])), dir.toString())
                .withCredentialAlerts(alerts);
        // As the claim loop builds it: the SSH port (22 when the address names none) and the CP backup credential.
        var request = new BackupRequest(new ConnectionTarget("endpoint-1", requestHost, 22), Optional.of(BACKUP_CREDENTIAL), "trust-1");
        JobOutcome outcome = executor.execute(JOB_ID, LEASE_EPOCH, DEVICE_ID, request, BackupCapabilityIds.PAN_DEVICE_STATE_BACKUP);
        return new Run(outcome, transport, alerts, lease);
    }

    @Test
    void theApiTargetKeepsTheConfiguredPortAndSshStaysOnPort22(@TempDir Path dir) {
        // address_ref, request host (brackets removed), expected API base, expected SSH host
        String[][] cases = {
                {"192.0.2.10", "192.0.2.10", "192.0.2.10", "192.0.2.10"},
                {"192.0.2.10:443", "192.0.2.10", "192.0.2.10", "192.0.2.10"},
                {"192.0.2.10:8443", "192.0.2.10", "192.0.2.10:8443", "192.0.2.10"},
                {"https://fw-tango-04:8443/", "fw-tango-04", "fw-tango-04:8443", "fw-tango-04"},
                {"2001:db8::10", "2001:db8::10", "[2001:db8::10]", "2001:db8::10"},
                {"[2001:db8::10]:8443", "2001:db8::10", "[2001:db8::10]:8443", "2001:db8::10"},
        };
        for (String[] c : cases) {
            Run run = run(dir, c[0], c[1], "gateway", null);

            assertTrue(!run.transport().apiTargets.isEmpty(), c[0]);
            run.transport().apiTargets.forEach(target -> assertEquals(c[2], target.baseUrl(), c[0]));
            assertEquals(c[3], run.transport().sshTargets.get(0).host(), c[0]);
            assertEquals(22, run.transport().sshTargets.get(0).port(), c[0]);
        }
    }

    @Test
    void aRejectedSshSignInNamesItsClassAndAlertsOnTheDeviceCredential(@TempDir Path dir) {
        Run run = run(dir, "192.0.2.10", "192.0.2.10", "gateway", null);

        assertInstanceOf(JobOutcome.Failed.class, run.outcome());
        assertEquals("connect_failed: pan_set_config_unavailable: ssh connect: AUTH_FAILED", run.lease().lastTerminalReason);
        assertEquals(List.of(DEVICE_CREDENTIAL + "/palo_alto"), run.alerts().failed);
    }

    @Test
    void aTimedOutSshSignInRaisesNoCredentialAlert(@TempDir Path dir) {
        Run run = run(dir, "192.0.2.10", "192.0.2.10", "gateway", new ConnectResult.TimedOut());

        assertEquals("connect_failed: pan_set_config_unavailable: ssh connect: TIMEOUT", run.lease().lastTerminalReason);
        assertTrue(run.alerts().failed.isEmpty());
    }

    @Test
    void aPanoramaPartialBackupStillReportsTheRejectedSignIn(@TempDir Path dir) {
        Run run = run(dir, "192.0.2.10", "192.0.2.10", "management_server", null);

        assertEquals("partial: stored without running-config.set (ssh connect: AUTH_FAILED)", run.lease().lastTerminalReason);
        assertEquals(List.of(DEVICE_CREDENTIAL + "/palo_alto"), run.alerts().failed);
    }

    @Test
    void aCompletedBackupClosesTheAlertOfTheDeviceCredential(@TempDir Path dir) {
        Run run = run(dir, "192.0.2.10", "192.0.2.10", "gateway", new ConnectResult.Authenticated(() -> "ssh-1"));

        assertInstanceOf(JobOutcome.Completed.class, run.outcome());
        assertEquals(List.of(DEVICE_CREDENTIAL), run.alerts().closed);
        assertTrue(run.alerts().failed.isEmpty());
    }
}
