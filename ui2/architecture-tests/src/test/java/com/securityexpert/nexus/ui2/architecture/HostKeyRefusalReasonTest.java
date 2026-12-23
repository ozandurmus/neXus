package com.securityexpert.nexus.ui2.architecture;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.lang.reflect.Method;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.jobs.transport.ConnectResult;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectionTarget;
import com.securityexpert.nexus.ui2.persistence.discovery.ManagementEndpointSshTrustRepository;
import com.securityexpert.nexus.ui2.worker.transport.ssh.PersistedManagementEndpointTrustResolver;
import com.securityexpert.nexus.ui2.worker.transport.ssh.SshExecTransport;

/**
 * The notification router must recognise the host key refusal reasons the workers really write: they are built here by the
 * transport and the executors themselves. This module is the one that sees both sides.
 */
class HostKeyRefusalReasonTest {
    private static final String HOST = "192.0.2.10";

    private static boolean transportFailure(String reason) throws Exception {
        Method method = Class.forName("com.securityexpert.nexus.ui2.service.notification.NotificationMailRouter")
                .getDeclaredMethod("transportFailure", String.class);
        method.setAccessible(true);
        return (boolean) method.invoke(null, reason);
    }

    /** The transport's own reason for a presented key that differs from the recorded one. */
    private static String transportMismatchReason() throws Exception {
        ManagementEndpointSshTrustRepository pins = new ManagementEndpointSshTrustRepository() {
            public Optional<String> findActiveFingerprint(String address, int port, String algorithm) {
                return Optional.of("0".repeat(64));
            }
            public List<String> findActiveAlgorithms(String address, int port) {
                return List.of("ssh-ed25519");
            }
            public boolean enroll(String a, int p, String algorithm, String fingerprint, String actor, Instant at, boolean re) {
                return false;
            }
        };
        var transport = new SshExecTransport(ref -> null,
                new PersistedManagementEndpointTrustResolver(pins, ref -> Optional.empty(), false));
        Method method = SshExecTransport.class.getDeclaredMethod("trustedOnlyRepository", String.class,
                ConnectionTarget.class, String[].class, boolean[].class);
        method.setAccessible(true);
        String[] failure = new String[1];
        // The JSch interface is not on this module's compile classpath.
        Object repository = method.invoke(transport,
                PersistedManagementEndpointTrustResolver.scopeRef(HOST, 22),
                new ConnectionTarget("endpoint-fixture", HOST, 22), failure, new boolean[1]);
        Class.forName("com.jcraft.jsch.HostKeyRepository").getMethod("check", String.class, byte[].class)
                .invoke(repository, HOST, key());
        return failure[0];
    }

    private static byte[] key() throws IOException {
        var out = new ByteArrayOutputStream();
        var data = new DataOutputStream(out);
        byte[] type = "ssh-ed25519".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        data.writeInt(type.length);
        data.write(type);
        data.writeInt(32);
        data.write(new byte[32]);
        return out.toByteArray();
    }

    @Test
    void everyExecutorsHostKeyRefusalIsNotATransportFailure() throws Exception {
        String mismatch = transportMismatchReason();
        assertTrue(mismatch.startsWith("host_key_mismatch:"), mismatch);
        for (String executor : List.of("inventory.InventoryCapabilityExecutor", "configuration.ConfigurationCapabilityExecutor",
                "backup.BackupCapabilityExecutor", "confirm.ConfirmCapabilityExecutor")) {
            Method describe = Class.forName("com.securityexpert.nexus.ui2.worker." + executor)
                    .getDeclaredMethod("describeConnect", ConnectResult.class);
            describe.setAccessible(true);
            for (String reason : List.of(mismatch, "TRUST_ENTRY_MISSING", "HOST_KEY_MISMATCH", "HOST_KEY_REJECTED")) {
                String written = (String) describe.invoke(null, new ConnectResult.HostKeyRejected(reason));
                // The job executors prefix a connect refusal with "connect_failed: ", which alone reads as transport.
                assertFalse(transportFailure("connect_failed: " + written), executor + ": " + written);
            }
            String timedOut = (String) describe.invoke(null, new ConnectResult.TimedOut("connect timed out"));
            assertTrue(transportFailure("connect_failed: " + timedOut), executor);
        }
    }
}
