package com.securityexpert.nexus.ui2.worker.transport.ssh;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.jcraft.jsch.HostKeyRepository;
import com.jcraft.jsch.JSchException;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectResult;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectionTarget;
import com.securityexpert.nexus.ui2.persistence.discovery.ManagementEndpointSshTrustRepository;
import com.securityexpert.nexus.ui2.persistence.discovery.SshHostKeyPolicyStore;
import com.securityexpert.nexus.ui2.persistence.runtime.EndpointAdmissionRepository.Owner;
import com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime;

/**
 * The read-only jobs' transport (PO 2026-12-23): derived-only output, the normal transport's first-use setting and the
 * host-key policy, driven through the key-exchange hook. No socket or device; synthetic names and 192.0.2.x only.
 */
class ReadOnlyTransportHostKeyTest {
    private static final String HOST = "192.0.2.10";
    private static final String REF = PersistedManagementEndpointTrustResolver.scopeRef(HOST, 22);
    private static final ConnectionTarget TARGET = new ConnectionTarget("endpoint-fixture", HOST, 22);
    private static final byte[] ED25519 = key("ssh-ed25519", 1);
    private static final byte[] ED25519_CHANGED = key("ssh-ed25519", 2);
    private static final byte[] RSA = key("ssh-rsa", 3);

    /** One pin per algorithm, as the table's unique index enforces. */
    private static final class Pins implements ManagementEndpointSshTrustRepository {
        final Map<String, String> active = new LinkedHashMap<>();
        final List<String> enrolled = new ArrayList<>();
        public Optional<String> findActiveFingerprint(String address, int port, String algorithm) {
            return HOST.equals(address) && port == 22 ? Optional.ofNullable(active.get(algorithm)) : Optional.empty();
        }
        public List<String> findActiveAlgorithms(String address, int port) {
            return HOST.equals(address) && port == 22 ? List.copyOf(active.keySet()) : List.of();
        }
        public boolean enroll(String a, int p, String algorithm, String fingerprint, String actor, Instant at, boolean re) {
            if (active.containsKey(algorithm) != re) return false;
            active.put(algorithm, fingerprint);
            enrolled.add(algorithm + " " + fingerprint + " " + actor);
            return true;
        }
    }

    private record Checked(int answer, String failure) {}

    private static Checked check(Pins pins, SshHostKeyPolicyStore policy, boolean allowTofu, byte[] key) {
        var transport = new SshExecTransport(ref -> null,
                new PersistedManagementEndpointTrustResolver(pins, ref -> Optional.empty(), allowTofu), true, policy);
        String[] failure = new String[1];
        try (var scope = EndpointRuntime.open(new Owner("job-fixture", 1, null, 0, "diagnostic", "worker-fixture", 1,
                "INVENTORY", false))) {
            return new Checked(transport.trustedOnlyRepository(REF, TARGET, failure, new boolean[1]).check(HOST, key),
                    failure[0]);
        }
    }

    private static SshHostKeyPolicyStore policy(boolean warn) {
        var policy = mock(SshHostKeyPolicyStore.class);
        when(policy.observe(anyString(), anyLong(), anyBoolean(), anyString(), anyString(), anyInt(), anyString(), anyString(),
                anyString())).thenReturn(warn);
        return policy;
    }

    @Test
    void theFirstKeyIsAcceptedAndRecordedOnceWithItsRealAlgorithm() {
        for (byte[] presented : new byte[][] {ED25519, RSA, key("ecdsa-sha2-nistp256", 4)}) {
            var pins = new Pins();
            var policy = policy(true);
            assertEquals(HostKeyRepository.OK, check(pins, policy, true, presented).answer());
            assertEquals(HostKeyRepository.OK, check(pins, policy, true, presented).answer());
            assertEquals(List.of(algorithm(presented) + " " + fingerprint(presented) + " system_auto_enroll"), pins.enrolled);
            verify(policy).recordPinnedComparison("job-fixture", 1, "endpoint-fixture", true);
            verify(policy).recordPinnedComparison("job-fixture", 1, "endpoint-fixture", false);
        }
    }

    @Test
    void withFirstUseSwitchedOffNothingIsRecorded() {
        var pins = new Pins();
        var policy = policy(true);
        assertEquals(new Checked(HostKeyRepository.NOT_INCLUDED, "TRUST_ENTRY_MISSING"), check(pins, policy, false, ED25519));
        assertTrue(pins.enrolled.isEmpty());
        verifyNoInteractions(policy);
    }

    @Test
    void aChangedKeyIsObservedAndWarnModeConnectsWhileStrictRefuses() {
        for (byte[] changed : new byte[][] {ED25519_CHANGED, RSA}) { // the same algorithm, and another one
            for (boolean warn : new boolean[] {true, false}) {
                var pins = new Pins();
                pins.active.put("ssh-ed25519", fingerprint(ED25519));
                var policy = policy(warn);
                Checked checked = check(pins, policy, true, changed);
                assertEquals(warn ? HostKeyRepository.OK : HostKeyRepository.NOT_INCLUDED, checked.answer());
                assertEquals(warn ? null : "host_key_mismatch: " + fingerprint(changed), checked.failure());
                verify(policy).observe(eq("job-fixture"), eq(1L), eq(false), eq("endpoint-fixture"), eq(HOST), eq(22),
                        eq(algorithm(changed)), eq(fingerprint(changed)), eq(fingerprint(ED25519)));
                assertEquals(Map.of("ssh-ed25519", fingerprint(ED25519)), pins.active, "a warned change never replaces or adds a pin");
                assertTrue(pins.enrolled.isEmpty());
            }
        }
    }

    @Test
    void anotherAlgorithmWithoutFirstUseStaysAMissingEntry() {
        var pins = new Pins();
        pins.active.put("ssh-ed25519", fingerprint(ED25519));
        var policy = policy(true);
        assertEquals(new Checked(HostKeyRepository.NOT_INCLUDED, "TRUST_ENTRY_MISSING"), check(pins, policy, false, RSA));
        verifyNoInteractions(policy);
    }

    @Test
    void theLoserOfTwoFirstContactsIsRefusedAndRecordsNothing() {
        // Both found no pin; the store admits one insert per endpoint and algorithm, so the second enroll is refused.
        var recorded = new ArrayList<String>();
        ManagementEndpointSshTrustRepository raced = new ManagementEndpointSshTrustRepository() {
            public Optional<String> findActiveFingerprint(String address, int port, String algorithm) { return Optional.empty(); }
            public List<String> findActiveAlgorithms(String address, int port) { return List.of(); }
            public boolean enroll(String a, int p, String algorithm, String fingerprint, String actor, Instant at, boolean re) {
                if (!recorded.isEmpty()) return false;
                return recorded.add(fingerprint);
            }
        };
        var verifier = new HostKeyVerifier(new PersistedManagementEndpointTrustResolver(raced, ref -> Optional.empty(), true));
        assertEquals(HostKeyVerifier.Decision.MATCH, verifier.verify(REF, HOST, 22, "ssh-ed25519", fingerprint(ED25519)));
        assertEquals(HostKeyVerifier.Decision.ENROLLMENT_FAILED,
                verifier.verify(REF, HOST, 22, "ssh-ed25519", fingerprint(ED25519)));
        assertEquals(List.of(fingerprint(ED25519)), recorded);
    }

    @Test
    void aRefusedCredentialOnATrustedKeyIsAuthFailedWithTheLibrarysFullMessage() {
        var result = SshExecTransport.discoveryFailure(
                new JSchException("Auth fail for methods 'publickey,keyboard-interactive,password'"), null, true);
        assertEquals("AUTH_FAILED", assertInstanceOf(ConnectResult.AuthenticationFailed.class, result).reason());
        var untrusted = SshExecTransport.discoveryFailure(new JSchException("Auth fail for methods 'password'"), null, false);
        assertEquals("NOT_EVALUABLE", assertInstanceOf(ConnectResult.AuthenticationFailed.class, untrusted).reason());
    }

    private static byte[] key(String algorithm, int filler) {
        try {
            var bytes = new ByteArrayOutputStream();
            var out = new DataOutputStream(bytes);
            byte[] name = algorithm.getBytes(StandardCharsets.US_ASCII);
            out.writeInt(name.length);
            out.write(name);
            byte[] body = new byte[32];
            body[0] = (byte) filler;
            out.writeInt(body.length);
            out.write(body);
            return bytes.toByteArray();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static String algorithm(byte[] key) {
        return new String(key, 4, key[3], StandardCharsets.US_ASCII);
    }

    private static String fingerprint(byte[] key) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(key));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
