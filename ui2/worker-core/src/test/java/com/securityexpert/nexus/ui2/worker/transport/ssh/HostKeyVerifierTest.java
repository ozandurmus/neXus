package com.securityexpert.nexus.ui2.worker.transport.ssh;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Optional;

import org.junit.jupiter.api.Test;

/**
 * Contract §5 / AC-10 / §8 test 11's non-container-provable half: host-key
 * trust is a pure, always-definite decision (never accept-any; trust on first
 * use only where the resolver allows it, and refused when the first-use key
 * cannot be recorded -- PO 2026-12-15, M-03). The container-hosted-endpoint half (a real TCP
 * handshake presenting an untrusted key) is the disabled placeholder
 * {@code SshExecTrustRuleRejectsUntrustedHostKeyTest} in {@code
 * integration-tests}.
 */
class HostKeyVerifierTest {

    @Test
    void aMatchingFingerprintIsTrusted() {
        HostKeyVerifier verifier = new HostKeyVerifier(trustRuleRef -> Optional.of("aa:bb:cc"));
        assertTrue(verifier.isTrusted("trust-1", "aa:bb:cc"));
    }

    @Test
    void aMismatchedFingerprintIsRejectedNeverAmbiguous() {
        HostKeyVerifier verifier = new HostKeyVerifier(trustRuleRef -> Optional.of("aa:bb:cc"));
        assertFalse(verifier.isTrusted("trust-1", "unexpected-fingerprint"));
    }

    @Test
    void anUnregisteredTrustRuleIsRejectedNeverAcceptAny() {
        // The adapter never defaults to accept-any. An unregistered trust
        // rule (first use not allowed) must fail closed, not be treated as
        // "no rule, so allow."
        HostKeyVerifier verifier = new HostKeyVerifier(trustRuleRef -> Optional.empty());
        assertFalse(verifier.isTrusted("unregistered-trust-rule", "any-fingerprint-at-all"));
    }

    @Test
    void aCaseOrPartialMatchIsNeverTrusted() {
        HostKeyVerifier verifier = new HostKeyVerifier(trustRuleRef -> Optional.of("AA:BB:CC"));
        assertFalse(verifier.isTrusted("trust-1", "aa:bb:cc"), "fingerprint comparison must be exact, never "
                + "case-insensitive or partial");
    }

    @Test
    void blankOrNullInputsAreRejected() {
        HostKeyVerifier verifier = new HostKeyVerifier(trustRuleRef -> Optional.of("aa:bb:cc"));
        assertFalse(verifier.isTrusted(null, "aa:bb:cc"));
        assertFalse(verifier.isTrusted("", "aa:bb:cc"));
        assertFalse(verifier.isTrusted("   ", "aa:bb:cc"));
        assertFalse(verifier.isTrusted("trust-1", null));
        assertFalse(verifier.isTrusted("trust-1", ""));
        assertFalse(verifier.isTrusted("trust-1", "   "));
        org.junit.jupiter.api.Assertions.assertEquals(HostKeyVerifier.Decision.MISSING,
                verifier.verify("trust-1", "host", 22, "ssh-rsa", ""));
    }

    @Test
    void blankExpectedFingerprintNeverMatches() {
        HostKeyVerifier verifier = new HostKeyVerifier(trustRuleRef -> Optional.of(""));
        assertFalse(verifier.isTrusted("trust-1", ""));
        assertFalse(verifier.isTrusted("trust-1", "aa:bb:cc"));
        org.junit.jupiter.api.Assertions.assertEquals(HostKeyVerifier.Decision.MISSING,
                verifier.verify("trust-1", "host", 22, "ssh-rsa", ""));
    }

    @Test
    void verifyReturnsMismatchOnFingerprintDifference() {
        HostKeyVerifier verifier = new HostKeyVerifier(trustRuleRef -> Optional.of("expected-fp"));
        org.junit.jupiter.api.Assertions.assertEquals(HostKeyVerifier.Decision.MISMATCH,
                verifier.verify("trust-1", "host", 22, "ssh-rsa", "different-fp"));
    }

    /** First-use resolver over an in-memory store; {@code recordResult} models whether recording succeeds. */
    private static final class FirstUseResolver implements TrustRuleResolver {
        String recorded;
        int recordCalls;
        final boolean recordResult;
        FirstUseResolver(boolean recordResult) { this.recordResult = recordResult; }
        @Override public Optional<String> resolveExpectedFingerprint(String ref) { return Optional.ofNullable(recorded); }
        @Override public boolean allowTrustOnFirstUse(String ref, String host, int port) { return true; }
        @Override public boolean recordTrustOnFirstUse(String host, int port, String algorithm, String fingerprint) {
            recordCalls++;
            if (!recordResult) return false;
            recorded = fingerprint;
            return true;
        }
    }

    @Test
    void firstUseIsAcceptedAndRecordedWhenRecordingSucceeds() {
        FirstUseResolver resolver = new FirstUseResolver(true);
        HostKeyVerifier verifier = new HostKeyVerifier(resolver);
        assertEquals(HostKeyVerifier.Decision.MATCH, verifier.verify("ref", "192.0.2.10", 22, "ssh-rsa", "fp-1"));
        assertEquals("fp-1", resolver.recorded);
        // The recorded key now matches; a changed key is refused.
        assertEquals(HostKeyVerifier.Decision.MATCH, verifier.verify("ref", "192.0.2.10", 22, "ssh-rsa", "fp-1"));
        assertEquals(HostKeyVerifier.Decision.MISMATCH, verifier.verify("ref", "192.0.2.10", 22, "ssh-rsa", "fp-2"));
        assertEquals(1, resolver.recordCalls);
    }

    @Test
    void firstUseIsRefusedWhenTheKeyCannotBeRecorded() {
        FirstUseResolver resolver = new FirstUseResolver(false);
        HostKeyVerifier verifier = new HostKeyVerifier(resolver);
        assertEquals(HostKeyVerifier.Decision.ENROLLMENT_FAILED,
                verifier.verify("ref", "192.0.2.10", 22, "ssh-rsa", "fp-1"));
        assertFalse(verifier.isTrusted("ref", "192.0.2.10", 22, "ssh-rsa", "fp-1"));
        assertNull(resolver.recorded, "nothing is marked trusted");
        assertEquals(HostKeyVerifier.Decision.ENROLLMENT_FAILED,
                verifier.verify("ref", "192.0.2.10", 22, "ssh-rsa", "fp-1"));
    }

    @Test
    void firstUseIsRefusedWhenRecordingThrows() {
        HostKeyVerifier verifier = new HostKeyVerifier(new TrustRuleResolver() {
            @Override public Optional<String> resolveExpectedFingerprint(String ref) { return Optional.empty(); }
            @Override public boolean allowTrustOnFirstUse(String ref, String host, int port) { return true; }
            @Override public boolean recordTrustOnFirstUse(String host, int port, String algorithm, String fingerprint) {
                throw new IllegalStateException("store down");
            }
        });
        assertEquals(HostKeyVerifier.Decision.ENROLLMENT_FAILED,
                verifier.verify("ref", "192.0.2.10", 22, "ssh-rsa", "fp-1"));
    }
}
