package com.securityexpert.nexus.ui2.worker.transport.ssh;

import java.util.Optional;

/**
 * Pure host-key trust decision (contract §5, AC-10, test 11). Deliberately
 * independent of JSch/any real socket -- the property this class embodies
 * ("never accept-any, always a definite yes/no") is provable without a
 * network connection. Trust on first use is PO-approved behaviour and stays:
 * when the resolver allows it for the endpoint and no key is recorded yet,
 * the presented key is recorded and accepted -- but only if recording it
 * succeeded (PO 2026-12-15, M-03). A first-use key that could not be recorded
 * is refused ({@link Decision#ENROLLMENT_FAILED}), because accepting it would
 * make every later connection first use again. That is exactly
 * what {@code SshExecTrustRuleRejectsUntrustedHostKeyTest}'s non-container
 * half proves; the container-hosted-endpoint half (an actual TCP
 * handshake against an untrusted key) is the disabled placeholder.
 */
public final class HostKeyVerifier {

    /**
     * {@code ENROLLMENT_FAILED}: first use was allowed but the key could not be
     * recorded; the connection is refused and nothing is marked trusted.
     */
    public enum Decision { MATCH, MISMATCH, MISSING, ENROLLMENT_FAILED }

    private final TrustRuleResolver trustRuleResolver;

    public HostKeyVerifier(TrustRuleResolver trustRuleResolver) {
        this.trustRuleResolver = java.util.Objects.requireNonNull(trustRuleResolver, "trustRuleResolver");
    }

    /**
     * @return {@code true} only when the decision is {@code MATCH}: a recorded
     *         key equals the presented fingerprint exactly (never partial or
     *         case-insensitive), or first use was allowed and the key was
     *         recorded. Never {@code true} for an unregistered rule when first
     *         use is not allowed, or when recording the first-use key failed.
     */
    public boolean isTrusted(String ref, String host, int port, String algorithm, String presentedFingerprint) {
        return verify(ref, host, port, algorithm, presentedFingerprint) == Decision.MATCH;
    }

    public Decision verify(String ref, String host, int port, String algorithm, String presentedFingerprint) {
        if (ref == null || ref.isBlank() || presentedFingerprint == null || presentedFingerprint.isBlank()) {
            return Decision.MISSING;
        }
        Optional<String> expected = trustRuleResolver.resolveExpectedFingerprint(ref, host, port, algorithm);
        if (expected.isPresent() && !expected.get().isBlank()) {
            return expected.get().equals(presentedFingerprint) ? Decision.MATCH : Decision.MISMATCH;
        }
        if (trustRuleResolver.allowTrustOnFirstUse(ref, host, port)) {
            // PO 2026-12-23: a key recorded under another algorithm makes this a changed key, never a first use.
            if (trustRuleResolver.recordedUnderOtherAlgorithm(ref, host, port, algorithm).isPresent()) {
                return Decision.MISMATCH;
            }
            boolean recorded;
            try {
                recorded = trustRuleResolver.recordTrustOnFirstUse(host, port, algorithm, presentedFingerprint);
            } catch (RuntimeException e) {
                recorded = false;
            }
            return recorded ? Decision.MATCH : Decision.ENROLLMENT_FAILED;
        }
        return Decision.MISSING;
    }

    public boolean isTrusted(String trustRuleRef, String presentedFingerprint) {
        if (trustRuleRef == null || trustRuleRef.isBlank() || presentedFingerprint == null || presentedFingerprint.isBlank()) {
            return false;
        }
        Optional<String> expected = trustRuleResolver.resolveExpectedFingerprint(trustRuleRef);
        return expected.isPresent() && !expected.get().isBlank() && expected.get().equals(presentedFingerprint);
    }
}
