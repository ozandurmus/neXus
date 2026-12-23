package com.securityexpert.nexus.ui2.worker.transport.ssh;

import java.util.Optional;

/**
 * Resolves a capability's {@code trust_rule_ref} to the expected host key
 * fingerprint (contract §5: "verifies the host key against the
 * capability's trust_rule_ref before any command is sent"). {@code empty}
 * means no trust rule is registered for this ref -- {@link
 * HostKeyVerifier} treats that as a definite rejection (fail-closed,
 * never accept-any), never as "skip verification" -- unless the resolver
 * explicitly allows trust on first use for that endpoint (PO-approved), in
 * which case the first key is recorded and accepted only if recording it
 * succeeded.
 */
public interface TrustRuleResolver {

    Optional<String> resolveExpectedFingerprint(String trustRuleRef);

    default Optional<String> resolveExpectedFingerprint(String ref, String host, int port, String algorithm) {
        return resolveExpectedFingerprint(ref);
    }

    /** Empty means the existing enrolled-device policy; an empty list refuses discovery before credentials. */
    default Optional<java.util.List<String>> authorizedAlgorithms(String ref, String host, int port) {
        return Optional.empty();
    }

    /**
     * The fingerprint recorded for this endpoint under another key algorithm, asked only when nothing is recorded under
     * {@code algorithm}. Present means the endpoint's key changed: it is not a first use.
     */
    default Optional<String> recordedUnderOtherAlgorithm(String ref, String host, int port, String algorithm) {
        return Optional.empty();
    }

    default boolean allowTrustOnFirstUse(String ref, String host, int port) {
        return false;
    }

    /**
     * Records the first-use key. Returns {@code true} only when the key is now
     * durably recorded; {@code false} (default: nothing recorded) makes the
     * verifier refuse the connection.
     */
    default boolean recordTrustOnFirstUse(String host, int port, String algorithm, String fingerprint) {
        return false;
    }
}
