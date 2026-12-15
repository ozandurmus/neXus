package com.securityexpert.nexus.ui2.service.supportbundle.upload;

/**
 * The host keys a destination presented. {@link #changedSinceRecorded} is asked before the password is sent and refuses a key
 * that differs from the recorded one (Mythos M-06, PO 2026-12-15); a first sight is accepted and {@link #record}ed afterwards.
 */
@FunctionalInterface
public interface HostKeyLog {
    /** @return true when this destination had a different key on record (a change worth a warning) */
    boolean record(String host, int port, String keyType, String fingerprintSha256);

    /**
     * Read only, asked during the key exchange before any authentication: true when a different key is on record for this
     * destination and this one was never seen. The default says false because a log that keeps nothing cannot compare;
     * every log that persists keys must override it.
     */
    default boolean changedSinceRecorded(String host, int port, String fingerprintSha256) {
        return false;
    }
}
