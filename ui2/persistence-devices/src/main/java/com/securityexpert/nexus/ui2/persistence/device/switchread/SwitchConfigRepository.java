package com.securityexpert.nexus.ui2.persistence.device.switchread;

import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * The stored versions of a switch's configuration text (V445; PO_DECISION_RECORD_2026_12_24_SWITCH_CONFIGURATION_TEXT). One row
 * points at one encrypted artefact; no row holds any of the text. A read that returns the same text adds no version and only
 * moves {@code lastReadAt}.
 */
public interface SwitchConfigRepository {

    /**
     * @param contentSha256 SHA-256 of the text without its per-read header lines: equal means the same configuration
     * @param firstReadAt   the read that first returned this text
     * @param lastReadAt    the newest read that returned it
     */
    record Version(String versionId, String deviceId, String jobId, String artefactRef, byte[] wrappedDataKey, String keyId,
            String contentSha256, long plaintextBytes, int lineCount, Instant firstReadAt, Instant lastReadAt) {
        public Version {
            Objects.requireNonNull(versionId, "versionId");
            Objects.requireNonNull(deviceId, "deviceId");
            Objects.requireNonNull(artefactRef, "artefactRef");
            Objects.requireNonNull(wrappedDataKey, "wrappedDataKey");
            Objects.requireNonNull(contentSha256, "contentSha256");
            Objects.requireNonNull(firstReadAt, "firstReadAt");
            Objects.requireNonNull(lastReadAt, "lastReadAt");
        }

        /** Never the wrapped key. */
        @Override public String toString() {
            return "Version[" + versionId + ", lines=" + lineCount + ", bytes=" + plaintextBytes + "]";
        }
    }

    /** The newest version first. */
    List<Version> versions(String deviceId);

    default Optional<Version> latest(String deviceId) {
        return versions(deviceId).stream().findFirst();
    }

    void add(Version version);

    /** The same text was read again. */
    void seenAgain(String versionId, Instant readAt);

    void delete(String versionId);

    /** The newest job of the given types for one device: its state and closed reason code. */
    record LastJob(String jobType, String state, Optional<String> reason) {
    }

    Optional<LastJob> lastJob(String deviceId, List<String> jobTypes);

    /** Every registered Cisco NX-OS switch, whatever its state: the approval of the text read covers exactly one. */
    int registeredSwitches();
}
