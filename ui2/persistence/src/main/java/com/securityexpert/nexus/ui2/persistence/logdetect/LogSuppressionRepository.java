package com.securityexpert.nexus.ui2.persistence.logdetect;

import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * The storage port of the log finding suppressions (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 7.3). A suppression is
 * a rule (a layer-A marker id or a layer-B template id) on a list of devices with a reason and an expiry. It never deletes
 * or rewrites a finding: the reading of a finding derives its state from the suppression row (see
 * {@link JooqLogDetectionRepository}), so an expired or revoked suppression stops holding a finding at the next read.
 */
public interface LogSuppressionRepository {
    String RULE_KIND_MARKER = "MARKER";
    String RULE_KIND_TEMPLATE = "TEMPLATE";

    /**
     * One suppression. {@code revokedAt} is null while it was never revoked; an expired one has {@code expiresAt} in the
     * past. The reasons are bounded operator text.
     */
    record SuppressionRow(String suppressionId, String ruleKind, String ruleKey, List<String> deviceIds, String reason,
            String createdBy, Instant createdAt, Instant expiresAt, Instant revokedAt, String revokedBy, String revokeReason) {
        public SuppressionRow {
            deviceIds = List.copyOf(deviceIds);
        }

        /** {@code ACTIVE}, {@code EXPIRED} or {@code REVOKED} at {@code now}: a revoked one stays revoked after its expiry. */
        public String state(Instant now) {
            if (revokedAt != null) return "REVOKED";
            return expiresAt.isAfter(now) ? "ACTIVE" : "EXPIRED";
        }
    }

    /** What a suppressed finding shows: the suppression that holds it and whether it was acknowledged on its own. */
    record Reference(String suppressionId, String reason, Instant expiresAt, boolean acknowledged) {
    }

    /** Audited insert (the audit trigger records it). The row's {@code createdAt} and {@code expiresAt} are stored as given. */
    SuppressionRow create(String actorFingerprint, SuppressionRow row);

    Optional<SuppressionRow> find(String suppressionId);

    /** Audited: sets the revoke columns of a suppression that was never revoked; empty when nothing changed (unknown or already revoked). */
    Optional<SuppressionRow> revoke(String actorFingerprint, String suppressionId, String reason, Instant at);

    /** Active suppressions (not revoked, not expired at {@code now}), or with {@code includeInactive} the expired and revoked ones too; newest first, at most 500. */
    List<SuppressionRow> list(boolean includeInactive, Instant now);

    /** For each of the findings that an active suppression holds now: the suppression's reference. Findings not held are absent. */
    Map<String, Reference> referencesFor(Collection<String> findingIds);
}
