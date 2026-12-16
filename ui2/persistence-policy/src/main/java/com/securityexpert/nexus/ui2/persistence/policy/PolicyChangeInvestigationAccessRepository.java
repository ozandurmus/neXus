package com.securityexpert.nexus.ui2.persistence.policy;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import java.time.Instant;
import java.util.List;

/**
 * The append-only access record of the Policy Change Investigation (V395, PO decision PCI-2;
 * POLICY_CHANGE_INVESTIGATION_CONTRACT_2026_12_16.md sections 4.3 and 9, FROZEN). One row per admitted run, CSV export and
 * actor-candidate read, inserted before the first response byte; its AFTER INSERT trigger writes the audit_log row. The
 * caller passes sanitized values only: the actor fingerprint, closed words, instants, a zone id, opaque policy ids, counts
 * and a keyed HMAC. The table's CHECKs refuse free text in the filters and the wrong shape for each kind.
 */
public class PolicyChangeInvestigationAccessRepository {
    public static final String RUN = "RUN";
    public static final String EXPORT_CSV = "EXPORT_CSV";
    public static final String ACTOR_CANDIDATES = "ACTOR_CANDIDATES";

    /**
     * One access. {@code filtersJson} is a JSON object whose keys are the closed filter names only; {@code rangeStart},
     * {@code rangeEnd}, {@code zoneId} and {@code policyIds} are null for a candidate read, {@code revisionId} is set only for one.
     */
    public record Access(String actor, String kind, boolean masked, Instant rangeStart, Instant rangeEnd, String zoneId,
            List<String> policyIds, Integer actorSelectionCount, String actorSelectionHmac, Long revisionId, String filtersJson,
            Integer rowCount) {}

    private final TransactionBoundary transactions;

    public PolicyChangeInvestigationAccessRepository(TransactionBoundary transactions) { this.transactions = transactions; }

    /** Inserts the row (and, by trigger, its audit_log row) in its own transaction; returns the access id. Throws on failure. */
    public long record(Access access) {
        return transactions.inTransaction(db -> db.fetchOne(
            "insert into policy_change_investigation_access_log (actor, kind, projection_mode, range_start, range_end, zone_id, policy_ids, "
                + "policy_count, actor_selection_count, actor_selection_hmac, revision_id, filters, row_count) values ({0}, {1}, {2}, "
                + "{3}::timestamptz, {4}::timestamptz, {5}, (select array_agg(v) from jsonb_array_elements_text({6}::jsonb) v), {7}::int, {8}::int, {9}, "
                + "{10}::bigint, {11}::jsonb, {12}::int) returning access_id",
            access.actor(), access.kind(), access.masked() ? "MASKED" : "RAW",
            access.rangeStart() == null ? null : access.rangeStart().toString(), access.rangeEnd() == null ? null : access.rangeEnd().toString(),
            access.zoneId(), access.policyIds() == null ? null : json(access.policyIds()),
            access.policyIds() == null ? null : access.policyIds().size(), access.actorSelectionCount(), access.actorSelectionHmac(),
            access.revisionId(), access.filtersJson() == null ? "{}" : access.filtersJson(), access.rowCount())
            .get("access_id", Long.class));
    }

    private static String json(List<String> values) {
        try { return new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(values); }
        catch (com.fasterxml.jackson.core.JsonProcessingException impossible) { throw new IllegalStateException(impossible); }
    }
}
