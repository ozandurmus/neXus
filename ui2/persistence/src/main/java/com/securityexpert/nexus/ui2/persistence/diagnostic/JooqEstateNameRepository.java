package com.securityexpert.nexus.ui2.persistence.diagnostic;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * Read-only source of the estate names the masked system-log view adds to its dictionary ({@code logmask-v5},
 * docs/design/LOG_MASKING_RISK_MEASUREMENT_2026_11_10.md §5): administrator names from policy history and the principals Overwatch stores (local logins, failover requesters and
 * approvers; see {@code FLAT}), virtual-system,
 * zone and installed-policy names from the device tables, MDS domain and server names, the Check Point object
 * inventory, and the stored policy snapshots.
 *
 * <p>Policy snapshots are large (the biggest is about 11 MB compressed): they are listed by id and version first and
 * then read one row at a time, so the caller re-reads only those that changed and the walk over the document runs in
 * Java. No recursive or set-returning JSON function runs in the database (a recursive key-path walk over
 * {@code policy_snapshot} OOM-killed the database pod on 2026-11-10). Nothing read here is logged.</p>
 */
public final class JooqEstateNameRepository {

    /** One name read from a flat column, with the class the column carries. */
    public record FlatName(Category category, String value) {
        @Override
        public String toString() {
            return "FlatName[" + category + "]";
        }
    }

    /** What a flat column holds. */
    public enum Category { USER, VSYS, ZONE, POLICY, DOMAIN, HOST }

    /** The metadata and snapshot documents of one stored policy snapshot. */
    public record PolicyDocuments(String metadataJson, String snapshotJson) {
        @Override
        public String toString() {
            return "PolicyDocuments[redacted]";
        }
    }

    /** Same version expression as {@code PolicySnapshotRepository}: collected_at and the stored size. */
    private static final String VERSION = "to_char(collected_at at time zone 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US') "
            + "|| '|' || pg_column_size(snapshot)::text";

    /**
     * The flat name columns, one {@code select distinct <column> as v from <table> where <column> is not null} each. The
     * whole read is one transaction: a query that fails fails {@link #flatNames()} as a whole, never a partial list.
     *
     * <p><b>USER: the principals Overwatch itself stores</b> (aiview free-text masking, PO 2026-11-30: a person named in
     * a failover reason, message or check text is masked when Overwatch stored that person as a principal). A column is
     * included only when it holds the typed principal string the service recorded for an actor, never an opaque id, a
     * fingerprint or a device reference. Included:</p>
     * <ul>
     * <li>{@code policy_rule_history.changed_by} - the policy change author (the original source).</li>
     * <li>{@code local_credentials.local_identity_name} - the local login name.</li>
     * <li>{@code failover_approval.initiated_by}, {@code approved_by}, {@code revoked_by} - the requester, the approver and
     * the revoker of a failover request (V101, V137).</li>
     * <li>{@code failover_run.requested_by} - who requested the run (V101).</li>
     * <li>{@code failover_resume.initiated_by}, {@code approved_by} - who asked for and who approved a resume (V170).</li>
     * <li>{@code failover_sequence.initiated_by} - who started a VSX chassis sequence (V256).</li>
     * <li>{@code pan_config_sync.initiated_by} - who started a configuration sync (V178).</li>
     * <li>{@code failover_quarantine.acknowledged_by}, {@code second_approver_id} - who released an incident and the
     * second approver (V31, V136); the value is the same principal string, whatever the column name says.</li>
     * <li>{@code failover_schedules.requester_id}, {@code approver_id}, {@code cancelled_by} - the principals of a
     * scheduled maintenance window (V31); the request body types them.</li>
     * </ul>
     *
     * <p>Excluded: {@code failover_resume.business_hours_ack_by} and {@code approval_ack_by} (a CHECK constraint makes them
     * equal to {@code initiated_by} and {@code approved_by}, which are read); {@code failover_approval.request_revision},
     * {@code execution_nonce}, {@code approval_id}, {@code run_id}, {@code job_id}, {@code cluster_ref}, {@code unit_ref}
     * (opaque ids and device references, not people); {@code failover_schedules.grant_id} and
     * {@code envelope_signature} (grant ids and signatures); {@code audit_log.actor_fingerprint} and every
     * {@code *_actor_fingerprint} column (fingerprints, not names). Any other {@code *_by} column of the product
     * (packet analysis, reports, support bundles, zone matrix, settings) is outside this source: a name only those hold
     * stays unrecognised in free text.</p>
     *
     * <p><b>What the eligibility filter lets through.</b> The rows are filtered by {@code EstateNameCatalog.Collector}
     * and the calendar stop list of the free-text configuration, not here. A principal is matched in free text only when,
     * after splitting at characters other than letters, digits and {@code . _ : -}, each piece is at least three
     * characters, has a letter, is not all digits, a UUID, a 32-digit-or-longer hex string or an IPv4 address, and is not
     * made only of generic-vocabulary words or a month or weekday name. So {@code jsmith01} or {@code adm7f3a.ops} is
     * masked; {@code admin}, {@code root}, {@code may} or a two-letter name is not (it would over-mask ordinary text) and
     * stays visible: the documented residual. A short name that is no generic word (three letters, for example
     * {@code ops}) is masked wherever it appears as a word.</p>
     */
    private static final String[][] FLAT = {
        {"USER", "select distinct changed_by as v from policy_rule_history where changed_by is not null"},
        {"USER", "select distinct local_identity_name as v from local_credentials where local_identity_name is not null"},
        {"USER", "select distinct initiated_by as v from failover_approval where initiated_by is not null"},
        {"USER", "select distinct approved_by as v from failover_approval where approved_by is not null"},
        {"USER", "select distinct revoked_by as v from failover_approval where revoked_by is not null"},
        {"USER", "select distinct requested_by as v from failover_run where requested_by is not null"},
        {"USER", "select distinct initiated_by as v from failover_resume where initiated_by is not null"},
        {"USER", "select distinct approved_by as v from failover_resume where approved_by is not null"},
        {"USER", "select distinct initiated_by as v from failover_sequence where initiated_by is not null"},
        {"USER", "select distinct initiated_by as v from pan_config_sync where initiated_by is not null"},
        {"USER", "select distinct acknowledged_by as v from failover_quarantine where acknowledged_by is not null"},
        {"USER", "select distinct second_approver_id as v from failover_quarantine where second_approver_id is not null"},
        {"USER", "select distinct requester_id as v from failover_schedules where requester_id is not null"},
        {"USER", "select distinct approver_id as v from failover_schedules where approver_id is not null"},
        {"USER", "select distinct cancelled_by as v from failover_schedules where cancelled_by is not null"},
        {"VSYS", "select distinct context as v from device_interface where context is not null"},
        {"VSYS", "select distinct routing_context as v from device_interface where routing_context is not null"},
        {"ZONE", "select distinct zone as v from device_interface where zone is not null"},
        {"POLICY", "select distinct policy_name as v from device_policy_install where policy_name is not null"},
        {"DOMAIN", "select distinct domain_name as v from cp_domain_server_placement where domain_name is not null"},
        {"HOST", "select distinct server_name as v from cp_domain_server_placement where server_name is not null"},
        {"HOST", "select distinct multi_domain_server as v from cp_domain_server_placement where multi_domain_server is not null"},
    };

    private final TransactionBoundary transactions;

    public JooqEstateNameRepository(TransactionBoundary transactions) {
        this.transactions = transactions;
    }

    /** The distinct values of the flat name columns (small: one row per distinct name). */
    public List<FlatName> flatNames() {
        return transactions.inTransaction(db -> {
            List<FlatName> out = new ArrayList<>();
            for (String[] q : FLAT) {
                Category category = Category.valueOf(q[0]);
                db.fetch(q[1]).forEach(row -> out.add(new FlatName(category, row.get("v", String.class))));
            }
            return out;
        });
    }

    /** The Check Point object inventory documents (small rows: one per source, domain and object type). */
    public List<String> objectInventoryDocuments() {
        return transactions.inTransaction(db -> db.fetch("select snapshot::text as s from cp_policy_object_inventory")
                .map(row -> row.get("s", String.class)));
    }

    /** Every stored policy snapshot's id and version, without reading a document (the size is the TOAST pointer's). */
    public Map<String, String> policySnapshotVersions() {
        return transactions.inTransaction(db -> {
            Map<String, String> out = new LinkedHashMap<>();
            db.fetch("select policy_id, " + VERSION + " as version from policy_snapshot order by policy_id")
                    .forEach(row -> out.put(row.get("policy_id", String.class), row.get("version", String.class)));
            return out;
        });
    }

    /** One policy snapshot's documents, read alone. */
    public Optional<PolicyDocuments> policySnapshot(String policyId) {
        return transactions.inTransaction(db -> db.fetch(
                "select metadata::text as m, snapshot::text as s from policy_snapshot where policy_id = {0}", policyId)
                .stream().findFirst().map(row -> new PolicyDocuments(row.get("m", String.class), row.get("s", String.class))));
    }
}
