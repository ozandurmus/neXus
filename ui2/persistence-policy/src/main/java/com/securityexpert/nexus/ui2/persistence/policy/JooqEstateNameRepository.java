package com.securityexpert.nexus.ui2.persistence.policy;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.jooq.DSLContext;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * Read-only source of the estate names the masked system-log view adds to its dictionary ({@code logmask-v5},
 * docs/design/LOG_MASKING_RISK_MEASUREMENT_2026_11_10.md §5): administrator names from policy history and the principals Overwatch stores (local logins, failover requesters and
 * approvers; see {@code USERS}), virtual-system,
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
     * The principal columns, each declared as {@code select distinct <column> as v from <table> where <column> is not null}
     * ({@link #executed} may run an equivalent statement). The whole read is one transaction: a query that fails fails
     * {@link #flatNames()} or {@link #userNames()} as a whole, never a partial list.
     *
     * <p><b>USER: the principals Overwatch itself stores</b> (aiview free-text masking, PO 2026-11-30: a person named in
     * a failover reason, message or check text is masked when Overwatch stored that person as a principal). A column is
     * included only when it holds the typed principal string the service recorded for an actor, never an opaque id, a
     * fingerprint or a device reference. Included:</p>
     * <ul>
     * <li>{@code policy_rule_history.changed_by} - the policy change author (the original source).</li>
     * <li>{@code policy_rule_history.before_changed_by} - the last modifier the rule carried before a removal or change (V405).</li>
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
     * <p><b>Audit of every other principal-shaped column (2026-11-30, backlog
     * {@code aiview_masking_leak_audit__principal_columns_rest}).</b> The remaining {@code *_by}, {@code uploader},
     * {@code remote_user} and {@code owner} columns of the product are deliberately <em>not</em> read, because the
     * service that writes each one does not store a person's typed login name. The reasons, by class (the full list,
     * one reason per column, is the {@code EXCLUDED_WITH_REASON} map of {@code EstatePrincipalColumnSchemaTest}, which
     * fails when a new principal-shaped column of the live schema is neither read here nor excluded there):</p>
     * <ul>
     * <li><b>Gate actor fingerprint.</b> Every HTTP writer takes the actor from the request attribute
     * {@code GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE}, a 12-hex-character unkeyed SHA-256 prefix of the
     * principal ({@code PrincipalFingerprint}), never the name. Columns: {@code cutover_segment.created_by/updated_by},
     * {@code zone_matrix_version.created_by/published_by/updated_by}, {@code zone_matrix_reference_confirmation.confirmed_by},
     * {@code packet_analysis_case.created_by}, {@code packet_analysis_capture.uploaded_by},
     * {@code packet_analysis_run.requested_by}, {@code packet_analysis_host_telemetry.uploaded_by/aligned_by},
     * {@code report_run.requested_by}, {@code support_bundle_request.requested_by/downloaded_by/deleted_by/cleanup_requested_by},
     * {@code support_bundle_upload.requested_by}, {@code script_run.requested_by}, {@code script_version.created_by},
     * {@code policy_offline_analysis.uploader}, {@code lifecycle_catalog.imported_by}, {@code lifecycle_catalog_upload.uploaded_by},
     * {@code log_finding_suppression.created_by/revoked_by}, {@code log_finding.review_by},
     * {@code log_template_catalog.created_by/frozen_by}, {@code static_route_preview.requested_by},
     * {@code path_validation.submitted_by}, {@code sanitize_job.created_by}, {@code sanitize_revert_job.created_by},
     * {@code topology_link_override.created_by/revoked_by}, {@code topology_snapshot.built_by},
     * {@code scheduled_job_family.changed_by}, {@code job_reconciliation.recorded_by}, {@code ha_pair_identity.recorded_by},
     * the {@code updated_by} column of every settings table, and {@code https_endpoint_cert_trust},
     * {@code management_endpoint_pan_cert_trust} and {@code management_endpoint_ssh_trust} {@code authorized_by}. A
     * fingerprint is an opaque id, not a name an operator types into free text, so reading it would add queries and
     * dictionary entries that match nothing.</li>
     * <li><b>No live writer.</b> {@code rou_ledger_upload.uploader} and {@code rou_ledger_gateway_alias.confirmed_by}:
     * only the repository stores them, no controller calls it yet; the caller passes the gate actor when one lands.</li>
     * <li><b>Not an Overwatch principal.</b> {@code support_bundle_upload.remote_user} is the vendor-side account name the
     * operator types for the transfer destination (V240: "Vendor case number or remote account name"), and the
     * controller scrubs it itself; {@code support_bundle_upload.owner} is the worker instance that holds the upload
     * lease; {@code management_endpoint_*.superseded_by} is a trust entry id.</li>
     * <li><b>Same principal as a column already read.</b> {@code failover_resume.business_hours_ack_by} and
     * {@code approval_ack_by} (a CHECK constraint makes them equal to {@code initiated_by} and {@code approved_by});
     * {@code jobs.business_hours_ack_by} stays out as before.</li>
     * <li><b>Opaque ids, signatures and device references:</b> {@code failover_approval.request_revision},
     * {@code execution_nonce}, {@code approval_id}, {@code run_id}, {@code job_id}, {@code cluster_ref},
     * {@code unit_ref}; {@code failover_schedules.grant_id} and {@code envelope_signature};
     * {@code audit_log.actor_fingerprint} and every {@code *_actor_fingerprint} column; {@code owner_instance},
     * {@code effective_owner}, {@code superseded_by_session_id}, {@code endpoint_admission.owner_role}.</li>
     * </ul>
     *
     * <p>Consequence: the names this source reliably recognises are the typed strings Overwatch stores: the local login
     * name ({@code local_credentials.local_identity_name}), the device-reported policy change author, and the principals
     * a request body types ({@code failover_schedules}). The failover columns above that the HTTP controllers fill from
     * the gate actor hold the same fingerprint as the excluded columns; they stay read because the 2026-11-30 decision
     * included them and a typed name may reach them through another writer. A directory or SAML user is otherwise stored
     * only as a fingerprint, so a name only that person's session holds stays unrecognised in free text: the accepted
     * residual of PO 2026-11-30.</p>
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
    private static final String[][] USERS = {
        {"USER", "select distinct changed_by as v from policy_rule_history where changed_by is not null"},
        {"USER", "select distinct before_changed_by as v from policy_rule_history where before_changed_by is not null"},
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
    };

    /** The name columns that are not principals; read after the interface names. */
    private static final String[][] ESTATE = {
        {"POLICY", "select distinct policy_name as v from device_policy_install where policy_name is not null"},
        {"POLICY", "select distinct e->>'policy_name' as v from device_policy_install d "
                + "cross join lateral jsonb_array_elements(d.virtual_system_policies) e where e->>'policy_name' is not null"},
        {"DOMAIN", "select distinct domain_name as v from cp_domain_server_placement where domain_name is not null"},
        {"HOST", "select distinct server_name as v from cp_domain_server_placement where server_name is not null"},
        {"HOST", "select distinct multi_domain_server as v from cp_domain_server_placement where multi_domain_server is not null"},
    };

    /**
     * The three interface name columns in one pass over {@code device_interface} (2026-12-28: one {@code select distinct} per
     * column read the whole table three times). Each output row carries the distinct value of one column, the others are null.
     */
    public static final String INTERFACE_NAMES_SQL = "select context, routing_context, zone from device_interface "
            + "group by grouping sets ((context), (routing_context), (zone))";

    /**
     * The distinct values of one indexed {@code policy_rule_history} column, one index probe per distinct value (V476)
     * instead of a read of every history row.
     */
    private static String eachDistinct(String column) {
        String next = "select " + column + " from policy_rule_history where " + column;
        return "with recursive t(v) as ((" + next + " is not null order by " + column + " limit 1) union all "
                + "select (" + next + " > t.v order by " + column + " limit 1) from t where t.v is not null) "
                + "select v from t where v is not null";
    }

    public static final String CHANGED_BY_SQL = eachDistinct("changed_by");
    public static final String BEFORE_CHANGED_BY_SQL = eachDistinct("before_changed_by");

    private static String executed(String declared) {
        if (declared.startsWith("select distinct changed_by as v from policy_rule_history ")) return CHANGED_BY_SQL;
        if (declared.startsWith("select distinct before_changed_by as v from policy_rule_history ")) return BEFORE_CHANGED_BY_SQL;
        return declared;
    }

    private static final java.util.regex.Pattern FLAT_COLUMN = java.util.regex.Pattern.compile(
            "^select distinct (\\w+) as v from (\\w+) where \\1 is not null$");

    /** The {@code table.column} of every principal column read (used by the schema test). */
    public static java.util.Set<String> userColumns() {
        java.util.Set<String> out = new java.util.TreeSet<>();
        for (String[] q : USERS) {
            java.util.regex.Matcher m = FLAT_COLUMN.matcher(q[1]);
            if (!m.matches()) throw new IllegalStateException("principal row has an unexpected shape");
            out.add(m.group(2) + "." + m.group(1));
        }
        return java.util.Collections.unmodifiableSet(out);
    }

    private final TransactionBoundary transactions;

    public JooqEstateNameRepository(TransactionBoundary transactions) {
        this.transactions = transactions;
    }

    /** The distinct values of the flat name columns (small: one row per distinct name). */
    public List<FlatName> flatNames() {
        return transactions.inTransaction(db -> {
            List<FlatName> out = new ArrayList<>();
            read(db, USERS, out);
            readInterfaceNames(db, out);
            read(db, ESTATE, out);
            return out;
        });
    }

    /**
     * The USER values of {@link #flatNames()} alone, without reading any other name column (2026-12-28: the free-text
     * masking dictionary rebuilds every 30 seconds and needs only these).
     */
    public List<String> userNames() {
        return transactions.inTransaction(db -> {
            List<FlatName> out = new ArrayList<>();
            read(db, USERS, out);
            return out.stream().map(FlatName::value).toList();
        });
    }

    private static void read(DSLContext db, String[][] rows, List<FlatName> out) {
        for (String[] q : rows) {
            Category category = Category.valueOf(q[0]);
            db.fetch(executed(q[1])).forEach(row -> out.add(new FlatName(category, row.get("v", String.class))));
        }
    }

    private static void readInterfaceNames(DSLContext db, List<FlatName> out) {
        List<FlatName> contexts = new ArrayList<>();
        List<FlatName> routing = new ArrayList<>();
        List<FlatName> zones = new ArrayList<>();
        db.fetch(INTERFACE_NAMES_SQL).forEach(row -> {
            add(contexts, Category.VSYS, row.get("context", String.class));
            add(routing, Category.VSYS, row.get("routing_context", String.class));
            add(zones, Category.ZONE, row.get("zone", String.class));
        });
        out.addAll(contexts);
        out.addAll(routing);
        out.addAll(zones);
    }

    private static void add(List<FlatName> out, Category category, String value) {
        if (value != null) out.add(new FlatName(category, value));
    }

    /** The Check Point object inventory documents (small rows: one per source, domain and object type). */
    public List<String> objectInventoryDocuments() {
        List<String> documents = new ArrayList<>(transactions.inTransaction(db -> db.fetch("select snapshot::text as s from cp_policy_object_inventory")
                .map(row -> row.get("s", String.class))));
        // A Palo Alto snapshot keeps only its rule closure: the other visible definitions' names live in the PAN inventory.
        documents.addAll(new com.securityexpert.nexus.ui2.persistence.policy.PanPolicyInventoryRepository(transactions).currentDocuments());
        return documents;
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
