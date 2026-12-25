package com.securityexpert.nexus.ui2.persistence.ipam;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Function;

import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * {@link DcNetworkRepository} on PostgreSQL. A replace is one {@link AuditedTransactionBoundary} transaction with one delete
 * and one set-based insert, so the count-only audit triggers of V436 write two rows however large the table is.
 */
public final class JooqDcNetworkRepository implements DcNetworkRepository {

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqDcNetworkRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    @Override
    public List<Stored> rows() {
        return transactions.inTransaction(db -> db.fetch("select row_id, vlan_id, vlan_name, network::text as network, vrf, "
                        + "vlan_group, tenant, second_site_network::text as second_site_network, imported_at "
                        + "from ipam_dc_network order by ipam_dc_network.network, vlan_id, row_id")
                .map(JooqDcNetworkRepository::stored));
    }

    @Override
    public void replace(String actor, Instant at, List<Row> rows) {
        String stamp = at.truncatedTo(ChronoUnit.MICROS).toString();
        audited.inTransaction(actor, UPLOAD_ACTION, db -> {
            // Two uploads at once would otherwise both delete the old rows and both insert: the table is replaced by one at a time.
            db.execute("lock table ipam_dc_network in exclusive mode");
            db.execute("delete from ipam_dc_network");
            db.execute("insert into ipam_dc_network (row_id, vlan_id, vlan_name, network, vrf, vlan_group, tenant, "
                            + "second_site_network, imported_at) "
                            + "select t.id, t.vlan_id, t.vlan_name, cast(t.net as cidr), t.vrf, t.vlan_group, t.tenant, "
                            + "cast(t.second_net as cidr), cast(? as timestamptz) "
                            + "from unnest(cast(? as text[]), cast(? as text[]), cast(? as text[]), cast(? as text[]), "
                            + "cast(? as text[]), cast(? as text[]), cast(? as text[]), cast(? as text[])) "
                            + "as t(id, vlan_id, vlan_name, net, vrf, vlan_group, tenant, second_net)",
                    stamp, column(rows, row -> UUID.randomUUID().toString()), column(rows, Row::vlanId), column(rows, Row::vlanName),
                    column(rows, Row::network), column(rows, Row::vrf), column(rows, Row::vlanGroup), column(rows, Row::tenant),
                    column(rows, Row::secondSiteNetwork));
            return null;
        });
    }

    private static String[] column(List<Row> rows, Function<Row, String> value) {
        return rows.stream().map(value).toArray(String[]::new);
    }

    @Override
    public List<VrfMapping> mappings() {
        return transactions.inTransaction(db -> db.fetch("select vrf, tenant, target, policy_id, second_target, "
                        + "second_policy_id from ipam_vrf_tenant_mapping order by vrf, tenant nulls first")
                .map(r -> new VrfMapping(r.get("vrf", String.class), r.get("tenant", String.class),
                        Target.valueOf(r.get("target", String.class)), r.get("policy_id", String.class),
                        target(r.get("second_target", String.class)), r.get("second_policy_id", String.class))));
    }

    private static Target target(String stored) {
        return stored == null ? null : Target.valueOf(stored);
    }

    @Override
    public void saveMappings(String actor, List<VrfMapping> set, List<VrfKey> removed) {
        audited.inTransaction(actor, MAPPING_ACTION, db -> {
            for (VrfMapping mapping : set) {
                db.execute("insert into ipam_vrf_tenant_mapping as m (mapping_id, vrf, tenant, target, policy_id, "
                                + "second_target, second_policy_id, updated_by) values (?, ?, ?, ?, ?, ?, ?, ?) "
                                + "on conflict (vrf, tenant) do update set target = excluded.target, "
                                + "policy_id = excluded.policy_id, second_target = excluded.second_target, "
                                + "second_policy_id = excluded.second_policy_id, updated_at = now(), "
                                + "updated_by = excluded.updated_by "
                                + "where (m.target, m.policy_id, m.second_target, m.second_policy_id) is distinct from "
                                + "(excluded.target, excluded.policy_id, excluded.second_target, excluded.second_policy_id)",
                        UUID.randomUUID().toString(), mapping.vrf(), mapping.tenant(), mapping.target().name(),
                        mapping.policyId(), mapping.secondTarget() == null ? null : mapping.secondTarget().name(),
                        mapping.secondPolicyId(), actor);
            }
            for (VrfKey key : removed) {
                db.execute("delete from ipam_vrf_tenant_mapping where vrf = ? and tenant is not distinct from cast(? as text)",
                        key.vrf(), key.tenant());
            }
            return null;
        });
    }

    private static Stored stored(Record r) {
        Row row = new Row(r.get("vlan_id", String.class), r.get("vlan_name", String.class), r.get("network", String.class),
                r.get("vrf", String.class), r.get("vlan_group", String.class), r.get("tenant", String.class),
                r.get("second_site_network", String.class));
        return new Stored(r.get("row_id", String.class), row, r.get("imported_at", OffsetDateTime.class).toInstant());
    }
}
