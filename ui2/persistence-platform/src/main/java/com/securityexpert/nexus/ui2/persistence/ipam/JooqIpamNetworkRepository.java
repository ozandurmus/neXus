package com.securityexpert.nexus.ui2.persistence.ipam;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;

import org.jooq.DSLContext;
import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * {@link IpamNetworkRepository} on PostgreSQL. Every write is one {@link AuditedTransactionBoundary} transaction and
 * set-based (one statement over arrays), so the count-only audit triggers of V425 write a few rows per operation, not one
 * per network. Text filters are bound values; {@code ILIKE} wildcards in them are escaped.
 */
public final class JooqIpamNetworkRepository implements IpamNetworkRepository {

    private static final String COLUMNS = "network_id, source, network_view, block::text as block, disabled, vlan, comment, "
            + "ipam_zone, ipam_role, ipam_environment, ipam_ip_type, ipam_lb_role, ipam_company, ipam_location, ipam_node, "
            + "ipam_application_origin, ipam_dependency_status, zone_set, zone_set_by, zone_set_at, role_set, role_set_by, "
            + "role_set_at, environment_set, environment_set_by, environment_set_at, zone, role, environment, conflict, "
            + "imported_at, missing_since";

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqIpamNetworkRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    /** A WHERE clause over {@code ipam_network n} and its bound values, in order. */
    private record Where(String sql, List<Object> binds) {
        Object[] with(Object... more) {
            List<Object> all = new ArrayList<>(binds);
            all.addAll(List.of(more));
            return all.toArray();
        }
    }

    private static Where where(Filter filter) {
        List<String> parts = new ArrayList<>();
        List<Object> binds = new ArrayList<>();
        contains(parts, binds, "n.block::text", filter.block());
        contains(parts, binds, "n.vlan", filter.vlan());
        contains(parts, binds, "n.comment", filter.description());
        equalTo(parts, binds, "n.zone", filter.zone());
        equalTo(parts, binds, "n.role", filter.role());
        equalTo(parts, binds, "n.environment", filter.environment());
        if (filter.state() != null) {
            switch (filter.state()) {
                case MISSING -> parts.add("n.missing_since is not null");
                case DISABLED -> parts.add("n.missing_since is null and n.disabled");
                case ACTIVE -> parts.add("n.missing_since is null and not n.disabled");
                default -> parts.add("false");
            }
        }
        if (filter.conflictOnly()) {
            parts.add("n.conflict is not null");
        }
        if (filter.suggestedLabel() != null) {
            String label = "";
            if (!ANY.equals(filter.suggestedLabel())) {
                label = " and a.label_id = ?";
                binds.add(filter.suggestedLabel());
            }
            parts.add("exists (select 1 from ipam_network_label a join estate_label l on l.label_id = a.label_id "
                    + "join estate_label_group g on g.group_id = l.group_id where a.network_id = n.network_id "
                    + "and a.state = 'SUGGESTED' and l.retired_at is null and g.retired_at is null" + label + ")");
        }
        if (filter.ids() != null) {
            parts.add("n.network_id = any(cast(? as text[]))");
            binds.add(filter.ids().toArray(String[]::new));
        }
        return new Where(parts.isEmpty() ? "true" : String.join(" and ", parts), binds);
    }

    private static void contains(List<String> parts, List<Object> binds, String column, String value) {
        if (value == null) {
            return;
        }
        if (EMPTY.equals(value)) {
            parts.add(column + " is null");
            return;
        }
        parts.add(column + " ilike ? escape '!'");
        binds.add("%" + value.replace("!", "!!").replace("%", "!%").replace("_", "!_") + "%");
    }

    private static void equalTo(List<String> parts, List<Object> binds, String column, String value) {
        if (value == null) {
            return;
        }
        if (EMPTY.equals(value)) {
            parts.add(column + " is null");
            return;
        }
        parts.add(column + " = ?");
        binds.add(value);
    }

    @Override
    public List<Network> all() {
        return transactions.inTransaction(db -> db.fetch("select " + COLUMNS + " from ipam_network order by block, network_view")
                .map(JooqIpamNetworkRepository::network));
    }

    @Override
    public Page page(Filter filter, int offset, int limit) {
        Where where = where(filter);
        return transactions.inTransaction(db -> new Page(count(db, where),
                db.fetch("select " + COLUMNS + " from ipam_network n where " + where.sql()
                        + " order by n.block, n.network_view limit ? offset ?", where.with(limit, offset))
                        .map(JooqIpamNetworkRepository::network)));
    }

    private static int count(DSLContext db, Where where) {
        return db.fetchOne("select count(*) as n from ipam_network n where " + where.sql(), where.binds().toArray()).get("n", Integer.class);
    }

    @Override
    public Facets facets() {
        return transactions.inTransaction(db -> {
            Record totals = db.fetchOne("select count(*) as total, count(conflict) as conflicts, max(imported_at) as last from ipam_network");
            OffsetDateTime last = totals.get("last", OffsetDateTime.class);
            return new Facets(totals.get("total", Integer.class), values(db, "zone"), values(db, "role"), values(db, "environment"),
                    values(db, "case when missing_since is not null then 'MISSING' when disabled then 'DISABLED' else 'ACTIVE' end"),
                    totals.get("conflicts", Integer.class), last == null ? null : last.toInstant());
        });
    }

    private static Map<String, Integer> values(DSLContext db, String expression) {
        Map<String, Integer> out = new LinkedHashMap<>();
        db.fetch("select " + expression + " as v, count(*) as n from ipam_network group by 1 order by 1 nulls first")
                .forEach(r -> out.put(r.get("v", String.class), r.get("n", Integer.class)));
        return out;
    }

    @Override
    public String revision() {
        // An import moves imported_at (and missing_since); setting or removing a person's value moves its *_set_at.
        return transactions.inTransaction(db -> db.fetchOne("select concat_ws('|', count(*), count(missing_since), max(imported_at), "
                + "max(missing_since), max(environment_set_at)) as revision from ipam_network").get("revision", String.class));
    }

    @Override
    public List<String> ids(Filter filter) {
        Where where = where(filter);
        return transactions.inTransaction(db -> db.fetch("select n.network_id from ipam_network n where " + where.sql()
                + " order by n.block, n.network_view", where.binds().toArray()).map(r -> r.get("network_id", String.class)));
    }

    @Override
    public void apply(String actor, String source, Instant at, List<ImportRow> rows, Set<BlockKey> alsoSeen) {
        String stamp = at.truncatedTo(ChronoUnit.MICROS).toString();
        Set<String> views = new LinkedHashSet<>();
        rows.forEach(row -> views.add(row.view()));
        if (rows.isEmpty()) {
            return;
        }
        audited.inTransaction(actor, IMPORT_ACTION, db -> {
            db.execute("insert into ipam_network (network_id, source, network_view, block, disabled, vlan, comment, ipam_zone, "
                            + "ipam_role, ipam_environment, ipam_ip_type, ipam_lb_role, ipam_company, ipam_location, ipam_node, "
                            + "ipam_application_origin, ipam_dependency_status, first_imported_at, imported_at) "
                            + "select t.id, cast(? as text), t.net_view, cast(t.net_block as cidr), cast(t.is_off as boolean), t.vlan, "
                            + "t.note, t.z, t.r, t.e, t.ip, t.lb, t.company, t.location, t.node, t.origin, t.dependency, "
                            + "cast(? as timestamptz), cast(? as timestamptz) "
                            + "from unnest(cast(? as text[]), cast(? as text[]), cast(? as text[]), cast(? as text[]), "
                            + "cast(? as text[]), cast(? as text[]), cast(? as text[]), cast(? as text[]), cast(? as text[]), "
                            + "cast(? as text[]), cast(? as text[]), cast(? as text[]), cast(? as text[]), cast(? as text[]), "
                            + "cast(? as text[]), cast(? as text[])) as t(id, net_view, net_block, is_off, vlan, note, z, r, e, ip, lb, "
                            + "company, location, node, origin, dependency) "
                            + "on conflict (network_view, block) do update set source = excluded.source, disabled = excluded.disabled, "
                            + "vlan = excluded.vlan, comment = excluded.comment, ipam_zone = excluded.ipam_zone, "
                            + "ipam_role = excluded.ipam_role, ipam_environment = excluded.ipam_environment, "
                            + "ipam_ip_type = excluded.ipam_ip_type, ipam_lb_role = excluded.ipam_lb_role, "
                            + "ipam_company = excluded.ipam_company, ipam_location = excluded.ipam_location, "
                            + "ipam_node = excluded.ipam_node, ipam_application_origin = excluded.ipam_application_origin, "
                            + "ipam_dependency_status = excluded.ipam_dependency_status, imported_at = excluded.imported_at, "
                            + "missing_since = null",
                    source, stamp, stamp,
                    column(rows, row -> UUID.randomUUID().toString()), column(rows, ImportRow::view), column(rows, ImportRow::block),
                    column(rows, row -> Boolean.toString(row.disabled())),
                    column(rows, ImportRow::vlan), column(rows, ImportRow::comment), column(rows, r -> r.attributes().zone()),
                    column(rows, r -> r.attributes().role()), column(rows, r -> r.attributes().environment()),
                    column(rows, r -> r.attributes().ipType()), column(rows, r -> r.attributes().lbRole()),
                    column(rows, r -> r.attributes().company()), column(rows, r -> r.attributes().location()),
                    column(rows, r -> r.attributes().node()), column(rows, r -> r.attributes().applicationOrigin()),
                    column(rows, r -> r.attributes().dependencyStatus()));
            String mark = "update ipam_network set missing_since = cast(? as timestamptz) where missing_since is null "
                    + "and imported_at < cast(? as timestamptz) and network_view = any(cast(? as text[]))";
            if (alsoSeen.isEmpty()) {
                db.execute(mark, stamp, stamp, views.toArray(String[]::new));
            } else {
                db.execute(mark + " and (network_view, block::text) not in (select * from unnest(cast(? as text[]), cast(? as text[])))",
                        stamp, stamp, views.toArray(String[]::new), alsoSeen.stream().map(BlockKey::view).toArray(String[]::new),
                        alsoSeen.stream().map(BlockKey::block).toArray(String[]::new));
            }
            return null;
        });
    }

    private static <T> String[] column(List<T> rows, Function<T, String> value) {
        return rows.stream().map(value).toArray(String[]::new);
    }

    @Override
    public int assign(String actor, Filter filter, Field field, String value, int expected, Instant at) {
        Where where = where(filter);
        String column = field.column() + "_set";
        String stamp = at.truncatedTo(ChronoUnit.MICROS).toString();
        return audited.inTransaction(actor, ASSIGN_ACTION, db -> {
            List<String> matched = db.fetch("select n.network_id from ipam_network n where " + where.sql() + " for update of n",
                    where.binds().toArray()).map(r -> r.get("network_id", String.class));
            if (matched.size() != expected || matched.isEmpty()) {
                return matched.size();
            }
            String ids = "network_id = any(cast(? as text[]))";
            if (value == null) {
                // Only a row that carries a value changes; the row then says who removed it and when.
                db.execute("update ipam_network set " + column + " = null, " + column + "_by = ?, " + column
                                + "_at = cast(? as timestamptz) where " + ids + " and " + column + " is not null",
                        actor, stamp, matched.toArray(String[]::new));
            } else {
                db.execute("update ipam_network set " + column + " = ?, " + column + "_by = ?, " + column
                                + "_at = cast(? as timestamptz) where " + ids, value, actor, stamp, matched.toArray(String[]::new));
            }
            return matched.size();
        });
    }

    @Override
    public void storeConflicts(String actor, Map<String, String> conflictById) {
        if (conflictById.isEmpty()) {
            return;
        }
        audited.inTransaction(actor, DERIVE_ACTION, db -> db.execute(
                "update ipam_network n set conflict = t.conflict from unnest(cast(? as text[]), cast(? as text[])) as t(id, conflict) "
                        + "where n.network_id = t.id and n.conflict is distinct from t.conflict",
                conflictById.keySet().toArray(String[]::new), conflictById.values().toArray(String[]::new)));
    }

    @Override
    public List<Mapping> mapping() {
        return transactions.inTransaction(db -> db.fetch("select attribute, value, label_id from ipam_label_mapping "
                        + "order by attribute, lower(value)")
                .map(r -> new Mapping(Field.valueOf(r.get("attribute", String.class)), r.get("value", String.class),
                        r.get("label_id", String.class))));
    }

    @Override
    public void saveMapping(String actor, List<Mapping> entries) {
        audited.inTransaction(actor, MAPPING_ACTION, db -> {
            for (Mapping entry : entries) {
                db.execute("insert into ipam_label_mapping as m (mapping_id, attribute, value, label_id, updated_by) "
                                + "values (?, ?, ?, ?, ?) on conflict (attribute, lower(value)) do update set "
                                + "label_id = excluded.label_id, updated_at = now(), updated_by = excluded.updated_by "
                                + "where m.label_id is distinct from excluded.label_id",
                        UUID.randomUUID().toString(), entry.attribute().name(), entry.value(), entry.labelId(), actor);
            }
            return null;
        });
    }

    private static Network network(Record r) {
        Attributes attributes = new Attributes(text(r, "ipam_zone"), text(r, "ipam_role"), text(r, "ipam_environment"),
                text(r, "ipam_ip_type"), text(r, "ipam_lb_role"), text(r, "ipam_company"), text(r, "ipam_location"),
                text(r, "ipam_node"), text(r, "ipam_application_origin"), text(r, "ipam_dependency_status"));
        ImportRow row = new ImportRow(text(r, "network_view"), text(r, "block"), r.get("disabled", Boolean.class), text(r, "vlan"),
                text(r, "comment"), attributes);
        return new Network(text(r, "network_id"), text(r, "source"), row, assigned(r, "zone"), assigned(r, "role"),
                assigned(r, "environment"), text(r, "zone"), text(r, "role"), text(r, "environment"), text(r, "conflict"),
                instant(r, "imported_at"), instant(r, "missing_since"));
    }

    private static Assigned assigned(Record r, String field) {
        String by = text(r, field + "_set_by");
        return by == null ? Assigned.NONE : new Assigned(text(r, field + "_set"), by, instant(r, field + "_set_at"));
    }

    private static String text(Record r, String column) {
        return r.get(column, String.class);
    }

    private static Instant instant(Record r, String column) {
        OffsetDateTime at = r.get(column, OffsetDateTime.class);
        return at == null ? null : at.toInstant();
    }
}
