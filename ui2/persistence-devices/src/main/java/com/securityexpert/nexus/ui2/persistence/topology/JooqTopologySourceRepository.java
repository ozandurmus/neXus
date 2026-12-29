package com.securityexpert.nexus.ui2.persistence.topology;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

import org.jooq.DSLContext;
import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/** {@link TopologySourceRepository} on PostgreSQL (V439, V451, V483 and the Citrix forwarding columns after it). */
public final class JooqTopologySourceRepository implements TopologySourceRepository {

    static final String START_ACTION = "topology_source_read_start";
    static final String FINISH_ACTION = "topology_source_read_finish";
    /** Run records are kept this long; a run that stored rows are from stays longer (TS 2.5). */
    private static final long RUN_RETENTION_DAYS = 90;

    private static final List<String> TABLES = List.of("ts_aci_object", "ts_aci_subnet", "ts_address", "ts_address_set",
            "ts_route", "ts_contract", "ts_contract_relation", "ts_contract_clause", "ts_filter_entry", "ts_graph_node",
            "ts_device_selection", "ts_redirect_policy", "ts_virtual_server", "ts_binding", "ts_backend_group", "ts_backend",
            "ts_lb_setting", "ts_route_domain");

    /** Columns that are not text; every value is bound as text and cast. */
    private static final Map<String, String> CASTS = Map.ofEntries(Map.entry("network", "cidr"),
            Map.entry("destination", "cidr"), Map.entry("gateway", "inet"), Map.entry("address", "inet"),
            Map.entry("next_hop", "inet"), Map.entry("ip_pattern", "inet"), Map.entry("ip_mask", "inet"),
            Map.entry("td", "integer"), Map.entry("vlan_id", "integer"), Map.entry("port", "integer"),
            Map.entry("address_range", "integer"), Map.entry("distance", "integer"), Map.entry("scope_flags", "text[]"),
            Map.entry("source_network", "cidr"), Map.entry("parent_td", "integer"), Map.entry("vlan_keys", "text[]"),
            Map.entry("tcp_rules", "text[]"));

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqTopologySourceRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    @Override
    public String startRun(String actor, String deviceId, SourceKind kind, Instant at) {
        String runId = UUID.randomUUID().toString();
        return audited.inTransaction(actor, START_ACTION, db -> {
            int inserted = db.execute("insert into topology_source_read_run (run_id, device_id, source_kind, state, "
                            + "requested_by, started_at) select ?, d.device_id, ?, 'RUNNING', ?, cast(? as timestamptz) "
                            + "from devices d where d.device_id = ? and d.vendor_hint = ?",
                    runId, kind.name(), actor, stamp(at), deviceId, kind.vendor());
            if (inserted != 1) {
                throw new IllegalArgumentException("not a registered topology source of kind " + kind);
            }
            return runId;
        });
    }

    @Override
    public RunState finishRun(String actor, String runId, Instant at, String failureCode, List<RequestResult> results) {
        Map<Request, RequestResult> byRequest = new EnumMap<>(Request.class);
        for (RequestResult result : results) {
            if (byRequest.put(result.request(), result) != null) {
                throw new IllegalArgumentException("a request is recorded once per run: " + result.request());
            }
        }
        return audited.inTransaction(actor, FINISH_ACTION, db -> {
            Record run = db.fetchOne("select device_id, source_kind, started_at from topology_source_read_run "
                    + "where run_id = ? and state = 'RUNNING' for update", runId);
            if (run == null) {
                throw new IllegalStateException("no running read run with this id");
            }
            String deviceId = run.get("device_id", String.class);
            SourceKind kind = SourceKind.valueOf(run.get("source_kind", String.class));
            if (byRequest.keySet().stream().anyMatch(request -> request.kind() != kind)) {
                throw new IllegalArgumentException("a request of another source kind");
            }
            // Two runs of one source that end together are applied one after the other.
            db.execute("select pg_advisory_xact_lock(hashtextextended({0}, 0))", lockName(deviceId));
            for (Request request : Request.values()) {
                if (request.kind() == kind && request.data()) {
                    byRequest.putIfAbsent(request, new RequestResult(request, Outcome.NOT_SENT, null, at, List.of()));
                }
            }
            for (RequestResult result : byRequest.values()) {
                db.execute("insert into topology_source_read_request (run_id, request_id, outcome, object_count, read_at, "
                                + "setting_counts) values (?, ?, ?, cast(? as integer), cast(? as timestamptz), "
                                + "cast(? as jsonb))",
                        runId, result.request().name(), result.outcome().name(), text(result.objectCount()),
                        stamp(result.readAt()), json(result.settingCounts()));
                if (result.outcome() == Outcome.OK && result.request().data()) {
                    replace(db, deviceId, runId, run.get("started_at", OffsetDateTime.class), result);
                }
            }
            RunState state = state(byRequest.values().stream().toList());
            db.execute("update topology_source_read_run set state = ?, failure_code = cast(? as text), finished_at = cast(? as timestamptz) "
                    + "where run_id = ?", state.name(), failureCode, stamp(at), runId);
            db.execute("delete from topology_source_read_run r where r.device_id = ? and r.started_at < cast(? as timestamptz) "
                            + "and r.run_id <> ? and not exists (select 1 from topology_source_class_read c where c.run_id = r.run_id)",
                    deviceId, stamp(at.minus(RUN_RETENTION_DAYS, ChronoUnit.DAYS)), runId);
            return state;
        });
    }

    /** FAILED: no data request answered. PARTIAL: some did not. */
    private static RunState state(List<RequestResult> results) {
        long data = results.stream().filter(r -> r.request().data()).count();
        long answered = results.stream().filter(r -> r.request().data()
                && (r.outcome() == Outcome.OK || r.outcome() == Outcome.NO_OBJECTS_RETURNED)).count();
        if (answered == 0) {
            return RunState.FAILED;
        }
        return answered == data ? RunState.COMPLETE : RunState.PARTIAL;
    }

    private static void replace(DSLContext db, String deviceId, String runId, OffsetDateTime startedAt, RequestResult result) {
        String requestId = result.request().name();
        boolean newerStored = db.fetchOne("select 1 from topology_source_class_read c join topology_source_read_run r "
                        + "on r.run_id = c.run_id where c.device_id = ? and c.request_id = ? and r.started_at > cast(? as timestamptz)",
                deviceId, requestId, startedAt.toString()) != null;
        if (newerStored) {
            return;
        }
        List<TopologyRow> rows = withSnipSets(result.rows());
        // The data rows of the class go with its class_read row (cascade), then both are written anew.
        db.execute("delete from topology_source_class_read where device_id = ? and request_id = ?", deviceId, requestId);
        db.execute("insert into topology_source_class_read (device_id, request_id, run_id, read_at, row_count) "
                        + "values (?, ?, ?, cast(? as timestamptz), ?)",
                deviceId, requestId, runId, stamp(result.readAt()), result.rows().size());
        int rowNo = 0;
        for (TopologyRow row : rows) {
            Map<String, Object> columns = row.columns();
            StringBuilder names = new StringBuilder("device_id, request_id, row_no");
            StringBuilder marks = new StringBuilder("?, ?, ?");
            List<Object> values = new ArrayList<>(List.of(deviceId, requestId, ++rowNo));
            columns.forEach((column, value) -> {
                names.append(", ").append(column);
                marks.append(", cast(? as ").append(CASTS.getOrDefault(column, "text")).append(')');
                values.add(value instanceof Integer number ? number.toString() : value);
            });
            // Table and column names are the constants of TopologyRow, never input.
            db.execute("insert into " + row.table() + " (" + names + ") values (" + marks + ")", values.toArray());
        }
    }

    /** The SNIP addresses of each traffic domain are also kept as an address set (TS 2.5). */
    private static List<TopologyRow> withSnipSets(List<TopologyRow> rows) {
        List<TopologyRow> all = new ArrayList<>(rows);
        for (TopologyRow row : rows) {
            if (row instanceof TopologyRow.Address address && "LB_SNIP".equals(address.role())) {
                all.add(new TopologyRow.SnipSetMember(address.td(), address.address()));
            }
        }
        return all;
    }

    @Override
    public Optional<Run> latestRun(String deviceId) {
        return newestRun(deviceId, "");
    }

    @Override
    public Optional<Run> latestFinishedRun(String deviceId) {
        return newestRun(deviceId, "and state <> 'RUNNING' ");
    }

    @Override
    public Optional<Run> latestCompleteRun(String deviceId) {
        return newestRun(deviceId, "and state = 'COMPLETE' ");
    }

    @Override
    public Optional<Run> latestReadRun(String deviceId) {
        String data = java.util.Arrays.stream(TopologySourceRepository.Request.values())
                .filter(TopologySourceRepository.Request::data).map(Enum::name)
                .collect(java.util.stream.Collectors.joining("','", "'", "'"));
        return newestRun(deviceId, "and (state = 'COMPLETE' or (state = 'PARTIAL' and not exists ("
                + "select 1 from topology_source_read_request q where q.run_id = topology_source_read_run.run_id "
                + "and q.request_id in (" + data + ") "
                + "and q.outcome not in ('OK', 'NO_OBJECTS_RETURNED', 'PARSER_NOT_VALIDATED')))) ");
    }

    /** {@code filter} is a fixed clause of this class, never a value from a caller. */
    private Optional<Run> newestRun(String deviceId, String filter) {
        return transactions.inTransaction(db -> Optional.ofNullable(db.fetchOne(
                        "select run_id, source_kind, state, failure_code, started_at, finished_at from topology_source_read_run "
                                + "where device_id = ? " + filter + "order by started_at desc, run_id desc limit 1", deviceId))
                .map(r -> new Run(r.get("run_id", String.class), SourceKind.valueOf(r.get("source_kind", String.class)),
                        RunState.valueOf(r.get("state", String.class)), r.get("failure_code", String.class),
                        r.get("started_at", OffsetDateTime.class).toInstant(), instant(r, "finished_at"))));
    }

    @Override
    public List<ClassCount> classCounts(String deviceId) {
        return transactions.inTransaction(db -> db.fetch("select c.request_id, c.read_at, r.object_count "
                        + "from topology_source_class_read c left join topology_source_read_request r "
                        + "on r.run_id = c.run_id and r.request_id = c.request_id where c.device_id = ?", deviceId)
                .map(r -> new ClassCount(Request.valueOf(r.get("request_id", String.class)),
                        r.get("object_count", Integer.class), r.get("read_at", OffsetDateTime.class).toInstant())).stream()
                .sorted(java.util.Comparator.comparing(ClassCount::request)).toList());
    }

    @Override
    public Map<Request, Integer> requestCounts(String runId) {
        return transactions.inTransaction(db -> {
            Map<Request, Integer> counts = new EnumMap<>(Request.class);
            db.fetch("select request_id, object_count from topology_source_read_request "
                            + "where run_id = ? and object_count is not null", runId)
                    .forEach(r -> counts.put(Request.valueOf(r.get("request_id", String.class)),
                            r.get("object_count", Integer.class)));
            return counts;
        });
    }

    @Override
    public Map<Request, Outcome> outcomes(String runId) {
        return transactions.inTransaction(db -> {
            Map<Request, Outcome> outcomes = new EnumMap<>(Request.class);
            db.fetch("select request_id, outcome from topology_source_read_request where run_id = ?", runId)
                    .forEach(r -> outcomes.put(Request.valueOf(r.get("request_id", String.class)),
                            Outcome.valueOf(r.get("outcome", String.class))));
            return outcomes;
        });
    }

    @Override
    public Snapshot read(String deviceId) {
        // The shared form of the lock finishRun takes: a run that ends meanwhile is read whole or not at all.
        return transactions.inTransaction(db -> {
            db.execute("select pg_advisory_xact_lock_shared(hashtextextended({0}, 0))", lockName(deviceId));
            Map<Request, ClassRead> classes = new EnumMap<>(Request.class);
            db.fetch("select request_id, run_id, read_at, row_count from topology_source_class_read where device_id = ?",
                            deviceId)
                    .forEach(r -> classes.put(Request.valueOf(r.get("request_id", String.class)),
                            new ClassRead(r.get("run_id", String.class), r.get("read_at", OffsetDateTime.class).toInstant(),
                                    r.get("row_count", Integer.class))));
            Map<String, List<Map<String, String>>> tables = new LinkedHashMap<>();
            for (String table : TABLES) {
                Map<String, Map<String, String>> rows = new LinkedHashMap<>();
                db.fetch("select t.request_id, t.row_no, e.key, e.value from " + table + " t "
                                + "cross join lateral jsonb_each_text(to_jsonb(t) - 'device_id') e where t.device_id = ? "
                                + "order by t.request_id, t.row_no, e.key", deviceId)
                        .forEach(r -> rows.computeIfAbsent(r.get("request_id", String.class) + "/" + r.get("row_no"),
                                        k -> new LinkedHashMap<>())
                                .put(r.get("key", String.class), r.get("value", String.class)));
                tables.put(table, List.copyOf(rows.values()));
            }
            return new Snapshot(classes, tables);
        });
    }

    private static String lockName(String deviceId) {
        return "topology-source:" + deviceId;
    }

    private static Instant instant(Record record, String column) {
        OffsetDateTime value = record.get(column, OffsetDateTime.class);
        return value == null ? null : value.toInstant();
    }

    /** Null when there is none. The names are closed words ({@code RequestResult}), so nothing needs escaping. */
    private static String json(Map<String, Integer> counts) {
        return counts.isEmpty() ? null : new java.util.TreeMap<>(counts).entrySet().stream()
                .map(count -> "\"" + count.getKey() + "\":" + count.getValue())
                .collect(java.util.stream.Collectors.joining(",", "{", "}"));
    }

    private static String text(Integer value) {
        return value == null ? null : value.toString();
    }

    private static String stamp(Instant at) {
        return at.truncatedTo(ChronoUnit.MICROS).toString();
    }
}
