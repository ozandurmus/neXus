package com.securityexpert.nexus.ui2.persistence.topology;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.UnaryOperator;

/**
 * What the approved APIC, NetScaler and F5 reads say about routes and policy (V439, V451). A source is its registered device
 * row.
 * One request is one class of data: finishing a run replaces the rows of every request that answered {@link Outcome#OK}, in one
 * transaction; every other request keeps its earlier rows and their read time.
 */
public interface TopologySourceRepository {

    enum SourceKind {
        ACI_APIC("cisco_apic"), CITRIX_ADC("citrix_adc"), F5_BIGIP("f5_bigip");

        private final String vendor;

        SourceKind(String vendor) {
            this.vendor = vendor;
        }

        public String vendor() {
            return vendor;
        }
    }

    /** The approved requests, named by their contract row. A session request carries no data. */
    enum Request {
        A0a(SourceKind.ACI_APIC, false), A1(SourceKind.ACI_APIC, true), A2(SourceKind.ACI_APIC, true),
        A3(SourceKind.ACI_APIC, true), A4(SourceKind.ACI_APIC, true), A5(SourceKind.ACI_APIC, true),
        A6(SourceKind.ACI_APIC, true), A7(SourceKind.ACI_APIC, true), A9(SourceKind.ACI_APIC, true),
        A10(SourceKind.ACI_APIC, true), A8(SourceKind.ACI_APIC, true), A11(SourceKind.ACI_APIC, true),
        A12(SourceKind.ACI_APIC, true), A13(SourceKind.ACI_APIC, true), A14(SourceKind.ACI_APIC, true),
        A0b(SourceKind.ACI_APIC, false),
        N0a(SourceKind.CITRIX_ADC, false), N15(SourceKind.CITRIX_ADC, true), N5(SourceKind.CITRIX_ADC, true),
        N6(SourceKind.CITRIX_ADC, true), N7(SourceKind.CITRIX_ADC, true), N9(SourceKind.CITRIX_ADC, true),
        N11a(SourceKind.CITRIX_ADC, true), N11b(SourceKind.CITRIX_ADC, true), N12a(SourceKind.CITRIX_ADC, true),
        N12b(SourceKind.CITRIX_ADC, true), N12c(SourceKind.CITRIX_ADC, true), N12d(SourceKind.CITRIX_ADC, true),
        N13a(SourceKind.CITRIX_ADC, true), N13b(SourceKind.CITRIX_ADC, true), N0b(SourceKind.CITRIX_ADC, false),
        S1(SourceKind.F5_BIGIP, true), S2(SourceKind.F5_BIGIP, true), S3(SourceKind.F5_BIGIP, true),
        S4(SourceKind.F5_BIGIP, true), S5(SourceKind.F5_BIGIP, true), S6(SourceKind.F5_BIGIP, true),
        S7(SourceKind.F5_BIGIP, true), S8(SourceKind.F5_BIGIP, true), S9(SourceKind.F5_BIGIP, true),
        S10(SourceKind.F5_BIGIP, true);

        private final SourceKind kind;
        private final boolean data;

        Request(SourceKind kind, boolean data) {
            this.kind = kind;
            this.data = data;
        }

        public SourceKind kind() {
            return kind;
        }

        public boolean data() {
            return data;
        }
    }

    /**
     * {@link #NO_OBJECTS_RETURNED}: answered, but not confirmed empty (NetScaler contract 3.4): the earlier rows stay. An
     * APIC request that completely read zero objects is {@link #OK} with no rows. {@link #PARSER_NOT_VALIDATED}: an F5 row
     * (S8-S10) answered with objects before its parser is validated: only their count is kept (F5 contract 7).
     */
    enum Outcome {
        OK, NO_OBJECTS_RETURNED, NOT_SENT, HTTP_ERROR, DEVICE_ERROR, TIMEOUT, UNREADABLE, TRUNCATED, INCONSISTENT,
        UNEXPECTED_CONTENT, PARSER_NOT_VALIDATED;

        /** The request answered: read, blank, or counted before its parser is validated. */
        public boolean answeredOrCountedOnly() {
            return this == OK || this == NO_OBJECTS_RETURNED || this == PARSER_NOT_VALIDATED;
        }
    }

    enum RunState { RUNNING, COMPLETE, PARTIAL, FAILED }

    /**
     * One request of a run. Only an {@link Outcome#OK} data request may carry rows. {@code settingCounts} are numbers about
     * the answer under closed names (S7: servers by kind and by absent setting), never a value of it.
     */
    record RequestResult(Request request, Outcome outcome, Integer objectCount, Instant readAt, List<TopologyRow> rows,
            Map<String, Integer> settingCounts) {
        public RequestResult(Request request, Outcome outcome, Integer objectCount, Instant readAt, List<TopologyRow> rows) {
            this(request, outcome, objectCount, readAt, rows, Map.of());
        }

        public RequestResult {
            Objects.requireNonNull(request, "request");
            Objects.requireNonNull(outcome, "outcome");
            Objects.requireNonNull(readAt, "readAt");
            rows = List.copyOf(rows);
            settingCounts = Map.copyOf(settingCounts);
            if (!settingCounts.keySet().stream().allMatch(name -> name.matches("[a-z][a-z0-9_]{0,63}"))) {
                throw new IllegalArgumentException("a count is named by a closed word");
            }
            if (!rows.isEmpty() && (outcome != Outcome.OK || !request.data())) {
                throw new IllegalArgumentException("rows only from a data request that answered OK: " + request);
            }
        }
    }

    record Run(String runId, SourceKind kind, RunState state, String failureCode, Instant startedAt, Instant finishedAt) {
    }

    /** Where the stored rows of a request come from. A request without one was never read completely. */
    record ClassRead(String runId, Instant readAt, int rowCount) {
    }

    /** Stored rows per table; each row is column name to text value, with {@code request_id} and {@code row_no}. */
    record Snapshot(Map<Request, ClassRead> classes, Map<String, List<Map<String, String>>> tables) {

        private static final Set<String> ADDRESS_COLUMNS =
                Set.of("network", "gateway", "address", "next_hop",
                "destination", "ip_pattern", "source_network");

        public List<Map<String, String>> rows(String table) {
            return tables.getOrDefault(table, List.of());
        }

        /**
         * The view form of contract section 6: join keys removed, every address through {@code addressMask}. An IPv6 value
         * is withheld, because the product's address mask is IPv4 only.
         */
        public Snapshot masked(UnaryOperator<String> addressMask) {
            Map<String, List<Map<String, String>>> masked = new LinkedHashMap<>();
            tables.forEach((table, rows) -> {
                List<Map<String, String>> out = new ArrayList<>();
                for (Map<String, String> row : rows) {
                    Map<String, String> view = new LinkedHashMap<>();
                    row.forEach((column, value) -> {
                        if (column.endsWith("_key") || column.endsWith("_keys")) {
                            return;
                        }
                        if (value != null && ADDRESS_COLUMNS.contains(column)) {
                            view.put(column, value.indexOf(':') >= 0 ? "IPV6-WITHHELD" : addressMask.apply(value));
                        } else {
                            view.put(column, value);
                        }
                    });
                    out.add(view);
                }
                masked.put(table, out);
            });
            return new Snapshot(classes, masked);
        }
    }

    /** Starts a run of a registered source of that vendor; refuses another device. */
    String startRun(String actor, String deviceId, SourceKind kind, Instant at);

    /**
     * Ends a running run, atomically: records every request (a data request not named is {@code NOT_SENT}), replaces the rows
     * of each data request that answered OK unless a later run already wrote them, and sets the state from the outcomes.
     */
    RunState finishRun(String actor, String runId, Instant at, String failureCode, List<RequestResult> results);

    Optional<Run> latestRun(String deviceId);

    /** The newest run of this source that has ended, whatever its outcome; empty when there is none. */
    default Optional<Run> latestFinishedRun(String deviceId) {
        return latestRun(deviceId).filter(run -> run.state() != RunState.RUNNING);
    }

    /** The newest run of this source in which every read answered; empty when there is none. */
    Optional<Run> latestCompleteRun(String deviceId);

    /**
     * As {@link #latestCompleteRun}, also counting a run whose only unread classes are the count-only ones
     * ({@code PARSER_NOT_VALIDATED}, F5 contract 7): the unit counts as read.
     */
    default Optional<Run> latestReadRun(String deviceId) {
        return latestCompleteRun(deviceId);
    }

    /** The view word of a run that is partial only because of count-only classes. */
    String COMPLETE_EXCEPT_COUNTS = "COMPLETE_EXCEPT_COUNTS";

    /** The state word a screen gets for this run; the stored state stays as it is. */
    static String viewState(Run run, Map<Request, Outcome> outcomes) {
        boolean countsOnly = run.kind() == SourceKind.F5_BIGIP && run.state() == RunState.PARTIAL && outcomes.entrySet()
                .stream().filter(e -> e.getKey().data()).allMatch(e -> e.getValue().answeredOrCountedOnly());
        return countsOnly ? COMPLETE_EXCEPT_COUNTS : run.state().name();
    }

    /** How many objects the last complete answer of one request held, and its age. */
    record ClassCount(Request request, Integer objects, Instant readAt) {
    }

    /** One entry per request that was ever read completely; a missing one was never read, which is not zero. */
    List<ClassCount> classCounts(String deviceId);

    /** The object count one run recorded per request, also for a request that stored no rows (F5 S8-S10). */
    default Map<Request, Integer> requestCounts(String runId) {
        return Map.of();
    }

    /** The outcomes of one run, by request. */
    Map<Request, Outcome> outcomes(String runId);

    Snapshot read(String deviceId);
}
