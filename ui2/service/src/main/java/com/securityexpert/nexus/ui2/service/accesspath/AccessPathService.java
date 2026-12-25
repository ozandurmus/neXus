package com.securityexpert.nexus.ui2.service.accesspath;

import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.accesspath.AccessPathInput;
import com.securityexpert.nexus.ui2.persistence.accesspath.AccessPathStore;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * The access path report (PO_DECISION_RECORD_2026_12_23): saved queries, their runs and results.
 * The service asks no server; a run is queued for the general ui2-worker. Every answer names its source (TUFIN) and, where it
 * carries a result, when that was read.
 */
public final class AccessPathService {

    static final String SOURCE = "TUFIN";
    static final int PAGE_SIZE = 10;
    private static final Set<String> PERMITTING = Set.of("PERMITS", "PERMITS_ALL");
    private static final Set<String> DENYING = Set.of("BLOCKS_REMAINING", "BLOCKS_SERVICES");
    private static final ObjectMapper MAPPER = new ObjectMapper();

    static final class Refusal extends RuntimeException {
        private final int status;
        private final String code;

        Refusal(int status, String code, String message) {
            super(message);
            this.status = status;
            this.code = code;
        }

        int status() {
            return status;
        }

        Map<String, Object> body() {
            return Map.of("error", code, "message", getMessage(), "source", SOURCE);
        }
    }

    private final AccessPathStore store;
    private final AccessPathMasking masking;

    public AccessPathService(AccessPathStore store, TopologyNamePseudonymizer names, SubnetPreservingIpMasker ips) {
        this.store = store;
        this.masking = new AccessPathMasking(names, ips);
    }

    // ------------------------------------------------------------------ reads

    Map<String, Object> list(boolean masked, boolean canRun) {
        requireMaskers(masked);
        Map<String, Object> body = head();
        body.put("enabled", store.settings().map(AccessPathStore.Settings::enabled).orElse(false));
        body.put("canRun", canRun && !masked);
        body.put("limits", Map.of("sources", AccessPathInput.MAX_SOURCES, "destinations", AccessPathInput.MAX_DESTINATIONS,
                "pairs", AccessPathInput.MAX_PAIRS, "services", List.of(AccessPathInput.ANY, "tcp:<port>", "udp:<port>")));
        List<Map<String, Object>> queries = new ArrayList<>();
        for (AccessPathStore.Query query : store.queries()) {
            Map<String, Object> row = queryRow(query, masked);
            row.put("latestRun", store.runs(query.queryId()).stream().findFirst().map(AccessPathService::runRow).orElse(null));
            queries.add(row);
        }
        body.put("queries", queries);
        return body;
    }

    Map<String, Object> runs(String queryId, boolean masked) {
        requireMaskers(masked);
        AccessPathStore.Query query = query(queryId);
        Map<String, Object> body = head();
        body.put("query", queryRow(query, masked));
        body.put("runs", store.runs(query.queryId()).stream().map(AccessPathService::runRow).toList());
        return body;
    }

    Map<String, Object> run(String runId, boolean masked) {
        requireMaskers(masked);
        Map<String, Object> body = head();
        body.put("run", runRow(existingRun(runId)));
        return body;
    }

    Map<String, Object> pairs(String runId, int page, boolean masked) {
        requireMaskers(masked);
        if (page < 0 || page > AccessPathInput.MAX_PAIRS) throw new Refusal(400, "PAGE_INVALID", "No such page.");
        AccessPathStore.Run run = existingRun(runId);
        Map<String, Object> body = head();
        body.put("run", runRow(run));
        body.put("page", page);
        body.put("pageSize", PAGE_SIZE);
        body.put("pairs", store.pairs(run.runId(), page * PAGE_SIZE, PAGE_SIZE).stream().map(p -> pairRow(p, masked)).toList());
        return body;
    }

    // ------------------------------------------------------------------ the file export

    /** True when a run of this id exists. */
    public boolean runExists(String runId) {
        return runId != null && store.run(runId).isPresent();
    }

    /**
     * One run with its query and every pair, for the file export: the same rows, and for a masked view the same
     * pseudonyms, as the screen routes answer.
     */
    public Map<String, Object> export(String runId, boolean masked) {
        requireMaskers(masked);
        AccessPathStore.Run run = existingRun(runId);
        Map<String, Object> body = head();
        body.put("run", runRow(run));
        body.put("query", queryRow(query(run.queryId()), masked));
        List<Map<String, Object>> pairs = new ArrayList<>();
        for (int offset = 0; offset < run.pairsTotal(); offset += PAGE_SIZE) {
            store.pairs(run.runId(), offset, PAGE_SIZE).forEach(p -> pairs.add(pairRow(p, masked)));
        }
        body.put("pairs", pairs);
        return body;
    }

    /**
     * Every pair of these runs as stored, for the source reach report: it reads the path only. An unknown id is no run.
     * A pair that was not answered carries its run's failure code.
     */
    public List<AccessPathStore.Pair> answeredPairs(List<String> runIds) {
        List<AccessPathStore.Pair> out = new ArrayList<>();
        for (String runId : runIds) {
            AccessPathStore.Run run = store.run(runId).orElse(null);
            if (run == null) continue;
            for (int offset = 0; offset < run.pairsTotal(); offset += PAGE_SIZE) {
                for (AccessPathStore.Pair p : store.pairs(run.runId(), offset, PAGE_SIZE)) {
                    out.add("DONE".equals(p.state()) || p.failureCode() != null || run.failureCode() == null ? p
                            : new AccessPathStore.Pair(p.pairNo(), p.sourceIp(), p.destinationIp(), p.service(), p.state(),
                                    run.failureCode(), p.verdict(), p.readAt(), p.detailJson(), p.excludedUserRules(),
                                    p.ciscoListsIgnored(), p.unverifiedSourceRules(), p.rules()));
                }
            }
        }
        return out;
    }

    // ------------------------------------------------------------------ writes

    Map<String, Object> create(String actor, String name, List<String> sources, List<String> destinations, String service,
            String lines) {
        return create(actor, name, sources, destinations, service, lines, true);
    }

    /** {@code saved} false: an unnamed check, not listed with the saved queries; {@link #update} saves it under a name. */
    Map<String, Object> create(String actor, String name, List<String> sources, List<String> destinations, String service,
            String lines, boolean saved) {
        AccessPathInput input = input(name, sources, destinations, service, lines);
        Anchor anchor = anchor(input);
        String id = store.create(actor, input.name(), anchor.sources(), anchor.destinations(), anchor.service(), accesses(input),
                input.unreadableLines());
        if (!saved) store.markUnsaved(actor, id);
        return saved(id);
    }

    Map<String, Object> update(String actor, String queryId, String name, List<String> sources, List<String> destinations,
            String service, String lines) {
        AccessPathInput input = input(name, sources, destinations, service, lines);
        String id = id(queryId);
        Anchor anchor = anchor(input);
        if (!store.update(actor, id, input.name(), anchor.sources(), anchor.destinations(), anchor.service(), accesses(input),
                input.unreadableLines())) {
            throw notFound();
        }
        return saved(id);
    }

    /** What the list columns of the query hold: the lists, or for a line query its first access. */
    private record Anchor(List<String> sources, List<String> destinations, String service) {
    }

    private static Anchor anchor(AccessPathInput input) {
        if (input.accesses().isEmpty()) return new Anchor(input.sources(), input.destinations(), input.service());
        AccessPathInput.Access first = input.accesses().get(0);
        return new Anchor(List.of(first.source()), List.of(first.destination()), first.service());
    }

    /** The accesses of a line query as the store keeps them; {@code null} for a list query. */
    private static String accesses(AccessPathInput input) {
        if (input.accesses().isEmpty()) return null;
        try {
            return MAPPER.writeValueAsString(input.accesses().stream()
                    .map(a -> List.of(a.source(), a.destination(), a.service())).toList());
        } catch (JsonProcessingException impossible) {
            throw new IllegalStateException("ACCESS_PATH_QUERY_NOT_WRITABLE");
        }
    }

    Map<String, Object> retire(String actor, String queryId) {
        if (!store.retire(actor, id(queryId))) throw notFound();
        Map<String, Object> body = head();
        body.put("retired", true);
        return body;
    }

    /** Queues a new run, or with {@code resumeRunId} a cancelled or failed one again with its answered pairs kept. */
    Map<String, Object> start(String actor, String queryId, String resumeRunId) {
        AccessPathStore.Query query = query(queryId);
        if (query.retiredAt() != null) throw notFound();
        if (!store.settings().map(AccessPathStore.Settings::enabled).orElse(false)) {
            throw new Refusal(409, "TUFIN_DISABLED", "The Tufin connection is switched off; a Security Admin switches it on.");
        }
        String runId;
        if (resumeRunId != null && !resumeRunId.isBlank()) {
            runId = id(resumeRunId);
            if (!store.resumeRun(actor, query.queryId(), runId)) {
                throw new Refusal(409, "RUN_NOT_RESUMABLE", "Only a cancelled or failed run of this query can be resumed.");
            }
        } else {
            runId = store.queueRun(actor, query.queryId(), SOURCE).orElseThrow(AccessPathService::notFound);
        }
        Map<String, Object> body = head();
        body.put("run", runRow(existingRun(runId)));
        return body;
    }

    Map<String, Object> cancel(String actor, String runId) {
        AccessPathStore.Run run = existingRun(runId);
        if (!store.cancel(actor, run.runId())) throw new Refusal(409, "RUN_ALREADY_ENDED", "This run has already ended.");
        Map<String, Object> body = head();
        body.put("run", runRow(existingRun(runId)));
        return body;
    }

    // ------------------------------------------------------------------ rows

    private static Map<String, Object> head() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("source", SOURCE);
        return body;
    }

    private Map<String, Object> saved(String queryId) {
        Map<String, Object> body = head();
        body.put("query", queryRow(query(queryId), false));
        return body;
    }

    private Map<String, Object> queryRow(AccessPathStore.Query query, boolean masked) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("queryId", query.queryId());
        row.put("name", masked ? masking.queryName(query.name()) : query.name());
        List<List<String>> accesses = query.accessesJson() == null ? List.of()
                : read(query.accessesJson(), new TypeReference<List<List<String>>>() { });
        // A line query is shown with all the addresses of its accesses; its stored list columns hold the first one only.
        List<String> sources = accesses.isEmpty() ? query.sources() : accesses.stream().map(a -> a.get(0)).distinct().toList();
        List<String> destinations = accesses.isEmpty() ? query.destinations()
                : accesses.stream().map(a -> a.get(1)).distinct().toList();
        List<String> services = accesses.stream().map(a -> a.get(2)).distinct().toList();
        row.put("sources", masked ? masking.addresses(sources) : sources);
        row.put("destinations", masked ? masking.addresses(destinations) : destinations);
        row.put("service", services.isEmpty() ? query.service()
                : services.size() == 1 ? services.get(0) : AccessPathInput.PER_LINE);
        row.put("accesses", accesses.stream().map(a -> {
            Map<String, Object> access = new LinkedHashMap<>();
            access.put("sourceIp", masked ? masking.address(a.get(0)) : a.get(0));
            access.put("destinationIp", masked ? masking.address(a.get(1)) : a.get(1));
            access.put("service", a.get(2));
            return access;
        }).toList());
        row.put("unreadableLines", query.unreadableLines());
        row.put("saved", query.saved());
        row.put("updatedAt", text(query.updatedAt()));
        row.put("retired", query.retiredAt() != null);
        return row;
    }

    private static Map<String, Object> runRow(AccessPathStore.Run run) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("runId", run.runId());
        row.put("queryId", run.queryId());
        row.put("source", run.source());
        row.put("state", run.state());
        row.put("failureCode", run.failureCode());
        row.put("service", run.service());
        row.put("requestedAt", text(run.requestedAt()));
        row.put("finishedAt", text(run.finishedAt()));
        row.put("firstReadAt", text(run.firstReadAt()));
        row.put("readAt", text(run.lastReadAt()));
        row.put("cancelRequested", run.cancelRequested());
        row.put("pairsTotal", run.pairsTotal());
        row.put("pairsDone", run.pairsDone());
        row.put("pairsFailed", run.pairsFailed());
        row.put("verdicts", run.verdicts());
        row.put("excludedUserRules", run.excludedUserRules());
        row.put("ciscoListsIgnored", run.ciscoListsIgnored());
        return row;
    }

    private Map<String, Object> pairRow(AccessPathStore.Pair pair, boolean masked) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("pairNo", pair.pairNo());
        row.put("sourceIp", masked ? masking.address(pair.sourceIp()) : pair.sourceIp());
        row.put("destinationIp", masked ? masking.address(pair.destinationIp()) : pair.destinationIp());
        row.put("service", pair.service());
        row.put("state", pair.state());
        row.put("failureCode", pair.failureCode());
        row.put("verdict", pair.verdict());
        row.put("readAt", text(pair.readAt()));
        Map<String, Object> detail = pair.detailJson() == null ? Map.of() : read(pair.detailJson(), new TypeReference<>() { });
        row.put("routes", masked ? maskRoutes(maps(detail.get("routes"))) : maps(detail.get("routes")));
        List<String> blocking = detail.get("blockingFirewalls") instanceof List<?> list
                ? list.stream().map(String::valueOf).toList() : List.of();
        row.put("blockingFirewalls", masked ? blocking.stream().map(masking::device).toList() : blocking);
        row.put("pathIncomplete", Boolean.TRUE.equals(detail.get("pathIncomplete")));
        List<Map<String, Object>> routes = maps(detail.get("routes"));
        row.put("routeReasons", routes.stream().map(r -> r.get("reason")).filter(Objects::nonNull).distinct().toList());
        List<Map<String, Object>> open = routes.stream().filter(r -> "OPEN".equals(r.get("verdict"))).toList();
        row.put("commonServices", open.stream()
                .flatMap(r -> r.get("commonServices") instanceof List<?> list ? list.stream() : java.util.stream.Stream.empty())
                .map(String::valueOf).distinct().toList());
        row.put("commonServicesComplete", open.stream().noneMatch(r -> Boolean.FALSE.equals(r.get("commonServicesComplete"))));
        row.put("excludedUserRules", pair.excludedUserRules());
        row.put("ciscoListsIgnored", pair.ciscoListsIgnored());
        row.put("unverifiedSourceRules", pair.unverifiedSourceRules());
        List<Map<String, Object>> firewalls = maps(detail.get("routes")).stream()
                .flatMap(r -> maps(r.get("firewalls")).stream()).toList();
        row.put("firewallCount", (int) firewalls.stream().map(f -> String.valueOf(f.get("name"))).distinct().count());
        row.put("unknownReasons", firewalls.stream().filter(f -> f.get("unknownReason") != null)
                .map(f -> {
                    Map<String, Object> reason = new LinkedHashMap<>();
                    String firewall = String.valueOf(f.get("name"));
                    reason.put("firewall", masked ? masking.device(firewall) : firewall);
                    reason.put("reason", f.get("unknownReason"));
                    return reason;
                }).distinct().toList());
        row.put("blockingRules", blockingRules(pair.rules(), masked));
        row.put("permittingRules", pair.rules().stream().filter(r -> PERMITTING.contains(r.note()))
                .map(r -> ruleReference(r, masked)).toList());
        List<Map<String, Object>> rules = new ArrayList<>();
        int order = 0;
        for (AccessPathStore.RuleRow rule : pair.rules()) rules.add(ruleRow(++order, pair.service(), rule, masked));
        row.put("rules", rules);
        return row;
    }

    /** Of each blocking firewall the rule that decided, else its first denying rule. */
    private List<Map<String, Object>> blockingRules(List<AccessPathStore.RuleRow> rules, boolean masked) {
        Map<String, AccessPathStore.RuleRow> deciding = new LinkedHashMap<>();
        for (AccessPathStore.RuleRow rule : rules) {
            if (!"BLOCKING".equals(rule.role()) || !DENYING.contains(rule.note())) continue;
            AccessPathStore.RuleRow held = deciding.get(rule.firewall());
            if (held == null || !"BLOCKS_REMAINING".equals(held.note()) && "BLOCKS_REMAINING".equals(rule.note())) {
                deciding.put(rule.firewall(), rule);
            }
        }
        return deciding.values().stream().map(r -> ruleReference(r, masked)).toList();
    }

    private Map<String, Object> ruleReference(AccessPathStore.RuleRow rule, boolean masked) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("firewall", masked ? masking.device(rule.firewall()) : rule.firewall());
        row.put("ruleNumber", masked ? masking.ruleNumber(rule.ruleNumber()) : rule.ruleNumber());
        row.put("name", masked ? masking.ruleName(rule.ruleName()) : rule.ruleName());
        row.put("uid", masked ? masking.uid(rule.ruleUid()) : rule.ruleUid());
        return row;
    }

    private Map<String, Object> ruleRow(int order, String service, AccessPathStore.RuleRow rule, boolean masked) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("order", order);
        row.put("firewall", masked ? masking.device(rule.firewall()) : rule.firewall());
        row.put("vendor", masked ? AccessPathMasking.word(rule.vendor()) : rule.vendor());
        row.put("role", rule.role());
        row.put("ruleNumber", masked ? masking.ruleNumber(rule.ruleNumber()) : rule.ruleNumber());
        row.put("name", masked ? masking.ruleName(rule.ruleName()) : rule.ruleName());
        row.put("uid", masked ? masking.uid(rule.ruleUid()) : rule.ruleUid());
        // An internal id of the source says nothing to aiview and is withheld.
        row.put("tufinRuleId", masked ? null : rule.tufinRuleId());
        row.put("service", service);
        row.put("detailUnreadable", rule.detailUnreadable());
        Map<String, Object> members = rule.membersJson() == null ? Map.of() : read(rule.membersJson(), new TypeReference<>() { });
        row.put("sourceMembers", members(members.get("sources"), "address", masked));
        row.put("destinationMembers", members(members.get("destinations"), "address", masked));
        row.put("serviceMembers", members(members.get("services"), "service", masked));
        row.put("sources", cell(rule.sourcesJson(), "address", masked));
        row.put("sourceNegated", rule.sourceNegated());
        row.put("destinations", cell(rule.destinationsJson(), "address", masked));
        row.put("destinationNegated", rule.destinationNegated());
        row.put("services", cell(rule.servicesJson(), "service", masked));
        row.put("serviceNegated", rule.serviceNegated());
        row.put("applications", cell(rule.applicationsJson(), "application", masked));
        row.put("action", masked ? AccessPathMasking.action(rule.action()) : rule.action());
        row.put("listName", masked ? masking.listName(rule.listName()) : rule.listName());
        row.put("note", rule.note());
        row.put("sourceTypeNotVerified", rule.sourceUnverified());
        return row;
    }

    /** {@code null}: the members were not read. {@code total} counts all members, also those beyond the kept number. */
    private Map<String, Object> members(Object stored, String namespace, boolean masked) {
        if (!(stored instanceof Map<?, ?> side)) return null;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", side.get("total"));
        List<Map<String, Object>> members = maps(side.get("members"));
        out.put("members", masked ? members.stream().map(m -> masking.member(m, namespace)).toList() : members);
        return out;
    }

    /** A stored value list is either plain texts or {@code {name,type}} rows; the answer keeps the stored shape. */
    private Object cell(String json, String namespace, boolean masked) {
        List<Object> values = json == null ? List.of() : read(json, new TypeReference<>() { });
        if (!masked) return values;
        return values.stream().map(value -> {
            if (value instanceof Map<?, ?>) return masking.values(maps(List.of(value)), namespace).get(0);
            return masking.value(String.valueOf(value), null, namespace);
        }).toList();
    }

    private List<Map<String, Object>> maskRoutes(List<Map<String, Object>> routes) {
        return routes.stream().map(route -> {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("verdict", route.get("verdict"));
            out.put("hops", maps(route.get("hops")).stream().map(this::maskNode).toList());
            out.put("firewalls", maps(route.get("firewalls")).stream().map(this::maskNode).toList());
            // A reason word and ports identify nothing.
            out.put("reason", route.get("reason"));
            out.put("commonServices", route.get("commonServices"));
            out.put("commonServicesComplete", route.get("commonServicesComplete"));
            return out;
        }).toList();
    }

    private Map<String, Object> maskNode(Map<String, Object> node) {
        Map<String, Object> out = new LinkedHashMap<>(node);
        if (out.get("name") instanceof String name) out.put("name", masking.device(name));
        if (out.get("vendor") instanceof String vendor) out.put("vendor", AccessPathMasking.word(vendor));
        if (out.get("type") instanceof String type) out.put("type", AccessPathMasking.word(type));
        return out;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> maps(Object value) {
        if (!(value instanceof List<?> list)) return List.of();
        return list.stream().filter(Map.class::isInstance).map(m -> (Map<String, Object>) m).toList();
    }

    private static <T> T read(String json, TypeReference<T> type) {
        try {
            return MAPPER.readValue(json, type);
        } catch (IOException invalid) {
            throw new IllegalStateException("ACCESS_PATH_RESULT_UNREADABLE");
        }
    }

    // ------------------------------------------------------------------ checks

    private void requireMaskers(boolean masked) {
        if (masked && !masking.available()) throw new Refusal(503, "MASKING_UNAVAILABLE", "The masked view is not available.");
    }

    private static AccessPathInput input(String name, List<String> sources, List<String> destinations, String service,
            String lines) {
        try {
            return lines == null || lines.isBlank() ? AccessPathInput.of(name, sources, destinations, service)
                    : AccessPathInput.ofLines(name, lines);
        } catch (AccessPathInput.Invalid invalid) {
            throw new Refusal(400, invalid.code(), switch (invalid.code()) {
                case "NAME_INVALID" -> "Give the query a name of at most " + AccessPathInput.MAX_NAME + " characters.";
                case "SOURCES_INVALID" -> "Enter 1 to " + AccessPathInput.MAX_SOURCES + " source IPv4 addresses.";
                case "DESTINATIONS_INVALID" -> "Enter 1 to " + AccessPathInput.MAX_DESTINATIONS + " destination IPv4 addresses.";
                case "TOO_MANY_PAIRS" -> "At most " + AccessPathInput.MAX_PAIRS + " source and destination pairs.";
                case "SERVICE_NOT_SUPPORTED" -> "The service is \"any\", \"tcp:<port>\" or \"udp:<port>\".";
                // Names line numbers only, never a value.
                case "NO_ACCESS_READ" -> invalid.getMessage();
                default -> "The query is not valid.";
            });
        }
    }

    /** Ids are this store's own UUIDs, matched as written; anything else is simply unknown. */
    private static String id(String value) {
        try {
            if (value != null && value.equals(UUID.fromString(value).toString())) return value;
        } catch (IllegalArgumentException notAnId) {
            // falls through
        }
        throw notFound();
    }

    private AccessPathStore.Query query(String queryId) {
        return store.query(id(queryId)).orElseThrow(AccessPathService::notFound);
    }

    private AccessPathStore.Run existingRun(String runId) {
        return store.run(id(runId)).orElseThrow(AccessPathService::notFound);
    }

    private static Refusal notFound() {
        return new Refusal(404, "NOT_FOUND", "No such query or run.");
    }

    private static String text(java.time.Instant at) {
        return at == null ? null : at.toString();
    }
}
