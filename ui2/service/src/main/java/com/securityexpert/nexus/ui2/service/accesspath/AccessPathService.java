package com.securityexpert.nexus.ui2.service.accesspath;

import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.accesspath.AccessPathInput;
import com.securityexpert.nexus.ui2.persistence.accesspath.AccessPathStore;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * The access path report (PO_DECISION_RECORD_2026_12_23): saved queries, their runs and results, and the Tufin connection.
 * The service asks no server; a run is queued for the general ui2-worker. Every answer names its source (TUFIN) and, where it
 * carries a result, when that was read.
 */
public final class AccessPathService {

    static final String SOURCE = "TUFIN";
    static final int PAGE_SIZE = 10;
    private static final Pattern HOST = Pattern.compile("[A-Za-z0-9]([A-Za-z0-9.\\-]{0,251}[A-Za-z0-9])?");
    private static final ObjectMapper MAPPER = new ObjectMapper();

    /** The pinned certificate of the Tufin endpoint. */
    public interface Certificates {
        List<HttpsCertificateTrustRepository.Entry> entries(String host, int port);

        boolean accept(String host, int port, String pendingId, String actor);
    }

    /** Whether a credential reference exists; its secret is never read here. */
    public interface Credentials {
        boolean exists(String credentialReferenceId);
    }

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
    private final Certificates certificates;
    private final Credentials credentials;
    private final AccessPathMasking masking;

    public AccessPathService(AccessPathStore store, Certificates certificates, Credentials credentials,
            TopologyNamePseudonymizer names, SubnetPreservingIpMasker ips) {
        this.store = store;
        this.certificates = certificates;
        this.credentials = credentials;
        this.masking = new AccessPathMasking(names, ips);
    }

    // ------------------------------------------------------------------ reads

    Map<String, Object> list(boolean masked, boolean canRun) {
        requireMaskers(masked);
        Map<String, Object> body = head();
        body.put("enabled", store.settings().map(AccessPathStore.Settings::enabled).orElse(false));
        body.put("canRun", canRun && !masked);
        body.put("limits", Map.of("sources", AccessPathInput.MAX_SOURCES, "destinations", AccessPathInput.MAX_DESTINATIONS,
                "pairs", AccessPathInput.MAX_PAIRS, "services", List.of(AccessPathInput.ANY)));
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

    // ------------------------------------------------------------------ writes

    Map<String, Object> create(String actor, String name, List<String> sources, List<String> destinations, String service) {
        AccessPathInput input = input(name, sources, destinations, service);
        String id = store.create(actor, input.name(), input.sources(), input.destinations(), input.service());
        return saved(id);
    }

    Map<String, Object> update(String actor, String queryId, String name, List<String> sources, List<String> destinations,
            String service) {
        AccessPathInput input = input(name, sources, destinations, service);
        String id = id(queryId);
        if (!store.update(actor, id, input.name(), input.sources(), input.destinations(), input.service())) throw notFound();
        return saved(id);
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

    // ------------------------------------------------------------------ the connection

    Map<String, Object> settings() {
        Map<String, Object> body = head();
        AccessPathStore.Settings settings = store.settings().orElse(null);
        body.put("host", settings == null ? "" : settings.host());
        body.put("port", settings == null ? 443 : settings.port());
        body.put("enabled", settings != null && settings.enabled());
        body.put("credentialReferenceId", settings == null ? null : settings.credentialReferenceId());
        body.put("updatedAt", settings == null ? null : text(settings.updatedAt()));
        List<Map<String, Object>> entries = new ArrayList<>();
        if (settings != null) {
            for (var entry : certificates.entries(settings.host(), settings.port())) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("certificateId", entry.trustEntryId());
                row.put("status", entry.status());
                row.put("fingerprintSha256", entry.certificate().fingerprintSha256());
                row.put("subject", entry.certificate().subjectCn());
                row.put("issuer", entry.certificate().issuerCn());
                row.put("notAfter", text(entry.certificate().notAfter()));
                entries.add(row);
            }
        }
        body.put("certificates", entries);
        return body;
    }

    Map<String, Object> saveSettings(String actor, String host, Integer port, Boolean enabled, String credentialReferenceId,
            String acceptCertificateId) {
        String cleanHost = host == null ? "" : host.trim();
        if (!HOST.matcher(cleanHost).matches()) {
            throw new Refusal(400, "HOST_INVALID", "Enter the Tufin server's name or IPv4 address, without https:// or a path.");
        }
        int cleanPort = port == null ? 443 : port;
        if (cleanPort < 1 || cleanPort > 65535) throw new Refusal(400, "PORT_INVALID", "The port is 1 to 65535.");
        String reference = credentialReferenceId == null || credentialReferenceId.isBlank() ? null : credentialReferenceId.trim();
        if (reference != null && !credentials.exists(reference)) {
            throw new Refusal(400, "CREDENTIAL_NOT_FOUND", "No credential with this reference exists.");
        }
        boolean on = Boolean.TRUE.equals(enabled);
        if (on && reference == null) {
            throw new Refusal(400, "CREDENTIAL_REQUIRED", "Choose a credential before switching the connection on.");
        }
        store.saveSettings(actor, cleanHost, cleanPort, on, reference);
        if (acceptCertificateId != null && !acceptCertificateId.isBlank()
                && !certificates.accept(cleanHost, cleanPort, acceptCertificateId.trim(), actor)) {
            throw new Refusal(409, "CERTIFICATE_NOT_PENDING", "That certificate is no longer waiting for acceptance.");
        }
        return settings();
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
        row.put("sources", masked ? masking.addresses(query.sources()) : query.sources());
        row.put("destinations", masked ? masking.addresses(query.destinations()) : query.destinations());
        row.put("service", query.service());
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
        row.put("excludedUserRules", pair.excludedUserRules());
        row.put("ciscoListsIgnored", pair.ciscoListsIgnored());
        row.put("unverifiedSourceRules", pair.unverifiedSourceRules());
        List<Map<String, Object>> rules = new ArrayList<>();
        int order = 0;
        for (AccessPathStore.RuleRow rule : pair.rules()) rules.add(ruleRow(++order, rule, masked));
        row.put("rules", rules);
        return row;
    }

    private Map<String, Object> ruleRow(int order, AccessPathStore.RuleRow rule, boolean masked) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("order", order);
        row.put("firewall", masked ? masking.device(rule.firewall()) : rule.firewall());
        row.put("vendor", masked ? AccessPathMasking.word(rule.vendor()) : rule.vendor());
        row.put("role", rule.role());
        row.put("ruleNumber", masked ? masking.ruleNumber(rule.ruleNumber()) : rule.ruleNumber());
        row.put("name", masked ? masking.ruleName(rule.ruleName()) : rule.ruleName());
        row.put("uid", masked ? masking.uid(rule.ruleUid()) : rule.ruleUid());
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

    private static AccessPathInput input(String name, List<String> sources, List<String> destinations, String service) {
        try {
            return AccessPathInput.of(name, sources, destinations, service);
        } catch (AccessPathInput.Invalid invalid) {
            throw new Refusal(400, invalid.code(), switch (invalid.code()) {
                case "NAME_INVALID" -> "Give the query a name of at most " + AccessPathInput.MAX_NAME + " characters.";
                case "SOURCES_INVALID" -> "Enter 1 to " + AccessPathInput.MAX_SOURCES + " source IPv4 addresses.";
                case "DESTINATIONS_INVALID" -> "Enter 1 to " + AccessPathInput.MAX_DESTINATIONS + " destination IPv4 addresses.";
                case "TOO_MANY_PAIRS" -> "At most " + AccessPathInput.MAX_PAIRS + " source and destination pairs.";
                case "SERVICE_NOT_SUPPORTED" -> "Only the service \"any\" is supported for now.";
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
