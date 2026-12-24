package com.securityexpert.nexus.ui2.service.accesspath;

import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.UnaryOperator;
import java.util.regex.Pattern;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.accesspath.rulequery.RuleQueryInput;
import com.securityexpert.nexus.ui2.persistence.accesspath.AccessPathStore;
import com.securityexpert.nexus.ui2.persistence.accesspath.TufinRuleQueryStore;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * The ready-made Tufin rule queries (PO 2026-12-23). The service asks no server: a query is queued for the general
 * ui2-worker, and its stored result is read here, masked for aiview. A firewall that was not read is listed as such with the
 * reason, and an address no rule was found for is called unmatched only when every chosen firewall was read and no rule was
 * left undecided.
 */
public final class TufinRuleQueryService {

    static final int ROWS_PER_PAGE = 200;
    static final int ADDRESS_RULES_SHOWN = 500;
    private static final ObjectMapper MAPPER = new ObjectMapper();
    /** What a service member's value can say besides names: protocols and port numbers, which identify nothing. */
    private static final String SERVICE_WORD = "(?:(?:tcp|udp)/[0-9]{1,5}(?:-[0-9]{1,5})?|icmp|any|other IP protocol|"
            + "ip protocol [0-9]{1,3})";
    private static final Pattern SERVICE_VALUE = Pattern.compile(SERVICE_WORD + "(?:, " + SERVICE_WORD + ")*+");

    /** A query as the screen and the command give it; every field but {@code type} may be absent. */
    public record Request(String type, List<String> targets, List<String> ports, List<String> publicNetworks,
            List<String> sourceAddresses, List<String> destinationAddresses, Boolean sourceAnyOnly, Boolean destinationAnyOnly,
            Boolean serviceAnyOnly, Boolean leaveOutUserRules) {
    }

    private final TufinRuleQueryStore store;
    private final AccessPathStore connection;
    private final AccessPathMasking masking;
    private final TopologyNamePseudonymizer names;

    public TufinRuleQueryService(TufinRuleQueryStore store, AccessPathStore connection, TopologyNamePseudonymizer names,
            SubnetPreservingIpMasker ips) {
        this.store = store;
        this.connection = connection;
        this.masking = new AccessPathMasking(names, ips);
        this.names = names;
    }

    // ------------------------------------------------------------------ reads and writes

    Map<String, Object> list(boolean masked, boolean canRun) {
        requireMaskers(masked);
        Map<String, Object> body = head();
        body.put("enabled", connection.settings().map(AccessPathStore.Settings::enabled).orElse(false));
        body.put("canRun", canRun && !masked);
        body.put("types", List.of("OPEN_FROM_INTERNET", "OPEN_TO_INTERNET", "ANY_ANY", "BY_ADDRESS"));
        body.put("limits", Map.of("targets", RuleQueryInput.MAX_TARGETS, "ports", RuleQueryInput.MAX_PORTS,
                "publicNetworks", RuleQueryInput.MAX_NETWORKS, "addresses", RuleQueryInput.MAX_ADDRESSES,
                "rowsPerPage", ROWS_PER_PAGE));
        body.put("runs", store.runs(TufinRuleQueryStore.KEPT_RUNS).stream().map(r -> runRow(r, masked)).toList());
        return body;
    }

    Map<String, Object> start(String actor, Request request) {
        RuleQueryInput input;
        try {
            input = RuleQueryInput.of(request.type(), request.targets(), request.ports(), request.publicNetworks(),
                    request.sourceAddresses(), request.destinationAddresses(), Boolean.TRUE.equals(request.sourceAnyOnly()),
                    Boolean.TRUE.equals(request.destinationAnyOnly()), Boolean.TRUE.equals(request.serviceAnyOnly()),
                    request.leaveOutUserRules());
        } catch (RuleQueryInput.Invalid invalid) {
            throw new AccessPathService.Refusal(400, invalid.code(), invalid.getMessage());
        }
        if (!connection.settings().map(AccessPathStore.Settings::enabled).orElse(false)) {
            throw new AccessPathService.Refusal(409, "TUFIN_DISABLED",
                    "The Tufin connection is switched off; a Security Admin switches it on.");
        }
        String runId = store.queue(actor, input.type().name(), json(input));
        Map<String, Object> body = head();
        body.put("run", runRow(existing(runId), false));
        body.put("warnings", input.warnings());
        return body;
    }

    Map<String, Object> cancel(String actor, String runId) {
        TufinRuleQueryStore.Run run = existing(runId);
        if (!store.cancel(actor, run.runId())) {
            throw new AccessPathService.Refusal(409, "RUN_ALREADY_ENDED", "This run has already ended.");
        }
        Map<String, Object> body = head();
        body.put("run", runRow(existing(runId), false));
        return body;
    }

    /** The run with what is known of each firewall; the rules are read page by page with {@link #rows}. */
    Map<String, Object> run(String runId, boolean masked) {
        requireMaskers(masked);
        TufinRuleQueryStore.Run run = existing(runId);
        Map<String, Object> result = object(run.resultJson());
        List<TufinRuleQueryStore.Firewall> firewalls = store.firewalls(run.runId());
        Map<String, Object> body = head();
        body.put("run", runRow(run, masked));
        UnaryOperator<String> device = masked ? masking::device : UnaryOperator.identity();
        List<String> unknown = texts(result.get("unknownTargets"));
        body.put("unknownTargets", unknown.stream().map(device).toList());
        body.put("repeatedNames", texts(result.get("repeatedNames")).stream().map(device).toList());
        body.put("targetsNotTaken", result.getOrDefault("targetsNotTaken", 0));
        body.put("warnings", texts(result.get("warnings")));
        body.put("firewalls", firewalls.stream().map(f -> firewallRow(f, masked)).toList());
        if ("DEVICES".equals(run.kind())) {
            body.put("devices", maps(result.get("devices")).stream().map(d -> masked ? maskedDevice(d) : d).toList());
        }
        if ("BY_ADDRESS".equals(run.kind())) body.put("addresses", addresses(run, firewalls, !unknown.isEmpty(), masked));
        return body;
    }

    Map<String, Object> rows(String runId, int firewallNo, String section, int page, boolean masked) {
        requireMaskers(masked);
        if (!"HIT".equals(section) && !"NOT_EVALUATED".equals(section)) {
            throw new AccessPathService.Refusal(400, "SECTION_INVALID", "The section is HIT or NOT_EVALUATED.");
        }
        if (page < 0 || page > 100_000) throw new AccessPathService.Refusal(400, "PAGE_INVALID", "No such page.");
        TufinRuleQueryStore.Run run = existing(runId);
        TufinRuleQueryStore.Firewall firewall = store.firewalls(run.runId()).stream().filter(f -> f.firewallNo() == firewallNo)
                .findFirst().orElseThrow(TufinRuleQueryService::notFound);
        // One row more than a page says whether there is another.
        List<TufinRuleQueryStore.ResultRow> rows = store.rows(run.runId(), firewallNo, section, page * ROWS_PER_PAGE,
                ROWS_PER_PAGE + 1);
        Map<String, Object> body = head();
        body.put("runId", run.runId());
        body.put("firewall", firewallRow(firewall, masked));
        body.put("section", section);
        body.put("page", page);
        body.put("pageSize", ROWS_PER_PAGE);
        body.put("more", rows.size() > ROWS_PER_PAGE);
        body.put("rows", rows.stream().limit(ROWS_PER_PAGE).map(r -> {
            Map<String, Object> rule = object(r.ruleJson());
            return masked ? maskedRule(rule) : rule;
        }).toList());
        return body;
    }

    // ------------------------------------------------------------------ rows

    private Map<String, Object> runRow(TufinRuleQueryStore.Run run, boolean masked) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("runId", run.runId());
        row.put("type", run.kind());
        Map<String, Object> input = object(run.inputJson());
        if (masked) {
            input.put("targets", texts(input.get("targets")).stream().map(masking::device).toList());
            for (String field : List.of("publicNetworks", "sourceAddresses", "destinationAddresses")) {
                input.put(field, masking.addresses(texts(input.get(field))));
            }
        }
        row.put("input", input);
        row.put("state", run.state());
        row.put("failureCode", run.failureCode());
        row.put("requestedAt", text(run.requestedAt()));
        row.put("finishedAt", text(run.finishedAt()));
        row.put("cancelRequested", run.cancelRequested());
        row.put("firewallsTotal", run.firewalls());
        row.put("firewallsRead", run.done());
        row.put("firewallsNotRead", run.notRead());
        row.put("firstReadAt", text(run.firstReadAt()));
        row.put("readAt", text(run.lastReadAt()));
        return row;
    }

    private Map<String, Object> firewallRow(TufinRuleQueryStore.Firewall f, boolean masked) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("firewallNo", f.firewallNo());
        row.put("firewall", masked ? masking.device(f.name()) : f.name());
        row.put("vendor", masked ? AccessPathMasking.word(f.vendor()) : f.vendor());
        row.put("domain", masked ? masking.device(f.domain()) : f.domain());
        row.put("state", f.state());
        row.put("notReadReason", f.notReadReason());
        row.put("readAt", text(f.readAt()));
        Map<String, Object> summary = object(f.summaryJson());
        summary.remove("addresses");
        if (masked && !summary.isEmpty()) {
            if (summary.get("rulesFrom") instanceof String s) summary.put("rulesFrom", masking.device(s));
            if (summary.get("installedPolicy") instanceof String s) summary.put("installedPolicy", pseudonym("policy", s));
            summary.put("interfaceNetworks", masking.addresses(texts(summary.get("interfaceNetworks"))));
        }
        row.putAll(summary);
        return row;
    }

    private Map<String, Object> maskedDevice(Map<String, Object> device) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", null);
        out.put("name", masking.device(string(device, "name")));
        out.put("vendor", AccessPathMasking.word(string(device, "vendor")));
        out.put("model", AccessPathMasking.word(string(device, "model")));
        out.put("domain", masking.device(string(device, "domain")));
        out.put("parentId", null);
        out.put("policyHolder", device.get("policyHolder"));
        return out;
    }

    /** Of each asked address the rules that match it on any firewall, and in plain words when none does. */
    private List<Map<String, Object>> addresses(TufinRuleQueryStore.Run run, List<TufinRuleQueryStore.Firewall> firewalls,
            boolean unknownTargets, boolean masked) {
        Map<String, Object> input = object(run.inputJson());
        Map<String, Map<String, Object>> out = new LinkedHashMap<>();
        for (String side : List.of("SOURCE", "DESTINATION")) {
            if (Boolean.TRUE.equals(input.get("SOURCE".equals(side) ? "sourceAnyOnly" : "destinationAnyOnly"))) continue;
            for (String address : texts(input.get("SOURCE".equals(side) ? "sourceAddresses" : "destinationAddresses"))) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("side", side);
                row.put("address", address);
                row.put("matched", 0);
                row.put("uncertain", 0);
                row.put("rules", new ArrayList<Map<String, Object>>());
                out.put(side + " " + address, row);
            }
        }
        int unread = 0;
        for (TufinRuleQueryStore.Firewall firewall : firewalls) {
            if (!"DONE".equals(firewall.state())) {
                unread++;
                continue;
            }
            for (Map<String, Object> answer : maps(object(firewall.summaryJson()).get("addresses"))) {
                Map<String, Object> row = out.get(answer.get("side") + " " + answer.get("address"));
                if (row == null) continue;
                row.merge("matched", answer.get("matched"), (a, b) -> (Integer) a + (Integer) b);
                row.merge("uncertain", answer.get("uncertain"), (a, b) -> (Integer) a + (Integer) b);
                @SuppressWarnings("unchecked")
                List<Map<String, Object>> rules = (List<Map<String, Object>>) row.get("rules");
                for (Map<String, Object> rule : maps(answer.get("rules"))) {
                    if (rules.size() < ADDRESS_RULES_SHOWN) rules.add(masked ? maskedReference(rule) : rule);
                }
            }
        }
        boolean complete = "DONE".equals(run.state()) && unread == 0 && !unknownTargets;
        for (Map<String, Object> row : out.values()) {
            int matched = (Integer) row.get("matched");
            int uncertain = (Integer) row.get("uncertain");
            int kept = ((List<?>) row.get("rules")).size();
            row.put("notShown", matched > kept ? "+" + (matched - kept) + " more" : null);
            String status = matched > 0 ? "MATCHED" : complete && uncertain == 0 ? "NO_MATCH" : "NOT_CERTAIN";
            row.put("status", status);
            row.put("statement", switch (status) {
                case "MATCHED" -> matched + " rule(s) match this address.";
                case "NO_MATCH" -> "No rule matches this address on the chosen firewalls.";
                default -> "No rule was found, but the answer is not complete: " + uncertain + " rule(s) could not be decided, "
                        + unread + " firewall(s) not read" + (unknownTargets ? ", unknown names chosen" : "")
                        + ("DONE".equals(run.state()) ? "." : ", the run has not ended well.");
            });
            if (masked) row.put("address", masking.address((String) row.get("address")));
        }
        return new ArrayList<>(out.values());
    }

    private Map<String, Object> maskedReference(Map<String, Object> rule) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("firewall", masking.device(string(rule, "firewall")));
        out.put("policy", pseudonym("policy", string(rule, "policy")));
        out.put("ruleNumber", masking.ruleNumber(string(rule, "ruleNumber")));
        out.put("name", masking.ruleName(string(rule, "name")));
        out.put("uid", masking.uid(string(rule, "uid")));
        return out;
    }

    /** The aiview form of one result rule. Every field is named here; a field that is not is not shown. */
    private Map<String, Object> maskedRule(Map<String, Object> rule) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (String kept : List.of("group", "notEvaluatedReasons", "sourceNegated", "destinationNegated", "serviceNegated",
                "sourceZoneType", "destinationZoneType", "openPorts", "opensNonWeb")) {
            out.put(kept, rule.get(kept));
        }
        out.put("firewall", masking.device(string(rule, "firewall")));
        out.put("vendor", AccessPathMasking.word(string(rule, "vendor")));
        out.put("policy", pseudonym("policy", string(rule, "policy")));
        out.put("ruleNumber", masking.ruleNumber(string(rule, "ruleNumber")));
        out.put("ruleName", masking.ruleName(string(rule, "ruleName")));
        out.put("ruleUid", masking.uid(string(rule, "ruleUid")));
        out.put("tufinRuleId", null);
        out.put("action", AccessPathMasking.action(string(rule, "action")));
        out.put("ruleType", AccessPathMasking.word(string(rule, "ruleType")));
        out.put("sources", values(rule.get("sources"), "address"));
        out.put("destinations", values(rule.get("destinations"), "address"));
        out.put("services", values(rule.get("services"), "service"));
        out.put("applications", values(rule.get("applications"), "application"));
        out.put("urlCategories", values(rule.get("urlCategories"), "url-category"));
        out.put("sourceZones", values(rule.get("sourceZones"), "zone"));
        out.put("destinationZones", values(rule.get("destinationZones"), "zone"));
        out.put("ownNetworks", texts(rule.get("ownNetworks")).stream()
                .map(n -> "any".equals(n) || n.startsWith("+") ? n : masking.address(n)).toList());
        out.put("sourceMembers", members(rule.get("sourceMembers"), "address"));
        out.put("destinationMembers", members(rule.get("destinationMembers"), "address"));
        out.put("serviceMembers", members(rule.get("serviceMembers"), "service"));
        out.put("coveringDrop", rule.get("coveringDrop") instanceof Map<?, ?> m ? maskedCover(maps(List.of(m)).get(0)) : null);
        String comment = string(rule, "comment");
        out.put("comment", comment == null || comment.isEmpty() ? comment : "withheld");
        out.put("askedSources", masking.addresses(texts(rule.get("askedSources"))));
        out.put("askedDestinations", masking.addresses(texts(rule.get("askedDestinations"))));
        return out;
    }

    private Map<String, Object> maskedCover(Map<String, Object> cover) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ruleNumber", masking.ruleNumber(string(cover, "ruleNumber")));
        out.put("name", masking.ruleName(string(cover, "name")));
        out.put("uid", masking.uid(string(cover, "uid")));
        return out;
    }

    private List<String> values(Object stored, String namespace) {
        // "application-default" is the vendor's own word, not a name.
        return texts(stored).stream()
                .map(v -> "application-default".equalsIgnoreCase(v) ? v : masking.value(v, null, namespace)).toList();
    }

    private Map<String, Object> members(Object stored, String namespace) {
        if (!(stored instanceof Map<?, ?> side)) return null;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", side.get("total"));
        out.put("members", maps(side.get("members")).stream().map(m -> {
            Map<String, Object> masked = masking.member(m, namespace);
            if ("service".equals(namespace) && m.get("value") instanceof String v && SERVICE_VALUE.matcher(v).matches()) {
                masked.put("value", v);
            }
            return masked;
        }).toList());
        return out;
    }

    private String pseudonym(String namespace, String value) {
        return value == null || value.isEmpty() ? value : names.maskPolicyName(namespace, value);
    }

    // ------------------------------------------------------------------ checks and JSON

    private static Map<String, Object> head() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("source", AccessPathService.SOURCE);
        return body;
    }

    private void requireMaskers(boolean masked) {
        if (masked && !masking.available()) {
            throw new AccessPathService.Refusal(503, "MASKING_UNAVAILABLE", "The masked view is not available.");
        }
    }

    private TufinRuleQueryStore.Run existing(String runId) {
        try {
            if (runId != null && runId.equals(UUID.fromString(runId).toString())) {
                return store.run(runId).orElseThrow(TufinRuleQueryService::notFound);
            }
        } catch (IllegalArgumentException notAnId) {
            // falls through
        }
        throw notFound();
    }

    private static AccessPathService.Refusal notFound() {
        return new AccessPathService.Refusal(404, "NOT_FOUND", "No such query run.");
    }

    private static String string(Map<String, Object> map, String key) {
        return map.get(key) instanceof String s ? s : null;
    }

    private static List<String> texts(Object value) {
        return value instanceof List<?> list ? list.stream().map(String::valueOf).toList() : List.of();
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> maps(Object value) {
        if (!(value instanceof List<?> list)) return List.of();
        return list.stream().filter(Map.class::isInstance).map(m -> (Map<String, Object>) m).toList();
    }

    private static Map<String, Object> object(String json) {
        if (json == null) return new LinkedHashMap<>();
        try {
            return MAPPER.readValue(json, new TypeReference<LinkedHashMap<String, Object>>() { });
        } catch (IOException invalid) {
            throw new IllegalStateException("TUFIN_RULE_QUERY_RESULT_UNREADABLE");
        }
    }

    private static String json(Object value) {
        try {
            return MAPPER.writeValueAsString(value);
        } catch (JsonProcessingException impossible) {
            throw new IllegalStateException("TUFIN_RULE_QUERY_NOT_WRITABLE");
        }
    }

    private static String text(java.time.Instant at) {
        return at == null ? null : at.toString();
    }
}
