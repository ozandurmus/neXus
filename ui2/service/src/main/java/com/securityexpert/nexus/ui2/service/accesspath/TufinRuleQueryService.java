package com.securityexpert.nexus.ui2.service.accesspath;

import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.UnaryOperator;
import java.util.regex.Pattern;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.accesspath.rulequery.RuleQueryInput;
import com.securityexpert.nexus.ui2.accesspath.rulequery.RuleQueryResult;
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
    static final int APPLICATIONS_NAMED = 20;
    private static final ObjectMapper MAPPER = new ObjectMapper();
    /** What a service member's value can say besides names: protocols and port numbers, which identify nothing. */
    private static final String SERVICE_WORD = "(?:(?:tcp|udp)/[0-9]{1,5}(?:-[0-9]{1,5})?|icmp|any|other IP protocol|"
            + "ip protocol [0-9]{1,3})";
    private static final Pattern SERVICE_VALUE = Pattern.compile(SERVICE_WORD + "(?:, " + SERVICE_WORD + ")*+");

    /** A query as the screen and the command give it; every field but {@code type} may be absent. */
    public record Request(String type, List<String> targets, List<String> ports, List<String> publicNetworks,
            List<String> sourceAddresses, List<String> destinationAddresses, Boolean sourceAnyOnly, Boolean destinationAnyOnly,
            Boolean serviceAnyOnly, Boolean leaveOutUserRules, Boolean includeInterfaceNetworks) {
    }

    static final int MAX_QUERY_NAME = 80;
    private static final Set<String> GROUPS = Set.of(RuleQueryResult.ANY_SOURCE, RuleQueryResult.SPECIFIC_EXTERNAL_SOURCE,
            RuleQueryResult.ANY_DESTINATION, RuleQueryResult.SPECIFIC_EXTERNAL_DESTINATION, RuleQueryResult.ANY_ANY,
            RuleQueryResult.MATCH, RuleQueryResult.NOT_EVALUATED, RuleQueryResult.RULE, RuleQueryResult.DISABLED_RULE);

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
        body.put("saved", store.savedQueries().stream().map(q -> savedRow(q, masked)).toList());
        return body;
    }

    private static RuleQueryInput input(Request request) {
        if (request == null) throw new AccessPathService.Refusal(400, "TYPE_INVALID", "No query was given.");
        try {
            RuleQueryInput input = RuleQueryInput.of(request.type(), request.targets(), request.ports(), request.publicNetworks(),
                    request.sourceAddresses(), request.destinationAddresses(), Boolean.TRUE.equals(request.sourceAnyOnly()),
                    Boolean.TRUE.equals(request.destinationAnyOnly()), Boolean.TRUE.equals(request.serviceAnyOnly()),
                    request.leaveOutUserRules());
            return Boolean.FALSE.equals(request.includeInterfaceNetworks()) ? input.withoutInterfaceNetworks() : input;
        } catch (RuleQueryInput.Invalid invalid) {
            throw new AccessPathService.Refusal(400, invalid.code(), invalid.getMessage());
        }
    }

    // ------------------------------------------------------------------ saved queries

    /** Keeps a query under a name; {@code queryId} null: a new one. It asks nothing, so it needs no Tufin connection. */
    Map<String, Object> save(String actor, String queryId, String name, Request request) {
        String words = name == null ? "" : name.strip();
        if (words.isEmpty() || words.length() > MAX_QUERY_NAME || words.chars().anyMatch(Character::isISOControl)) {
            throw new AccessPathService.Refusal(400, "NAME_INVALID",
                    "Give the query a name of 1 to " + MAX_QUERY_NAME + " characters.");
        }
        RuleQueryInput input = input(request);
        if (input.type() == RuleQueryInput.Type.DEVICES) {
            throw new AccessPathService.Refusal(400, "TYPE_INVALID", "The device list is not a query to save.");
        }
        String id = queryId;
        if (id == null) {
            id = store.saveQuery(actor, words, json(input));
        } else if (!store.updateQuery(actor, savedId(id), words, json(input))) {
            throw noSuchQuery();
        }
        Map<String, Object> body = head();
        String saved = id;
        body.put("query", store.savedQueries().stream().filter(q -> q.queryId().equals(saved)).findFirst()
                .map(q -> savedRow(q, false)).orElseThrow(TufinRuleQueryService::noSuchQuery));
        body.put("warnings", input.warnings());
        return body;
    }

    Map<String, Object> retire(String actor, String queryId) {
        if (!store.retireQuery(actor, savedId(queryId))) throw noSuchQuery();
        Map<String, Object> body = head();
        body.put("retired", true);
        return body;
    }

    private static String savedId(String queryId) {
        try {
            if (queryId != null && queryId.equals(UUID.fromString(queryId).toString())) return queryId;
        } catch (IllegalArgumentException notAnId) {
            // falls through
        }
        throw noSuchQuery();
    }

    private static AccessPathService.Refusal noSuchQuery() {
        return new AccessPathService.Refusal(404, "NOT_FOUND", "No such saved query.");
    }

    private Map<String, Object> savedRow(TufinRuleQueryStore.SavedQuery query, boolean masked) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("queryId", query.queryId());
        row.put("name", masked ? masking.queryName(query.name()) : query.name());
        row.put("input", inputRow(query.inputJson(), masked));
        row.put("updatedAt", text(query.updatedAt()));
        return row;
    }

    private Map<String, Object> inputRow(String json, boolean masked) {
        Map<String, Object> input = object(json);
        if (masked) {
            input.put("targets", texts(input.get("targets")).stream().map(masking::device).toList());
            for (String field : List.of("publicNetworks", "sourceAddresses", "destinationAddresses")) {
                input.put(field, masking.addresses(texts(input.get(field))));
            }
        }
        return input;
    }

    // ------------------------------------------------------------------ the file export

    /** True when a query run of this id exists. */
    public boolean runExists(String runId) {
        return runId != null && store.run(runId).isPresent();
    }

    /**
     * One run as the screen reads it, with the rows of every firewall ({@code hits} and {@code notEvaluated} on its entry)
     * for the file export; a masked view gets the same pseudonyms as the screen.
     */
    public Map<String, Object> export(String runId, boolean masked) {
        Map<String, Object> body = run(runId, masked);
        List<Map<String, Object>> firewalls = new ArrayList<>();
        for (Map<String, Object> firewall : maps(body.get("firewalls"))) {
            Map<String, Object> entry = new LinkedHashMap<>(firewall);
            int number = (Integer) firewall.get("firewallNo");
            entry.put("hits", allRows(runId, number, "HIT", masked));
            entry.put("notEvaluated", allRows(runId, number, "NOT_EVALUATED", masked));
            firewalls.add(entry);
        }
        body.put("firewalls", firewalls);
        return body;
    }

    private List<Map<String, Object>> allRows(String runId, int firewallNo, String section, boolean masked) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (int offset = 0; ; offset += ROWS_PER_PAGE) {
            List<TufinRuleQueryStore.ResultRow> page = store.rows(runId, firewallNo, section, offset, ROWS_PER_PAGE);
            page.forEach(r -> out.add(shownRule(r.ruleJson(), masked)));
            if (page.size() < ROWS_PER_PAGE) return out;
        }
    }

    // ------------------------------------------------------------------ runs

    Map<String, Object> start(String actor, Request request) {
        RuleQueryInput input = input(request);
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
        List<Map<String, Object>> resolutions = maps(result.get("resolutions"));
        body.put("firewalls", firewalls.stream().map(f -> {
            Map<String, Object> row = firewallRow(f, masked);
            List<Map<String, Object>> asked = askedAs(f.firewallNo(), resolutions, masked);
            if (!asked.isEmpty()) row.put("askedAs", asked);
            return row;
        }).toList());
        body.put("policyGaps", policyGaps(resolutions, masked));
        body.put("ownNetworkGaps", ownNetworkGaps(firewalls, masked));
        body.put("suggestions", maps(result.get("suggestions")).stream().map(x -> suggestion(x, masked)).toList());
        if (result.get("namesAsked") instanceof Integer asked) {
            Map<String, Object> totals = new LinkedHashMap<>();
            totals.put("namesAsked", asked);
            totals.put("namesResolved", asked - unknown.size());
            totals.put("namesUnknown", unknown.size());
            totals.put("firewallsRead", run.done());
            totals.put("firewallsNotRead", run.notRead());
            body.put("totals", totals);
        }
        if ("DEVICES".equals(run.kind())) {
            body.put("devices", maps(result.get("devices")).stream()
                    .map(d -> masked ? maskedDevice(d) : listedDevice(d)).toList());
        }
        if ("BY_ADDRESS".equals(run.kind())) {
            body.put("addresses", addresses(run, firewalls, !unknown.isEmpty(),
                    !((List<?>) body.get("policyGaps")).isEmpty(), masked));
        }
        return body;
    }

    Map<String, Object> rows(String runId, int firewallNo, String section, int page, boolean masked) {
        return rows(runId, firewallNo, section, null, false, page, masked);
    }

    /** One page of result rows; {@code firewallNo} 0 means every firewall of the run. */
    Map<String, Object> rows(String runId, int firewallNo, String section, String group, boolean nonWebOnly, int page,
            boolean masked) {
        requireMaskers(masked);
        if (group != null && !GROUPS.contains(group)) {
            throw new AccessPathService.Refusal(400, "GROUP_INVALID", "No such group of rules.");
        }
        if (!"HIT".equals(section) && !"NOT_EVALUATED".equals(section)) {
            throw new AccessPathService.Refusal(400, "SECTION_INVALID", "The section is HIT or NOT_EVALUATED.");
        }
        if (page < 0 || page > 100_000) throw new AccessPathService.Refusal(400, "PAGE_INVALID", "No such page.");
        TufinRuleQueryStore.Run run = existing(runId);
        TufinRuleQueryStore.Firewall firewall = firewallNo == 0 ? null : store.firewalls(run.runId()).stream()
                .filter(f -> f.firewallNo() == firewallNo).findFirst().orElseThrow(TufinRuleQueryService::notFound);
        // One row more than a page says whether there is another.
        List<TufinRuleQueryStore.ResultRow> rows = store.rows(run.runId(), firewallNo, section, group, nonWebOnly,
                page * ROWS_PER_PAGE, ROWS_PER_PAGE + 1);
        Map<String, Object> body = head();
        body.put("runId", run.runId());
        body.put("firewall", firewall == null ? null : firewallRow(firewall, masked));
        body.put("section", section);
        body.put("page", page);
        body.put("pageSize", ROWS_PER_PAGE);
        body.put("more", rows.size() > ROWS_PER_PAGE);
        body.put("rows", rows.stream().limit(ROWS_PER_PAGE).map(r -> shownRule(r.ruleJson(), masked)).toList());
        return body;
    }

    // ------------------------------------------------------------------ rows

    private Map<String, Object> runRow(TufinRuleQueryStore.Run run, boolean masked) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("runId", run.runId());
        row.put("type", run.kind());
        row.put("input", inputRow(run.inputJson(), masked));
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

    /** A name as it was asked: a policy name and a device name are masked as what they are. */
    private String askedName(String name, String via, boolean masked) {
        if (!masked) return name;
        return "POLICY".equals(via) || "POLICY_TARGET_NAME".equals(via) ? pseudonym("policy", name) : masking.device(name);
    }

    /** The names that are not Tufin names and stand for this line. */
    private List<Map<String, Object>> askedAs(int firewallNo, List<Map<String, Object>> resolutions, boolean masked) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> resolution : resolutions) {
            if (!(resolution.get("firewallNos") instanceof List<?> numbers) || !numbers.contains(firewallNo)) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            String via = string(resolution, "via");
            row.put("name", askedName(string(resolution, "asked"), via, masked));
            boolean byTargetName = resolution.get("byTargetName") instanceof List<?> named && named.contains(firewallNo);
            row.put("via", byTargetName ? "POLICY_TARGET_NAME" : via);
            row.put("byAddress", resolution.get("byAddress"));
            out.add(row);
        }
        return out;
    }

    /** Policy names whose bound firewalls are not all among the lines. */
    private List<Map<String, Object>> policyGaps(List<Map<String, Object>> resolutions, boolean masked) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> resolution : resolutions) {
            boolean all = Boolean.TRUE.equals(resolution.get("allFirewalls"));
            if (!(resolution.get("notInTufin") instanceof Integer missing) || missing == 0 && !all) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("name", askedName(string(resolution, "asked"), string(resolution, "via"), masked));
            row.put("bound", resolution.get("bound"));
            row.put("notInTufin", missing);
            row.put("boundToAll", all);
            out.add(row);
        }
        return out;
    }

    /**
     * Lines whose own networks are not all known: a management domain or device group for some bound firewall, and a firewall
     * judged with the given public networks only.
     */
    private List<Map<String, Object>> ownNetworkGaps(List<TufinRuleQueryStore.Firewall> firewalls, boolean masked) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (TufinRuleQueryStore.Firewall firewall : firewalls) {
            Map<String, Object> summary = object(firewall.summaryJson());
            if (summary.get("ownNetworksMissing") instanceof String reason) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("firewall", masked ? masking.device(firewall.name()) : firewall.name());
                row.put("publicNetworksOnly", true);
                row.put("reason", reason);
                out.add(row);
                continue;
            }
            if (!(summary.get("boundFirewalls") instanceof Integer bound)) continue;
            int unknown = summary.get("ownNetworksUnknown") instanceof Integer n ? n : 0;
            boolean all = Boolean.TRUE.equals(summary.get("boundToAll"));
            if (bound > 0 && unknown == 0 && !all) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("firewall", masked ? masking.device(firewall.name()) : firewall.name());
            row.put("bound", bound);
            row.put("unknown", unknown);
            row.put("boundToAll", all);
            out.add(row);
        }
        return out;
    }

    private Map<String, Object> suggestion(Map<String, Object> suggestion, boolean masked) {
        Map<String, Object> out = new LinkedHashMap<>();
        String asked = string(suggestion, "asked");
        out.put("asked", masked ? masking.device(asked) : asked);
        out.put("close", maps(suggestion.get("close")).stream().map(close -> {
            Map<String, Object> row = new LinkedHashMap<>();
            String kind = string(close, "kind");
            row.put("name", askedName(string(close, "name"), kind, masked));
            row.put("kind", kind);
            return row;
        }).toList());
        return out;
    }

    /** A list stored before the management address was kept answers {@code null} for it. */
    private static Map<String, Object> listedDevice(Map<String, Object> device) {
        Map<String, Object> out = new LinkedHashMap<>(device);
        out.putIfAbsent("managementAddress", null);
        return out;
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
        out.put("managementAddress", masking.address(string(device, "managementAddress")));
        return out;
    }

    /** Of each asked address the rules that match it on any firewall, and in plain words when none does. */
    private List<Map<String, Object>> addresses(TufinRuleQueryStore.Run run, List<TufinRuleQueryStore.Firewall> firewalls,
            boolean unknownTargets, boolean unreachedFirewalls, boolean masked) {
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
        boolean complete = "DONE".equals(run.state()) && unread == 0 && !unknownTargets && !unreachedFirewalls;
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
                        + (unreachedFirewalls ? ", not every firewall of a chosen policy found" : "")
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

    /** One stored result rule as the screen, the export and the command read it. */
    private Map<String, Object> shownRule(String json, boolean masked) {
        Map<String, Object> stored = object(json);
        Map<String, Object> rule = masked ? maskedRule(stored) : stored;
        String note = portsNote(rule);
        if (note != null) rule.put("portsNote", note);
        return rule;
    }

    /** Where the ports of an application-default rule came from, in words; {@code null} when there is nothing to say. */
    private static String portsNote(Map<String, Object> rule) {
        List<String> words = new ArrayList<>();
        if (string(rule, "defaultPortsReadAt") instanceof String readAt) {
            words.add("The application's default ports from Overwatch's Panorama read of " + readAt + ".");
        }
        List<String> unknown = texts(rule.get("unknownPortApplications"));
        if (!unknown.isEmpty()) {
            words.add("Default ports not known for: " + String.join(", ", unknown.stream().limit(APPLICATIONS_NAMED).toList())
                    + (unknown.size() > APPLICATIONS_NAMED ? " +" + (unknown.size() - APPLICATIONS_NAMED) + " more" : "") + ".");
        }
        return words.isEmpty() ? null : String.join(" ", words);
    }

    /** The aiview form of one result rule. Every field is named here; a field that is not is not shown. */
    private Map<String, Object> maskedRule(Map<String, Object> rule) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (String kept : List.of("group", "notEvaluatedReasons", "sourceNegated", "destinationNegated", "serviceNegated",
                "sourceZoneType", "destinationZoneType", "openPorts", "opensNonWeb", "defaultPortsReadAt")) {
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
        out.put("unknownPortApplications", values(rule.get("unknownPortApplications"), "application"));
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
