package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * CLI parity for the policy screens (backlog {@code asa_fortigate_policy_model}, standing directive
 * {@code cli_parity_for_every_ui_action}): one named, read-only command per GET mapping of {@code PolicyController}, same
 * routes, session cookie and role gates as the screens. Arguments are the controller's own parameter names, in the order of
 * the usage text; an optional argument given as {@code -} is "not given" and the server's own default applies. The CLI never
 * adds, renames or corrects a parameter. The output is the server's answer, so the server's aiview projection is the CLI's
 * output; {@code policy-hygiene-csv}, {@code policy-insights-csv}, {@code policy-rules-csv}, {@code policy-export-zip} and {@code policy-rules-xlsx} (saved, not printed), {@code policy-risky-rules-csv}, {@code policy-rule-decisions-csv} and {@code policy-domain-objects-csv} print the CSV body as it came.
 *
 * <p>{@code rule-usage-ledger-calendar} is the one command of the usage ledger screen's own controller
 * ({@code RuleUsageLedgerCalendarController}); it lives in this table because it is a policy read on the same base route.</p>
 *
 * <p>Out of scope here (they have their own controllers): policy changes, policy collection, install monitoring and policy
 * lookup. The existing {@code policy}, {@code policy-set} and {@code policy-collect} (backups, collection) keep their names.</p>
 */
final class PolicyCli {

    static final String BASE = "/api/v2/policy";
    /**
     * The one flag of the CLI: {@code policy-proposal ... --acrossSections} sends {@code acrossSections=true}, the operator's
     * explicit choice (decision record Q9) to also see the Check Point moves that leave a section. Without it nothing is sent
     * and the server's default (false) applies; the answer states the mode it was computed in.
     */
    static final String ACROSS_SECTIONS_FLAG = "--acrossSections";
    private static final String PROPOSAL = "policy-proposal";
    private static final String PROPOSAL_PREVIEW = "policy-proposal-preview";
    private static final String WHAT_IF = "policy-what-if";
    /** The one command whose first argument is a local file path, not an identifier: the ZIP is binary and is saved. */
    private static final String EXPORT_ZIP = "policy-export-zip";
    private static final String RULES_XLSX = "policy-rules-xlsx";
    /** The export of the monthly risky rules: a file path, a month, then any number of policy ids (each sent as {@code policyId}). */
    private static final String MONTHS_XLSX = "policy-risky-months-xlsx";
    private static final int MONTHS_XLSX_MAX_POLICIES = 200;
    private static final String CLEANUP_XLSX = "policy-rule-cleanup-xlsx";
    private static final String[] WHAT_IF_ARGS = {"placement", "anchorRule", "action", "source", "destination", "service", "application", "fromZones", "toZones"};

    /**
     * One command. {@code route} is relative to {@link #BASE}; {@code idLabel} is the label of the single path id ({@code null}
     * when the route has none); {@code subLabel} is the label of a second path id ({@code {sub}} in the route, a required
     * positional argument right after the first id; {@code null} when the route has none); the first {@code required} query
     * names are required positional arguments after the ids.
     */
    private record Command(String name, String route, String idLabel, String subLabel, int required, String[] query, String description) {
        Command(String name, String route, String idLabel, int required, String[] query, String description) {
            this(name, route, idLabel, null, required, query, description);
        }

        private int ids() {
            return (idLabel == null ? 0 : 1) + (subLabel == null ? 0 : 1);
        }

        int maxArgs() {
            return 1 + ids() + query.length;
        }

        int minArgs() {
            return 1 + ids() + required;
        }

        String usage() {
            StringBuilder out = new StringBuilder(name);
            if (idLabel != null) out.append(" <").append(idLabel).append('>');
            if (subLabel != null) out.append(" <").append(subLabel).append('>');
            for (int i = 0; i < query.length; i++) out.append(i < required ? " <" : " [").append(query[i]).append(i < required ? ">" : "]");
            if (name.equals(PROPOSAL) || name.equals(PROPOSAL_PREVIEW)) out.append(" [").append(ACROSS_SECTIONS_FLAG).append(']');
            if (ORDERED.contains(name)) out.append(" [").append(ORDER_FLAG).append(' ').append(String.join("|", ORDERS)).append(']');
            return out.toString();
        }
    }

    private static final String[] NONE = {};

    /** The commands that take {@link #ORDER_FLAG}, and its closed words (the server's {@code PolicyRuleDecisions.ORDERS}). */
    private static final List<String> ORDERED = List.of("policy-rule-decisions", "policy-rule-decisions-csv");
    private static final String ORDER_FLAG = "--order";
    private static final List<String> ORDERS = List.of("open-space", "rule");

    /** Query name of the time-object state filter of {@code policy-domain-objects}. */
    private static final String SCHEDULE_STATE = "scheduleState";

    /** Closed value set of {@link #SCHEDULE_STATE}; the empty word means "no filter". The service's {@code PolicyScheduleState.FILTERS}
     *  is the one source (the CLI cannot import the service); {@code PolicyCliParityTest} fails when the two differ. */
    static final List<String> SCHEDULE_STATES = List.of("", "active", "upcoming", "expired", "expiring", "unknown", "recurring");

    private static final List<Command> COMMANDS = List.of(
            new Command("policy-ha-pairs", "/ha-pairs", null, 0, NONE, "HA pair policy comparison: SAME, HA_POLICY_DIVERGENT or UNKNOWN per pair and context"),
            new Command("policy-local-gateway-coverage", "/local-gateways/coverage", null, 0, NONE, "which enrolled ASA / FortiGate gateways are not in the policy counts, and why (NOT_READ_YET until the list has run)"),
            new Command("policy-hygiene-summary", "/hygiene-summary", null, 0, NONE, "the cached fleet hygiene summary"),
            new Command("policy-hygiene", "/policies/{id}/hygiene", "policyId", 0, new String[] {"page", "findingClass", "severity", "days"}, "one page of hygiene findings of a policy"),
            new Command("policy-insights", "/policies/{id}/insights", "policyId", 0, new String[] {"page", "type", "grade", "days"}, "package overview and one page of the insight list"),
            new Command("policy-insights-csv", "/policies/{id}/insights.csv", "policyId", 0, new String[] {"type", "grade", "days"}, "the insight list as CSV, all pages (printed as received)"),
            new Command("policy-risky-rules", "/policies/{id}/risky-rules", "policyId", 0, new String[] {"list", "state", "page", "q", "days"}, "the risky-rules counts and one page of one list: list ANY_SOURCE (default), ANY_DESTINATION, ANY_SERVICE, ANY_ALL, BROAD_ACCESS or HIGH_RISK_SERVICE; state MEMBERS (default) or NOT_EVALUABLE"),
            new Command("policy-risky-rules-csv", "/policies/{id}/risky-rules.csv", "policyId", 0, new String[] {"list", "state", "q", "days"}, "one risky-rules list as CSV, all pages (printed as received)"),
            new Command("policy-risky-months", "/risky-months", null, 0, new String[] {"month"}, "monthly risky rules (Reports): per policy the risky rules of a month (YYYY-MM, default the newest stored) against the month before"),
            new Command("policy-risky-months-rules", "/risky-months/rules", null, 1, new String[] {"policyId", "month"}, "the risky rules of one policy in a month: added, removed and stayed, with the reason"),
            new Command(MONTHS_XLSX, "/risky-months.xlsx", null, "destPath", 0, new String[] {"month", "policyId"},
                    "monthly risky rules saved as an Excel file at destPath; further arguments are more policy ids (none: every policy, rules sheet with added and removed only)"),
            new Command("policy-rule-decisions", "/policies/{id}/rule-decisions", "policyId", 0, new String[] {"decision", "page", "q", "days"}, "one decision per rule (Check Point / Palo Alto): the count of each decision and one page of one list: decision DISABLE, NARROW, CHANGE_SERVICE, TURN_ON_LOG, WAIT, KEEP_PROTECTED, KEEP or CANNOT_TELL ('-' for the server's default); a proposal for a person, nothing is changed"),
            new Command("policy-rule-decisions-csv", "/policies/{id}/rule-decisions.csv", "policyId", 0, new String[] {"decision", "q", "days"}, "one decision list, or every assessed rule with '-', as CSV (printed as received)"),
            new Command("policy-insight", "/policies/{id}/insight", "policyId", 1, new String[] {"insightId", "days"}, "one insight"),
            new Command("policy-insight-fleet", "/insight-fleet", null, 0, new String[] {"queue", "page", "pageSize"}, "the fleet overview of stored insight counts (Policy Insights S5): one row per Check Point / Palo Alto package ranked by the count of one queue (expired, disabled, shadowed, unused, broad, reorder; default expired), with its status word and collection time; page from 0, pageSize 1 to 200 (default 50); read from stored counts only"),
            new Command("policy-insight-counts", "/policies/{id}/insight-counts", "policyId", 0, new String[] {"before", "limit"}, "the stored insight counts of a package (Policy Insights S4): one entry per counted collection, newest first, with the queue cards derived from the stored rows; before = ISO instant cursor, limit 1 to 400 (default 50)"),
            new Command("policy-proposal", "/policies/{id}/proposal", "policyId", 0, new String[] {"days"}, "reorder-only proposal of a policy (--acrossSections also shows the Check Point moves that leave a section; the answer states the mode)"),
            new Command(PROPOSAL_PREVIEW, "/policies/{id}/proposals/preview", "policyId", 0, new String[] {"moveRuleIds", "mergeSurvivingRuleIds", "days"}, "stateless interactive subset reorder and merge preview (comma-separated opaque rule ids or '-' for empty; --acrossSections enables Check Point cross-section moves)"),
            new Command(WHAT_IF, "/policies/{id}/what-if", "policyId", 0, WHAT_IF_ARGS, "pre-change what-if check of a planned rule (Policy Insights, read-only, nothing is written): placement TOP|BOTTOM|ABOVE|BELOW (default TOP), anchorRule = rule id or number for ABOVE/BELOW, action accept|drop, then comma-separated cell entries (stored object id or name, address literal, tcp/443 style service literal, or any); '-' for an argument not given"),
            new Command("policy-rule-usage-coverage", "/policies/{id}/rule-usage-coverage", "policyId", 1, new String[] {"rule", "since"}, "rule-day coverage words and covered-day count of one rule in the usage ledger (rule = ledger rule key)"),
            new Command("policy-rule-usage-ledger-rules", "/policies/{id}/rule-usage-ledger/rules", "policyId", 1, new String[] {"rule"}, "what the usage ledger holds for one rule of a policy: last seen in logs, covered days, coverage word (rule = rule id of the snapshot; the route takes up to 200 ids, this command sends one)"),
            new Command("policy-rule-usage-ledger-rule", "/policies/{id}/rule-usage-ledger/rule-detail", "policyId", 1, new String[] {"rule"}, "per-object ledger detail of one rule: state, last seen, days seen, covered days, under observation or candidate (what the uploaded logs say)"),
            new Command("policy-rule", "/policies/{id}/rules", "policyId", 1, new String[] {"ruleId", "days"}, "one rule with its findings and hits"),
            new Command("policy-hygiene-csv", "/policies/{id}/hygiene.csv", "policyId", 0, new String[] {"findingClass", "severity", "days"}, "hygiene findings as CSV (printed as received)"),
            new Command("policy-rules-csv", "/policies/{id}/rules.csv", "policyId", 0, new String[] {"q", "hitFilter", "days", "sort", "order", "logState", "contents"}, "the rules matching a query as CSV, every page, at most 20000 (printed as received); contents=true adds what the source, destination and service objects contain; logState=NOT_SEEN_IN_COVERED_PERIOD (or SEEN, NOT_EVALUABLE, NO_LEDGER_DAYS, UNKNOWN) keeps the rules the uploaded logs show in that state"),
            new Command(RULES_XLSX, "/policies/{id}/rules.xlsx", "policyId", "destPath", 0, new String[] {"q", "hitFilter", "days", "sort", "order", "logState", "contents"},
                    "the rules matching a query and the networks behind the policy's firewalls, saved as an Excel file at destPath; same arguments as policy-rules-csv"),
            new Command(EXPORT_ZIP, "/export.zip", "destPath", 0, new String[] {"contents"},
                    "every stored policy as one CSV each plus index.csv, saved as a ZIP file at destPath; contents=true adds what the objects contain"),
            new Command("policy-rule-cleanup", "/rule-cleanup", null, 2, new String[] {"from", "to", "policyId"}, "disabled, deleted and enabled-again rule counts per policy for a period (ISO times, at most 366 days); policyId takes ids, comma separated (none: all policies)"),
            new Command("policy-rule-cleanup-rules", "/rule-cleanup/rules", null, 2, new String[] {"from", "to", "policyId", "kind", "page"}, "the rules of that report, 100 a page: kind DISABLED, DELETED, ENABLED_AGAIN or ALL (default)"),
            new Command(CLEANUP_XLSX, "/rule-cleanup.xlsx", "destPath", 2, new String[] {"from", "to", "policyId"}, "that report saved as an Excel file at destPath"),
            new Command("policy-tree", "/tree", null, 0, new String[] {"source", "container", "device"}, "the policy tree"),
            new Command("policy-devices", "/devices", null, 0, NONE, "policies and the devices they are installed on, and the distinct rules per management server (distinctRules: COUNTED, NOT_COUNTED_YET or UNKNOWN with a reason)"),
            new Command("policy-device", "/devices/{id}", "deviceId", 0, new String[] {"policy", "page", "q"}, "the policy of one device, one page of rules"),
            new Command("policy-show", "/policies/{id}", "policyId", 0, new String[] {"page", "q", "hitFilter", "days", "sort", "order", "logState"}, "one page of rules of a policy; logState=NOT_SEEN_IN_COVERED_PERIOD (or SEEN, NOT_EVALUABLE, NO_LEDGER_DAYS, UNKNOWN) keeps the rules the uploaded logs show in that state and adds logFilter {state, matched, evaluated, unreadable} to the answer"),
            new Command("policy-history", "/policies/{id}/history", "policyId", 0, new String[] {"rule", "page"}, "change history of a policy or one rule"),
            new Command("policy-object", "/objects/{id}", "objectId", 0, new String[] {"device", "policy"}, "one object (device or policy is required by the server)"),
            new Command("policy-domain-objects", "/domains/{id}/objects", "domainId", 1, new String[] {"source", "page", "q", "type", "hygiene", "sort", "order", SCHEDULE_STATE, "labels"}, "objects of a domain; scheduleState filters time objects by state: active, upcoming, expired, expiring, unknown or recurring (like the Objects tab); labels takes label ids, comma separated (like the label filter of the object search)"),
            new Command("policy-domain-objects-csv", "/domains/{id}/objects.csv", "domainId", 1, new String[] {"source", "q", "type", "hygiene", "sort", "order", SCHEDULE_STATE}, "the objects of a domain matching the same filters as policy-domain-objects, every page, at most 20000, as CSV with each time object's evaluated schedule state (printed as received)"),
            new Command("policy-domain-object-usage", "/domains/{id}/object-usage", "domainId", 2, new String[] {"source", "uid", "page", "sort", "order"}, "where one object is used"),
            new Command("policy-domain-duplicates", "/domains/{id}/objects/duplicates", "domainId", 1, new String[] {"source", "page", "q"}, "duplicate objects of a domain"),
            new Command("policy-domain-installation", "/domains/{id}/installation", "domainId", 1, new String[] {"source", "page", "q", "policy", "sort", "order"}, "installation targets of a domain"),
            new Command("policy-domain-unused", "/domains/{id}/unused", "domainId", 1, new String[] {"source", "page"}, "unused objects of a domain"),
            new Command("policy-domain-gateways", "/domains/{id}/gateways", "domainId", 1, new String[] {"source", "page"}, "gateways of a domain"),
            new Command("policy-domain-hits", "/domains/{id}/hits", "domainId", 1, new String[] {"source", "page"}, "rule hits of a domain"),
            new Command("rule-usage-ledger-calendar", "/policies/{id}/rule-usage-ledger/calendar", "policyId", 0, new String[] {"days"},
                    "rule object usage ledger: COVERED, UNKNOWN or NO_UPLOAD per enrolled gateway and day, and the unattributable-row ratio per day (days 1 to 90, default 35)"));

    private final NexusSessionCli cli;

    PolicyCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    /** Command names, for the collision test. */
    static List<String> names() {
        return COMMANDS.stream().map(Command::name).toList();
    }

    static void printUsage() {
        for (Command command : COMMANDS) System.out.println("  " + command.usage() + "   " + command.description());
        System.out.println("  (policy-*: read-only; '-' for an optional argument means not given, the server's default applies)");
    }

    /** A rule id as one path segment: opaque text of safe characters, never a path, a query or a separator. */
    private static String pathSegment(String value) {
        if (!value.matches("[A-Za-z0-9._:-]{1,200}")) throw new IllegalArgumentException("identifiers are opaque (letters, digits, . _ : - only)");
        return value;
    }

    /** @return exit code, or -1 when {@code args[0]} is not a policy-screen command */
    int run(String[] all) throws IOException, InterruptedException {
        Command command = COMMANDS.stream().filter(c -> c.name().equals(all[0])).findFirst().orElse(null);
        if (command == null) return -1;
        boolean acrossSections = false;
        String[] args = all;
        if (command.name().equals(PROPOSAL) || command.name().equals(PROPOSAL_PREVIEW)) {
            List<String> kept = new ArrayList<>();
            for (String arg : all) {
                if (arg.equals(ACROSS_SECTIONS_FLAG)) acrossSections = true;
                else kept.add(arg);
            }
            args = kept.toArray(new String[0]);
        }
        String order = null;
        if (ORDERED.contains(command.name())) {
            List<String> kept = new ArrayList<>(List.of(all));
            int at = kept.indexOf(ORDER_FLAG);
            if (at >= 0) {
                if (at + 1 >= kept.size() || !ORDERS.contains(kept.get(at + 1))) throw new IllegalArgumentException("usage: " + command.usage());
                order = kept.get(at + 1);
                kept.subList(at, at + 2).clear();
                if (kept.contains(ORDER_FLAG)) throw new IllegalArgumentException("usage: " + command.usage());
                args = kept.toArray(new String[0]);
            }
        }
        if (command.name().equals(MONTHS_XLSX)) {
            if (args.length < 2 || args.length > 3 + MONTHS_XLSX_MAX_POLICIES) throw new IllegalArgumentException("usage: " + command.usage() + " [policyId ...]");
            List<String> query = new ArrayList<>();
            if (args.length > 2 && !args[2].equals("-")) query.add("month=" + URLEncoder.encode(args[2], StandardCharsets.UTF_8));
            for (int i = 3; i < args.length; i++) query.add("policyId=" + SanitizerCli.id(args[i]));
            return NexusSessionCli.saveTo(cli.call("GET", BASE + command.route() + (query.isEmpty() ? "" : "?" + String.join("&", query)), null), Path.of(args[1]));
        }
        if (args.length < command.minArgs() || args.length > command.maxArgs()) throw new IllegalArgumentException("usage: " + command.usage());
        if (command.name().equals(WHAT_IF)) {
            String policyId = SanitizerCli.id(args[1]);
            StringBuilder json = new StringBuilder("{");
            for (int i = 0; i < WHAT_IF_ARGS.length && 2 + i < args.length; i++) {
                String raw = args[2 + i];
                if (raw.equals("-")) continue;
                if (raw.isBlank() || raw.length() > 2000 || raw.chars().anyMatch(Character::isISOControl)) throw new IllegalArgumentException("usage: " + command.usage());
                if (json.length() > 1) json.append(',');
                json.append('"').append(WHAT_IF_ARGS[i]).append("\":");
                if (i >= 3) {
                    appendJsonStringArray(json, List.of(raw.split(",", -1)));
                } else {
                    appendJsonString(json, raw);
                }
            }
            json.append('}');
            return NexusSessionCli.print(cli.call("POST", BASE + command.route().replace("{id}", policyId), json.toString()));
        }
        if (command.name().equals(PROPOSAL_PREVIEW)) {
            String policyId = SanitizerCli.id(args[1]);
            List<String> moveRuleIds = args.length > 2 ? parseOpaqueIdList(args[2], command.usage()) : List.of();
            List<String> mergeSurvivingRuleIds = args.length > 3 ? parseOpaqueIdList(args[3], command.usage()) : List.of();
            Integer days = args.length > 4 ? parseOptionalDays(args[4], command.usage()) : null;
            String route = command.route().replace("{id}", policyId);
            return NexusSessionCli.print(cli.call("POST", BASE + route,
                    previewJson(moveRuleIds, mergeSurvivingRuleIds, acrossSections, days)));
        }
        if (command.name().equals(EXPORT_ZIP)) {
            boolean contents = args.length > 2 && !args[2].equals("-");
            String query = contents ? "?contents=" + URLEncoder.encode(args[2], StandardCharsets.UTF_8) : "";
            return NexusSessionCli.saveTo(cli.call("GET", BASE + command.route() + query, null), Path.of(args[1]));
        }
        if (command.name().equals(CLEANUP_XLSX)) {
            List<String> query = new ArrayList<>();
            for (int i = 0; i < command.query().length && 2 + i < args.length; i++) {
                if (!args[2 + i].equals("-")) query.add(command.query()[i] + "=" + URLEncoder.encode(args[2 + i], StandardCharsets.UTF_8));
            }
            return NexusSessionCli.saveTo(cli.call("GET", BASE + command.route() + "?" + String.join("&", query), null), Path.of(args[1]));
        }
        if (command.name().equals(RULES_XLSX)) {
            String route = command.route().replace("{id}", SanitizerCli.id(args[1]));
            List<String> query = new ArrayList<>();
            for (int i = 0; i < command.query().length && 3 + i < args.length; i++) {
                if (!args[3 + i].equals("-")) query.add(command.query()[i] + "=" + URLEncoder.encode(args[3 + i], StandardCharsets.UTF_8));
            }
            return NexusSessionCli.saveTo(cli.call("GET", BASE + route + (query.isEmpty() ? "" : "?" + String.join("&", query)), null), Path.of(args[2]));
        }
        int next = 1;
        String route = command.route();
        if (command.idLabel() != null) route = route.replace("{id}", SanitizerCli.id(args[next++]));
        if (command.subLabel() != null) route = route.replace("{sub}", pathSegment(args[next++]));
        List<String> query = new ArrayList<>();
        for (int i = 0; i < command.query().length && next < args.length; i++, next++) {
            boolean given = !args[next].equals("-");
            if (!given && i < command.required()) throw new IllegalArgumentException("usage: " + command.usage());
            if (given && command.query()[i].equals(SCHEDULE_STATE) && !SCHEDULE_STATES.contains(args[next])) {
                throw new IllegalArgumentException("usage: " + SCHEDULE_STATE + " must be one of " + String.join(", ", SCHEDULE_STATES.subList(1, SCHEDULE_STATES.size()))
                        + " ('-' for none)");
            }
            if (given) query.add(command.query()[i] + "=" + URLEncoder.encode(args[next], StandardCharsets.UTF_8));
        }
        if (acrossSections) query.add("acrossSections=true");
        if (order != null) query.add("order=" + order);
        return NexusSessionCli.print(cli.call("GET", BASE + route + (query.isEmpty() ? "" : "?" + String.join("&", query)), null));
    }

    private static List<String> parseOpaqueIdList(String raw, String usage) {
        if (raw.equals("-")) return List.of();
        if (raw.isBlank()) throw new IllegalArgumentException("usage: " + usage);
        String[] parts = raw.split(",", -1);
        List<String> ids = new ArrayList<>(parts.length);
        for (String part : parts) {
            if (part.isBlank() || part.length() > 200 || part.chars().anyMatch(Character::isISOControl)) {
                throw new IllegalArgumentException("usage: " + usage);
            }
            ids.add(part);
        }
        return List.copyOf(ids);
    }

    private static Integer parseOptionalDays(String raw, String usage) {
        if (raw.equals("-")) return null;
        try {
            int days = Integer.parseInt(raw);
            if (days < 1 || days > 36500) throw new IllegalArgumentException("usage: " + usage);
            return days;
        } catch (NumberFormatException bad) {
            throw new IllegalArgumentException("usage: " + usage);
        }
    }

    private static String previewJson(List<String> moveRuleIds, List<String> mergeSurvivingRuleIds,
            boolean acrossSections, Integer days) {
        StringBuilder sb = new StringBuilder("{\"moveRuleIds\":");
        appendJsonStringArray(sb, moveRuleIds);
        sb.append(",\"mergeSurvivingRuleIds\":");
        appendJsonStringArray(sb, mergeSurvivingRuleIds);
        sb.append(",\"acrossSections\":").append(acrossSections);
        if (days != null) sb.append(",\"days\":").append(days);
        return sb.append('}').toString();
    }

    private static void appendJsonStringArray(StringBuilder sb, List<String> items) {
        sb.append('[');
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) sb.append(',');
            appendJsonString(sb, items.get(i));
        }
        sb.append(']');
    }

    private static void appendJsonString(StringBuilder sb, String item) {
        sb.append('"');
        for (int c = 0; c < item.length(); c++) {
            char ch = item.charAt(c);
            if (ch == '"' || ch == '\\') sb.append('\\').append(ch);
            else sb.append(ch);
        }
        sb.append('"');
    }
}
