package com.securityexpert.nexus.ui2.accesspath.rulequery;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import com.securityexpert.nexus.ui2.accesspath.AccessPathEvaluator;
import com.securityexpert.nexus.ui2.accesspath.RuleDetails;
import com.securityexpert.nexus.ui2.accesspath.rulequery.ObjectBook.Address;
import com.securityexpert.nexus.ui2.accesspath.rulequery.ObjectBook.Service;
import com.securityexpert.nexus.ui2.accesspath.rulequery.PolicyData.Binding;
import com.securityexpert.nexus.ui2.accesspath.rulequery.PolicyData.NetworkObject;
import com.securityexpert.nexus.ui2.accesspath.rulequery.PolicyData.Ref;
import com.securityexpert.nexus.ui2.accesspath.rulequery.PolicyData.Rule;
import com.securityexpert.nexus.ui2.accesspath.rulequery.PolicyData.ServiceObject;
import com.securityexpert.nexus.ui2.accesspath.rulequery.RuleQueryInput.Type;

/**
 * Judges the rules of one firewall or policy for one query. Pure: no I/O, no clock, no state.
 *
 * <p>Only enabled permit rules are results. A rule that fails a condition is left out and counted; a rule whose condition
 * cannot be decided (an unread object, a negation over one, an action other than permit or deny) goes to the not-evaluated
 * list with its reasons. A drop rule above that certainly takes all of a result's traffic is named on the result, which stays.
 * {@code ALL_RULES} judges nothing: it lists every rule as it was read.</p>
 */
public final class RuleQueryEvaluator {

    private static final Set<String> PERMIT = Set.of("accept", "allow", "permit");
    private static final Set<String> DENY = Set.of("deny", "drop", "reject", "block", "reset", "reset-client", "reset-server",
            "reset-both");
    private static final Set<String> DEFAULT_RULES = Set.of("intrazone-default", "interzone-default");
    private static final Set<String> PING_APPLICATIONS = Set.of("ping", "ping6", "icmp", "ipv6-icmp");
    private static final int OWN_SHOWN = 20;
    static final String INNER_SOURCE = "INNER_SOURCE_NOT_ON_INTERFACE";

    private enum Tri {
        TRUE, FALSE, UNKNOWN
    }

    private record Asked(String text, Intervals set) {
    }

    /** One rule with its sides resolved. */
    private record Sides(Address source, Address destination, Service service, String defaultPortsReadAt,
            List<String> unknownPortApplications) {
    }

    /** The service of an application-default rule, and where its ports came from. */
    private record AppDefault(Service service, String readAt, List<String> unknown) {
    }

    private RuleQueryEvaluator() {
    }

    /** The values of one evaluation. */
    private static final class Run {
        final RuleQueryInput input;
        final FirewallContext firewall;
        final ObjectBook book;
        final Intervals external;
        final Intervals own;
        final Map<String, Intervals> ownByText = new LinkedHashMap<>();
        final PortSet ports;
        final ApplicationDefaultPorts panorama;
        final List<Asked> sources;
        final List<Asked> destinations;
        boolean boundListsExist;

        Run(RuleQueryInput input, FirewallContext firewall, List<NetworkObject> networks, List<ServiceObject> services,
                ApplicationDefaultPorts panorama) {
            this.input = input;
            this.panorama = panorama;
            this.firewall = firewall;
            Intervals publicSet = input.publicSet();
            this.external = Networks.NOT_ROUTABLE.union(publicSet).complement();
            List<String> own = new ArrayList<>(input.publicNetworks());
            own.addAll(firewall.interfaceNetworks());
            for (String text : own) Intervals.network(text).ifPresent(set -> ownByText.put(text, set));
            this.own = Intervals.union(Intervals.ADDRESS_MAX, ownByText.values());
            this.book = new ObjectBook(networks, services, external, firewall.family() == FirewallContext.Family.CISCO);
            this.ports = input.portSet();
            this.sources = asked(input.sourceAddresses());
            this.destinations = asked(input.destinationAddresses());
        }

        private static List<Asked> asked(List<String> values) {
            return values.stream().map(v -> new Asked(v, Intervals.network(v).orElseThrow())).toList();
        }
    }

    public static RuleQueryResult evaluate(RuleQueryInput input, FirewallContext firewall, List<Rule> all,
            List<NetworkObject> networks, List<ServiceObject> services) {
        return evaluate(input, firewall, all, networks, services, ApplicationDefaultPorts.NONE);
    }

    /**
     * {@code panorama} is asked only for an application of a Palo Alto application-default rule whose ports the firewall's
     * own objects do not give.
     */
    public static RuleQueryResult evaluate(RuleQueryInput input, FirewallContext firewall, List<Rule> all,
            List<NetworkObject> networks, List<ServiceObject> services, ApplicationDefaultPorts panorama) {
        Type type = input.type();
        boolean internet = type == Type.OPEN_FROM_INTERNET || type == Type.OPEN_TO_INTERNET;
        List<Rule> rules = firewall.installedPolicy() == null ? all : all.stream()
                .filter(r -> r.bindings().stream().anyMatch(b -> firewall.installedPolicy().equals(b.policy()))).toList();
        if (rules.isEmpty()) {
            return RuleQueryResult.notRead(firewall.installedPolicy() == null || all.isEmpty() ? "NO_RULES"
                    : "INSTALLED_POLICY_RULES_NOT_FOUND");
        }
        Run run = new Run(input, firewall, networks, services, panorama);
        if (internet && run.own.isEmpty()) return RuleQueryResult.notRead("NO_OWN_NETWORKS");
        if (firewall.family() == FirewallContext.Family.CISCO) {
            run.boundListsExist = rules.stream().flatMap(r -> r.bindings().stream()).anyMatch(RuleQueryEvaluator::bound);
            if (internet && !run.boundListsExist) return RuleQueryResult.notRead("NO_ACCESS_LIST_BINDINGS");
        }
        return type == Type.ALL_RULES ? every(run, rules) : judge(run, rules);
    }

    /** Every rule list by list in its order, whatever its action, users or state. */
    private static RuleQueryResult every(Run run, List<Rule> rules) {
        List<RuleQueryResult.Row> rows = new ArrayList<>();
        Map<String, Integer> groups = new LinkedHashMap<>();
        int permits = 0;
        for (List<Rule> list : lists(rules).values()) {
            for (Rule rule : list) {
                String group = rule.disabled() ? RuleQueryResult.DISABLED_RULE : RuleQueryResult.RULE;
                String action = rule.action() == null ? "" : rule.action().strip().toLowerCase(Locale.ROOT);
                if (!rule.disabled() && PERMIT.contains(action)) permits++;
                count(groups, group);
                rows.add(row(run, rule, sides(run, rule), new Judgement(), group, List.of(), null));
            }
        }
        return new RuleQueryResult(null, rows, List.of(), new RuleQueryResult.Summary(rules.size(), permits,
                groups.getOrDefault(RuleQueryResult.DISABLED_RULE, 0), groups, 0, Map.of(), 0, 0, 0, 0, Map.of()), List.of());
    }

    private static boolean bound(Binding b) {
        return b.global() || !b.interfaces().isEmpty();
    }

    private static String listKey(Rule rule) {
        if (rule.bindings().isEmpty()) return "";
        Binding b = rule.bindings().get(0);
        return b.policy() + "|" + b.subPolicy() + "|" + b.accessList() + "|" + b.direction();
    }

    /** The rules list by list, each in its own order: by rule number when every rule of the list has one. */
    private static Map<String, List<Rule>> lists(List<Rule> rules) {
        Map<String, List<Rule>> out = new LinkedHashMap<>();
        for (Rule rule : rules) out.computeIfAbsent(listKey(rule), k -> new ArrayList<>()).add(rule);
        out.values().forEach(list -> {
            if (list.stream().allMatch(r -> r.number() != null && r.number().matches("[0-9]{1,9}"))) {
                list.sort(java.util.Comparator.comparingInt(r -> Integer.parseInt(r.number())));
            }
        });
        return out;
    }

    private static RuleQueryResult judge(Run run, List<Rule> rules) {
        List<RuleQueryResult.Row> hits = new ArrayList<>();
        List<RuleQueryResult.Row> notEvaluated = new ArrayList<>();
        Map<String, Integer> hitGroups = new LinkedHashMap<>();
        Map<String, Integer> leftOut = new LinkedHashMap<>();
        Map<String, Integer> nonWeb = new LinkedHashMap<>();
        Map<Asked, List<RuleQueryResult.RuleRef>> sourceRules = new LinkedHashMap<>();
        Map<Asked, List<RuleQueryResult.RuleRef>> destinationRules = new LinkedHashMap<>();
        Map<Asked, Integer> sourceUncertain = new LinkedHashMap<>();
        Map<Asked, Integer> destinationUncertain = new LinkedHashMap<>();
        int permits = 0;
        int disabled = 0;
        int users = 0;
        int inner = 0;
        int hitCount = 0;
        int notEvaluatedCount = 0;
        for (List<Rule> list : lists(rules).values()) {
            List<Rule> drops = new ArrayList<>();
            Map<Rule, Sides> dropSides = new java.util.IdentityHashMap<>();
            for (Rule rule : list) {
                if (rule.disabled()) {
                    disabled++;
                    continue;
                }
                String action = rule.action() == null ? "" : rule.action().strip().toLowerCase(Locale.ROOT);
                if (DENY.contains(action)) {
                    drops.add(rule);
                    continue;
                }
                if (PERMIT.contains(action)) permits++;
                if (rule.name() != null && DEFAULT_RULES.contains(rule.name().toLowerCase(Locale.ROOT))) {
                    count(leftOut, "VENDOR_DEFAULT_RULE");
                    continue;
                }
                if (run.input.leaveOutUserRules() && forUsers(rule)) {
                    users++;
                    continue;
                }
                Sides sides = sides(run, rule);
                if (run.input.leaveOutUserRules() && (sides.source().user() || sides.destination().user())) {
                    users++;
                    continue;
                }
                Judgement j = judgeRule(run, rule, sides);
                if (!PERMIT.contains(action)) j.unknown.add("ACTION_NOT_EVALUATED");
                // A Cisco rule for users that is kept is never a result: who the users are, and from where, is not read.
                if (run.firewall.family() == FirewallContext.Family.CISCO) {
                    if (sides.source().user()) j.unknown.add("SOURCE:USER_OBJECT");
                    if (sides.destination().user()) j.unknown.add("DESTINATION:USER_OBJECT");
                }
                if (rule.bindings().stream().anyMatch(b -> b.subPolicy() != null && !b.subPolicy().isEmpty())) {
                    j.unknown.add("INSIDE_INLINE_LAYER");
                }
                if (!j.failed.isEmpty()) {
                    String reason = j.failed.stream().filter(f -> !INNER_SOURCE.equals(f)).findFirst().orElse(INNER_SOURCE);
                    count(leftOut, reason);
                    if (INNER_SOURCE.equals(reason)) inner++;
                    continue;
                }
                boolean evaluated = j.unknown.isEmpty();
                for (Asked asked : run.sources) {
                    Tri tri = run.input.sourceAnyOnly() ? Tri.FALSE : overlaps(sides.source(), asked.set());
                    if (tri == Tri.UNKNOWN || !evaluated && tri == Tri.TRUE) sourceUncertain.merge(asked, 1, Integer::sum);
                }
                for (Asked asked : run.destinations) {
                    Tri tri = run.input.destinationAnyOnly() ? Tri.FALSE : overlaps(sides.destination(), asked.set());
                    if (tri == Tri.UNKNOWN || !evaluated && tri == Tri.TRUE) destinationUncertain.merge(asked, 1, Integer::sum);
                }
                if (!evaluated) {
                    notEvaluatedCount++;
                    if (notEvaluated.size() < RuleQueryResult.MAX_ROWS) {
                        notEvaluated.add(row(run, rule, sides, j, RuleQueryResult.NOT_EVALUATED, List.copyOf(j.unknown), null));
                    }
                    continue;
                }
                hitCount++;
                count(hitGroups, j.group);
                if (opened(run, sides.service().lower()).opensNonWeb()) count(nonWeb, j.group);
                RuleQueryResult.RuleRef ref = new RuleQueryResult.RuleRef(run.firewall.firewall(), policy(run, rule),
                        rule.number(), rule.name(), rule.uid());
                matched(run.input.sourceAnyOnly() ? List.of() : run.sources, sides.source(), ref, sourceRules);
                matched(run.input.destinationAnyOnly() ? List.of() : run.destinations, sides.destination(), ref, destinationRules);
                if (hits.size() < RuleQueryResult.MAX_ROWS) {
                    hits.add(row(run, rule, sides, j, j.group, List.of(), cover(run, rule, sides, j, drops, dropSides)));
                }
            }
        }
        List<RuleQueryResult.AddressAnswer> addresses = new ArrayList<>();
        if (run.input.type() == Type.BY_ADDRESS) {
            answers("SOURCE", run.input.sourceAnyOnly() ? List.of() : run.sources, sourceRules, sourceUncertain, addresses);
            answers("DESTINATION", run.input.destinationAnyOnly() ? List.of() : run.destinations, destinationRules,
                    destinationUncertain, addresses);
        }
        return new RuleQueryResult(null, hits, notEvaluated, new RuleQueryResult.Summary(rules.size(), permits, disabled,
                hitGroups, users, leftOut, inner, notEvaluatedCount, hitCount - hits.size(),
                notEvaluatedCount - notEvaluated.size(), nonWeb), addresses);
    }

    private static void count(Map<String, Integer> counts, String key) {
        counts.merge(key, 1, Integer::sum);
    }

    private static void matched(List<Asked> asked, Address side, RuleQueryResult.RuleRef ref,
            Map<Asked, List<RuleQueryResult.RuleRef>> out) {
        for (Asked a : asked) {
            if (side.lower().intersects(a.set())) out.computeIfAbsent(a, k -> new ArrayList<>()).add(ref);
        }
    }

    private static void answers(String side, List<Asked> asked, Map<Asked, List<RuleQueryResult.RuleRef>> rules,
            Map<Asked, Integer> uncertain, List<RuleQueryResult.AddressAnswer> out) {
        for (Asked a : asked) {
            List<RuleQueryResult.RuleRef> found = rules.getOrDefault(a, List.of());
            out.add(new RuleQueryResult.AddressAnswer(side, a.text(), found.size(),
                    found.stream().limit(RuleQueryResult.MAX_ADDRESS_RULES).toList(), uncertain.getOrDefault(a, 0)));
        }
    }

    // ------------------------------------------------------------------ one rule

    private static boolean forUsers(Rule rule) {
        return rule.users() != null && !AccessPathEvaluator.isAll(names(rule.users()));
    }

    private static List<String> names(List<Ref> refs) {
        return refs == null ? List.of() : refs.stream().map(r -> r.name() == null ? "" : r.name()).toList();
    }

    private static boolean anything(List<String> values) {
        return values == null || values.isEmpty() || values.stream().anyMatch(ObjectBook::isAnything);
    }

    private static Sides sides(Run run, Rule rule) {
        Address source = run.book.address(rule.sources(), rule.sourceNegated());
        Address destination = run.book.address(rule.destinations(), rule.destinationNegated());
        Service service = run.book.service(rule.services(), rule.serviceNegated());
        if (!service.applicationDefault()) return new Sides(source, destination, service, null, List.of());
        AppDefault defaults = applicationDefault(run, rule, service);
        return new Sides(source, destination, defaults.service(), defaults.readAt(), defaults.unknown());
    }

    /**
     * Application-default: every port for any application, else the ports the named applications carry at the source or, on
     * Palo Alto, their default ports from Overwatch's Panorama read (PO 2026-12-24).
     */
    private static AppDefault applicationDefault(Run run, Rule rule, Service service) {
        if (rule.serviceNegated()) {
            return new AppDefault(new Service(PortSet.NONE, PortSet.ALL, true, Set.of("NEGATED_APPLICATION_DEFAULT")), null,
                    List.of());
        }
        if (anything(names(rule.applications()))) {
            return new AppDefault(new Service(PortSet.ALL, PortSet.ALL, true, service.problems()), null, List.of());
        }
        String readAt = null;
        Set<String> unknown = new LinkedHashSet<>();
        PortSet lower = service.lower();
        PortSet upper = service.upper();
        Set<String> problems = new LinkedHashSet<>(service.problems());
        for (Ref application : rule.applications()) {
            if (PING_APPLICATIONS.contains(application.name() == null ? "" : application.name().toLowerCase(Locale.ROOT))) {
                lower = lower.union(PortSet.ICMP);
                upper = upper.union(PortSet.ICMP);
                continue;
            }
            PortSet ports = run.book.applicationPorts(application);
            if (ports == null && run.firewall.family() == FirewallContext.Family.PALO_ALTO && application.name() != null
                    && !run.book.applicationGroup(application)) {
                ApplicationDefaultPorts.Known known = run.panorama.of(application.name()).orElse(null);
                if (known != null) {
                    ports = known.ports();
                    // ISO instants of one form: the oldest read a line rests on is named.
                    if (readAt == null || known.readAt().compareTo(readAt) < 0) readAt = known.readAt();
                }
            }
            if (ports == null) {
                upper = PortSet.ALL;
                problems.add("APPLICATION_DEFAULT_PORTS_UNKNOWN");
                if (application.name() != null) unknown.add(application.name());
            } else {
                lower = lower.union(ports);
                upper = upper.union(ports);
            }
        }
        return new AppDefault(new Service(lower, upper, true, problems), readAt, List.copyOf(unknown));
    }

    /** What the conditions of one rule said. */
    private static final class Judgement {
        final List<String> failed = new ArrayList<>();
        final LinkedHashSet<String> unknown = new LinkedHashSet<>();
        String group = RuleQueryResult.MATCH;

        void apply(Tri tri, String failure, String side, Set<String> problems) {
            if (tri == Tri.FALSE) failed.add(failure);
            if (tri == Tri.UNKNOWN) {
                if (problems.isEmpty()) unknown.add(side + ":NOT_DECIDABLE");
                else problems.forEach(p -> unknown.add(side + ":" + p));
            }
        }
    }

    private static Tri overlaps(Address side, Intervals wanted) {
        if (side.lower().intersects(wanted)) return Tri.TRUE;
        return side.upper().intersects(wanted) ? Tri.UNKNOWN : Tri.FALSE;
    }

    private static Judgement judgeRule(Run run, Rule rule, Sides sides) {
        Judgement j = new Judgement();
        Address source = sides.source();
        Address destination = sides.destination();
        FirewallContext.Family family = run.firewall.family();
        boolean palo = family == FirewallContext.Family.PALO_ALTO;
        if (family == FirewallContext.Family.CISCO) cisco(run, rule, j);
        switch (run.input.type()) {
            case OPEN_FROM_INTERNET -> {
                if (source.any()) {
                    j.group = RuleQueryResult.ANY_SOURCE;
                } else {
                    j.group = RuleQueryResult.SPECIFIC_EXTERNAL_SOURCE;
                    j.apply(overlaps(source, run.external), "SOURCE_NOT_EXTERNAL", "SOURCE", source.problems());
                }
                if (!destination.any()) {
                    j.apply(overlaps(destination, run.own), "DESTINATION_NOT_OWN", "DESTINATION", destination.problems());
                }
                if (palo && destination.any() && "EXTERNAL".equals(zoneType(run, destinationZones(rule)))) {
                    j.failed.add("OUTBOUND_RULE");
                }
            }
            case OPEN_TO_INTERNET -> {
                if (!source.any()) {
                    Tri own = overlaps(source, run.own);
                    j.apply(own, source.lower().intersects(Networks.NOT_ROUTABLE) ? INNER_SOURCE : "SOURCE_NOT_OWN", "SOURCE",
                            source.problems());
                }
                if (destination.any()) {
                    j.group = RuleQueryResult.ANY_DESTINATION;
                } else {
                    j.group = RuleQueryResult.SPECIFIC_EXTERNAL_DESTINATION;
                    j.apply(overlaps(destination, run.external), "DESTINATION_NOT_EXTERNAL", "DESTINATION", destination.problems());
                }
                if (palo && "EXTERNAL".equals(zoneType(run, rule.sourceZones()))) j.failed.add("FROM_EXTERNAL_ZONES_ONLY");
                if (palo && destination.any() && "INTERNAL".equals(zoneType(run, destinationZones(rule)))) {
                    j.failed.add("INTERNAL_DESTINATION_ZONES");
                }
            }
            case ANY_ANY -> {
                j.group = RuleQueryResult.ANY_ANY;
                if (!source.any()) j.failed.add("SOURCE_NOT_ANY");
                if (!destination.any()) j.failed.add("DESTINATION_NOT_ANY");
                Service s = sides.service();
                if (run.input.serviceAnyOnly() && (!s.lower().isFull() || s.applicationDefault())) j.failed.add("SERVICE_NOT_ANY");
            }
            case BY_ADDRESS -> {
                address(j, run.input.sourceAnyOnly(), run.sources, source, "SOURCE");
                address(j, run.input.destinationAnyOnly(), run.destinations, destination, "DESTINATION");
            }
            default -> throw new IllegalStateException("QUERY_TYPE_NOT_EVALUABLE");
        }
        service(run, rule, sides.service(), j);
        return j;
    }

    private static void address(Judgement j, boolean anyOnly, List<Asked> asked, Address side, String name) {
        if (anyOnly) {
            if (!side.any()) j.failed.add(name + "_NOT_ANY");
        } else if (!asked.isEmpty()) {
            j.apply(overlaps(side, Intervals.union(Intervals.ADDRESS_MAX, asked.stream().map(Asked::set).toList())),
                    "NOT_ASKED_" + name, name, side.problems());
        }
    }

    private static boolean pingOnly(Rule rule) {
        List<String> applications = names(rule.applications());
        return !applications.isEmpty()
                && applications.stream().allMatch(a -> PING_APPLICATIONS.contains(a.toLowerCase(Locale.ROOT)));
    }

    /** A rule opens one of the asked ports; with none asked, anything more than ICMP. */
    private static void service(Run run, Rule rule, Service service, Judgement j) {
        if (pingOnly(rule)) {
            j.failed.add("ICMP_ONLY");
            return;
        }
        Tri tri;
        if (run.ports == null) {
            // An application that is no ping opens some port on its default ports, whichever it is.
            boolean namedApplication = service.applicationDefault()
                    && service.problems().contains("APPLICATION_DEFAULT_PORTS_UNKNOWN");
            tri = !service.lower().opensNothing() || namedApplication ? Tri.TRUE
                    : service.upper().opensNothing() ? Tri.FALSE : Tri.UNKNOWN;
        } else {
            tri = service.lower().sharesPort(run.ports) ? Tri.TRUE
                    : service.upper().sharesPort(run.ports) ? Tri.UNKNOWN : Tri.FALSE;
        }
        j.apply(tri, service.upper().opensNothing() ? "ICMP_ONLY" : "PORT_NOT_OPENED", "SERVICE", service.problems());
    }

    /** Which access lists count: internet traffic enters an outside interface; the outbound query takes the other lists. */
    private static void cisco(Run run, Rule rule, Judgement j) {
        Type type = run.input.type();
        boolean internet = type == Type.OPEN_FROM_INTERNET || type == Type.OPEN_TO_INTERNET;
        List<Binding> bindings = rule.bindings().stream().filter(b -> b.accessList() != null || bound(b)).toList();
        if (bindings.isEmpty()) {
            if (internet) j.unknown.add("BINDING_UNKNOWN");
            return;
        }
        if (bindings.stream().noneMatch(RuleQueryEvaluator::bound)) {
            // Only meaningful when the source gives bindings at all.
            if (run.boundListsExist) j.failed.add("LIST_NOT_BOUND");
            return;
        }
        // No exit known: only the interface called "outside" is certain, and another one may face the internet as well.
        boolean exitsUnknown = run.firewall.outsideInterfaces().isEmpty();
        Set<String> outside = exitsUnknown ? Set.of("outside") : run.firewall.outsideInterfaces();
        if (type == Type.OPEN_FROM_INTERNET) {
            List<Binding> inbound = bindings.stream().filter(b -> !"outbound".equalsIgnoreCase(b.direction())).toList();
            boolean fromOutside = inbound.stream().anyMatch(b -> b.global()
                    || b.interfaces().stream().anyMatch(i -> outside.contains(i.toLowerCase(Locale.ROOT))));
            if (!fromOutside) {
                if (exitsUnknown && inbound.stream().anyMatch(RuleQueryEvaluator::bound)) {
                    j.unknown.add("OUTSIDE_INTERFACE_UNKNOWN");
                } else {
                    j.failed.add("NOT_BOUND_OUTSIDE");
                }
            }
        } else if (type == Type.OPEN_TO_INTERNET) {
            boolean onlyOutside = bindings.stream().filter(RuleQueryEvaluator::bound).allMatch(b -> !b.global()
                    && b.interfaces().stream().allMatch(i -> outside.contains(i.toLowerCase(Locale.ROOT))));
            if (onlyOutside) j.failed.add("BOUND_TO_OUTSIDE");
        }
    }

    // ------------------------------------------------------------------ zones

    private static List<String> destinationZones(Rule rule) {
        // An intrazone rule stays inside its source zones.
        return "intrazone".equalsIgnoreCase(rule.ruleType()) && rule.destinationZones().isEmpty() ? rule.sourceZones()
                : rule.destinationZones();
    }

    /** {@code NONE}, {@code ANY}, {@code EXTERNAL}, {@code INTERNAL}, {@code MIXED} or {@code UNKNOWN}. */
    private static String zoneType(Run run, List<String> zones) {
        if (zones.isEmpty()) return "NONE";
        if (zones.stream().anyMatch(ObjectBook::isAnything)) return "ANY";
        Set<String> types = zones.stream().map(z -> {
            Boolean external = run.firewall.externalZones().get(z);
            return external == null ? "UNKNOWN" : external ? "EXTERNAL" : "INTERNAL";
        }).collect(Collectors.toSet());
        return types.contains("UNKNOWN") ? "UNKNOWN" : types.size() > 1 ? "MIXED" : types.iterator().next();
    }

    // ------------------------------------------------------------------ the covering drop

    private static boolean covers(List<String> drop, List<String> rule) {
        if (anything(drop)) return true;
        return !anything(rule) && drop.containsAll(rule);
    }

    private static RuleQueryResult.Cover cover(Run run, Rule rule, Sides sides, Judgement j, List<Rule> drops,
            Map<Rule, Sides> resolved) {
        for (Rule drop : drops) {
            if (forUsers(drop) || !anything(names(drop.urlCategories()))
                    || !covers(names(drop.applications()), names(rule.applications()))
                    || !covers(drop.sourceZones(), rule.sourceZones())
                    || !covers(drop.destinationZones(), rule.destinationZones())
                    || drop.ruleType() != null && !"universal".equalsIgnoreCase(drop.ruleType())
                            && !drop.ruleType().equalsIgnoreCase(rule.ruleType())) {
                continue;
            }
            Sides d = resolved.computeIfAbsent(drop, r -> sides(run, r));
            if (!d.source().user() && !d.destination().user() && !d.service().applicationDefault()
                    && d.source().lower().covers(sides.source().upper())
                    && d.destination().lower().covers(sides.destination().upper())
                    && d.service().lower().covers(sides.service().upper())) {
                return new RuleQueryResult.Cover(drop.number(), drop.name(), drop.uid());
            }
        }
        return null;
    }

    /** The open ports a row lists: of the asked ports, or everything when none was asked. */
    private static PortSet opened(Run run, PortSet service) {
        return run.ports == null ? service : service.intersect(run.ports);
    }

    // ------------------------------------------------------------------ one row

    private static String policy(Run run, Rule rule) {
        for (Binding b : rule.bindings()) {
            if (b.policy() != null) return b.policy();
            if (b.accessList() != null) return b.accessList();
            if (b.displayName() != null) return b.displayName();
        }
        return run.firewall.policyHolder();
    }

    private static List<String> ownMatches(Run run, Address side) {
        if (side.any()) return List.of("any");
        List<String> out = run.ownByText.entrySet().stream().filter(e -> side.lower().intersects(e.getValue()))
                .map(Map.Entry::getKey).distinct().toList();
        return out.size() <= OWN_SHOWN ? out : java.util.stream.Stream.concat(out.stream().limit(OWN_SHOWN),
                java.util.stream.Stream.of("+" + (out.size() - OWN_SHOWN) + " more")).toList();
    }

    private static RuleQueryResult.Row row(Run run, Rule rule, Sides sides, Judgement j, String group, List<String> reasons,
            RuleQueryResult.Cover cover) {
        Service service = sides.service();
        List<String> open;
        if (run.ports != null) {
            open = service.lower().intersect(run.ports).texts();
        } else if (service.applicationDefault() && !service.lower().isFull()) {
            open = new ArrayList<>(service.lower().texts());
            if (service.problems().contains("APPLICATION_DEFAULT_PORTS_UNKNOWN")) open.add("application-default");
        } else {
            open = service.lower().texts();
        }
        Boolean nonWeb = opened(run, service.lower()).opensNonWeb() ? Boolean.TRUE
                : opened(run, service.upper()).opensNonWeb() ? null : Boolean.FALSE;
        Type type = run.input.type();
        List<String> own = type == Type.OPEN_FROM_INTERNET ? ownMatches(run, sides.destination())
                : type == Type.OPEN_TO_INTERNET ? ownMatches(run, sides.source()) : List.of();
        ObjectBook.Leaves services = run.book.serviceMembers(rule.services(), RuleDetails.MEMBER_CAP);
        ObjectBook.Leaves sources = run.book.addressMembers(rule.sources(), services.remaining());
        ObjectBook.Leaves destinations = run.book.addressMembers(rule.destinations(), sources.remaining());
        List<String> askedSources = run.input.sourceAnyOnly() ? List.of() : run.sources.stream()
                .filter(a -> sides.source().lower().intersects(a.set())).map(Asked::text).toList();
        List<String> askedDestinations = run.input.destinationAnyOnly() ? List.of() : run.destinations.stream()
                .filter(a -> sides.destination().lower().intersects(a.set())).map(Asked::text).toList();
        Binding first = rule.bindings().isEmpty() ? null : rule.bindings().get(0);
        return new RuleQueryResult.Row(group, reasons, run.firewall.firewall(), run.firewall.vendor(), policy(run, rule),
                rule.number(), rule.name(), rule.uid(), rule.id(), rule.action(),
                rule.ruleType() != null ? rule.ruleType() : first == null ? null : first.direction(), names(rule.sources()),
                rule.sourceNegated(), rule.sourceZones(), names(rule.destinations()), rule.destinationNegated(),
                rule.destinationZones(), zoneType(run, rule.sourceZones()), zoneType(run, destinationZones(rule)), own, open,
                nonWeb, names(rule.services()), rule.serviceNegated(), names(rule.applications()), names(rule.urlCategories()),
                sources.result(), destinations.result(), services.result(), cover, rule.comment(), askedSources,
                askedDestinations, sides.defaultPortsReadAt(), sides.unknownPortApplications(), names(rule.users()));
    }
}
