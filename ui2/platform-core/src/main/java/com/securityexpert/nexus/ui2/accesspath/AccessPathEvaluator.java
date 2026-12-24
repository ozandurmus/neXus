package com.securityexpert.nexus.ui2.accesspath;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import com.securityexpert.nexus.ui2.accesspath.PairEvaluation.Firewall;
import com.securityexpert.nexus.ui2.accesspath.PairEvaluation.FirewallVerdict;
import com.securityexpert.nexus.ui2.accesspath.PairEvaluation.Hop;
import com.securityexpert.nexus.ui2.accesspath.PairEvaluation.Note;
import com.securityexpert.nexus.ui2.accesspath.PairEvaluation.Role;
import com.securityexpert.nexus.ui2.accesspath.PairEvaluation.Route;
import com.securityexpert.nexus.ui2.accesspath.PairEvaluation.RouteReason;
import com.securityexpert.nexus.ui2.accesspath.PairEvaluation.RouteVerdict;
import com.securityexpert.nexus.ui2.accesspath.PairEvaluation.RuleRow;
import com.securityexpert.nexus.ui2.accesspath.PairEvaluation.UnknownReason;
import com.securityexpert.nexus.ui2.accesspath.PairEvaluation.Value;
import com.securityexpert.nexus.ui2.accesspath.PairEvaluation.Verdict;

/**
 * Judges one {@link PathAnswer}. Pure: no I/O, no clock, no state.
 *
 * <ul>
 *   <li>An answer can hold several entry routes; each is judged by itself and a dead end is no route.</li>
 *   <li>A firewall on every way to the destination is mandatory; the members of a redundant pair are alternatives.</li>
 *   <li>Several rule lists on one firewall must all permit.</li>
 *   <li>Rules for users are left out: a rule whose users are not any, and a Check Point rule with an access role.</li>
 *   <li>A Cisco rule list counts only for the interface the traffic enters or leaves.</li>
 *   <li>A deciding firewall without rules makes the answer UNKNOWN, never BLOCKED.</li>
 *   <li>A permit whose rule or whose object could not be read makes the answer UNKNOWN, never OPEN.</li>
 *   <li>For one protocol and port every rule of the answer matches that port, so the first rule without an application or URL
 *       limit decides; for {@code any} a rule decides only when it takes every service.</li>
 *   <li>For {@code any}, traffic passes a route only on services that every mandatory firewall permits, compared by protocol
 *       and port: with none in common the route is BLOCKED ({@code NO_COMMON_SERVICE}), and when a missing definition decides
 *       it, UNKNOWN ({@code SERVICE_NOT_RESOLVED}). A drop rule above a permit takes its services out of the permit.</li>
 * </ul>
 */
public final class AccessPathEvaluator {

    private static final Set<String> ALL_WORDS = Set.of("any", "all", "any (ipv4)");
    private static final Set<String> PERMIT = Set.of("accept", "allow", "permit");
    private static final Set<String> DENY = Set.of("deny", "drop", "reject", "block", "reset", "reset-client", "reset-server",
            "reset-both");
    private static final Pattern OUTGOING = Pattern.compile("\\bout(bound|going)?\\b|_out$");
    private static final Pattern ADDRESS = Pattern.compile("[0-9]{1,3}(\\.[0-9]{1,3}){3}(/[0-9]{1,2})?");
    private static final List<String> UNDEFINED = List.of("undefined", "unknown", "missing");

    private AccessPathEvaluator() {
    }

    /** True for a value that means everything; an empty list means the same. */
    public static boolean isAll(List<String> values) {
        return values.isEmpty() || values.stream().anyMatch(v -> ALL_WORDS.contains(v.toLowerCase(Locale.ROOT)));
    }

    private static String letters(String text) {
        return text == null ? "" : text.toLowerCase(Locale.ROOT).replaceAll("[^a-z]", "");
    }

    private static boolean isFirewall(PathAnswer.Device device) {
        return "mgmt".equals(device.type());
    }

    /** The {@code any} service with no rule detail. */
    public static PairEvaluation evaluate(PathAnswer answer, SourceTypes types) {
        return evaluate(answer, types, RuleDetails.NOT_OFFERED, AccessPathInput.ANY);
    }

    public static PairEvaluation evaluate(PathAnswer answer, SourceTypes types, RuleDetails details, String service) {
        boolean onePort = !AccessPathInput.ANY.equals(service);
        Map<String, PathAnswer.Device> devices = byName(answer);
        if (devices.isEmpty()) {
            return new PairEvaluation(Verdict.NO_ROUTE, List.of(), List.of(), List.of(), 0, 0, 0, false);
        }
        Map<String, Set<String>> next = new LinkedHashMap<>();
        devices.forEach((name, device) -> {
            Set<String> to = new LinkedHashSet<>();
            device.next().forEach(n -> {
                if (!n.name().equals(name)) to.add(n.name());
            });
            next.put(name, to);
        });
        Set<String> targets = new LinkedHashSet<>();
        next.forEach((name, to) -> {
            if (to.stream().anyMatch(t -> !devices.containsKey(t))) targets.add(name);
        });
        if (targets.isEmpty()) {
            next.forEach((name, to) -> {
                if (to.isEmpty()) targets.add(name);
            });
        }
        Set<String> handedTo = new HashSet<>();
        next.values().forEach(handedTo::addAll);
        List<String> entries = new ArrayList<>(devices.keySet().stream().filter(n -> !handedTo.contains(n)).toList());
        if (entries.isEmpty()) entries.add(devices.keySet().iterator().next());

        // Entries that lead to the same devices are alternatives of one route.
        Map<Set<String>, List<String>> groups = new LinkedHashMap<>();
        for (String entry : entries) {
            Set<String> signature = new HashSet<>(reach(entry, Set.of(), devices, next));
            if (!isFirewall(devices.get(entry))) signature.remove(entry);
            groups.computeIfAbsent(signature, k -> new ArrayList<>()).add(entry);
        }

        Map<String, Judged> judged = new LinkedHashMap<>();
        List<Route> routes = new ArrayList<>();
        for (List<String> group : groups.values()) {
            String entry = group.get(0);
            Set<String> names = new LinkedHashSet<>(group);
            names.addAll(reach(entry, Set.of(), devices, next));
            if (names.stream().noneMatch(targets::contains)) continue;
            routes.add(route(group, names, devices, next, targets,
                    device -> judged.computeIfAbsent(device.name(), k -> judge(device, types, details, onePort)),
                    onePort ? ServiceSet.ofRequest(service) : null));
        }

        Verdict verdict = routes.isEmpty() ? Verdict.NO_ROUTE
                : routes.stream().allMatch(r -> r.verdict() == RouteVerdict.BLOCKED) ? Verdict.BLOCKED
                : routes.stream().anyMatch(r -> r.verdict() == RouteVerdict.OPEN) ? Verdict.OPEN_ROUTE : Verdict.UNKNOWN;

        List<String> blocking = new ArrayList<>();
        List<RuleRow> rows = new ArrayList<>();
        int excluded = 0;
        int ignored = 0;
        int unverified = 0;
        for (Judged firewall : judged.values()) {
            boolean blocks = firewall.verdict == FirewallVerdict.BLOCKS;
            if (blocks) blocking.add(firewall.device.name());
            for (Reached reached : firewall.reached) {
                rows.add(row(firewall.device, blocks ? Role.BLOCKING : Role.NOTE, reached, types));
                if (reached.unverified) unverified++;
            }
            excluded += firewall.excluded.size();
            ignored += firewall.ignoredLists;
        }
        boolean incomplete = next.values().stream().flatMap(Set::stream).filter(n -> !devices.containsKey(n))
                .anyMatch(n -> UNDEFINED.stream().anyMatch(n.toLowerCase(Locale.ROOT)::contains));
        return new PairEvaluation(verdict, routes, blocking, rows, excluded, ignored, unverified, incomplete);
    }

    private static Map<String, PathAnswer.Device> byName(PathAnswer answer) {
        Map<String, PathAnswer.Device> out = new LinkedHashMap<>();
        for (PathAnswer.Device d : answer.devices()) {
            out.merge(d.name(), d, (a, b) -> new PathAnswer.Device(a.name(), a.type(), a.vendor(),
                    Stream.concat(a.incomingInterfaces().stream(), b.incomingInterfaces().stream()).toList(),
                    Stream.concat(a.next().stream(), b.next().stream()).toList(),
                    Stream.concat(a.ruleLists().stream(), b.ruleLists().stream()).toList(), a.id() != null ? a.id() : b.id()));
        }
        return out;
    }

    private static List<String> reach(String from, Set<String> banned, Map<String, PathAnswer.Device> devices,
            Map<String, Set<String>> next) {
        Set<String> out = new LinkedHashSet<>();
        List<String> queue = new ArrayList<>(List.of(from));
        for (int i = 0; i < queue.size(); i++) {
            String name = queue.get(i);
            if (devices.containsKey(name) && !banned.contains(name) && out.add(name)) queue.addAll(next.get(name));
        }
        return new ArrayList<>(out);
    }

    private static boolean cut(String entry, Set<String> banned, Map<String, PathAnswer.Device> devices,
            Map<String, Set<String>> next, Set<String> targets) {
        return reach(entry, banned, devices, next).stream().noneMatch(targets::contains);
    }

    private static Route route(List<String> entries, Set<String> names, Map<String, PathAnswer.Device> devices,
            Map<String, Set<String>> next, Set<String> targets, Function<PathAnswer.Device, Judged> judge, ServiceSet asked) {
        String entry = entries.get(0);
        Map<String, ServiceSet.Bounds> permitted = new LinkedHashMap<>();
        Set<String> mandatoryFirewalls = new LinkedHashSet<>();
        List<Hop> hops = new ArrayList<>();
        List<Firewall> firewalls = new ArrayList<>();
        Set<String> blocks = new HashSet<>();
        Set<String> blocksOrUnknown = new HashSet<>();
        for (String name : names) {
            PathAnswer.Device device = devices.get(name);
            hops.add(new Hop(name, device.type(), device.vendor()));
            if (!isFirewall(device)) continue;
            Judged result = judge.apply(device);
            // An ACI service redirect hands the traffic to the firewall and takes it back: it cannot be passed by.
            boolean redirected = names.stream().anyMatch(other -> "aci".equals(devices.get(other).type())
                    && next.get(other).contains(name) && next.get(name).contains(other));
            boolean mandatory = redirected || cut(entry, Set.of(name), devices, next, targets);
            firewalls.add(new Firewall(name, device.vendor(), mandatory, result.verdict, result.unknownReason));
            permitted.put(name, result.services);
            if (mandatory) mandatoryFirewalls.add(name);
            if (result.verdict == FirewallVerdict.BLOCKS) blocks.add(name);
            if (result.verdict == FirewallVerdict.BLOCKS || result.verdict == FirewallVerdict.UNKNOWN) blocksOrUnknown.add(name);
        }
        boolean blocked = firewalls.stream().anyMatch(f -> f.mandatory() && blocks.contains(f.name()))
                || cut(entry, blocks, devices, next, targets);
        // An unread permit leaves the route unknown also where the firewall has an alternative.
        boolean unread = firewalls.stream().anyMatch(f -> f.unknownReason() == UnknownReason.RULE_NOT_READ
                || f.unknownReason() == UnknownReason.OBJECT_NOT_READ);
        boolean unknown = !blocked && (unread || firewalls.stream().anyMatch(f -> f.mandatory() && blocksOrUnknown.contains(f.name()))
                || cut(entry, blocksOrUnknown, devices, next, targets));
        RouteVerdict verdict = blocked ? RouteVerdict.BLOCKED : unknown ? RouteVerdict.UNKNOWN : RouteVerdict.OPEN;
        RouteReason reason = null;
        List<String> common = List.of();
        boolean complete = true;
        if (asked != null) {
            // One protocol and port was asked: an open route passes exactly that.
            if (verdict == RouteVerdict.OPEN) common = asked.describe();
        } else if (!blocked && !firewalls.isEmpty()) {
            ServiceSet high = passing(entries, names, next, targets, permitted, mandatoryFirewalls, false);
            ServiceSet low = passing(entries, names, next, targets, permitted, mandatoryFirewalls, true);
            if (high.isEmpty()) {
                verdict = RouteVerdict.BLOCKED;
                reason = RouteReason.NO_COMMON_SERVICE;
            } else if (verdict == RouteVerdict.OPEN && low.isEmpty()) {
                verdict = RouteVerdict.UNKNOWN;
                reason = RouteReason.SERVICE_NOT_RESOLVED;
            } else if (verdict == RouteVerdict.OPEN) {
                common = low.describe();
                complete = !low.hasTokens() && low.ranges().equals(high.ranges());
            }
        } else if (verdict == RouteVerdict.OPEN) {
            common = List.of("any");
        }
        return new Route(verdict, hops, firewalls, reason, common, complete);
    }

    /**
     * The services that reach a target: what arrives at a device is what any of the devices before it passed on, and a
     * firewall passes only what it permits. A mandatory firewall is applied once more, so that a service redirect cannot go
     * around it.
     */
    private static ServiceSet passing(List<String> entries, Set<String> names, Map<String, Set<String>> next, Set<String> targets,
            Map<String, ServiceSet.Bounds> permitted, Set<String> mandatory, boolean certain) {
        Function<String, ServiceSet> filter = name -> {
            ServiceSet.Bounds bounds = permitted.get(name);
            return bounds == null ? ServiceSet.ALL : certain ? bounds.low() : bounds.high();
        };
        Map<String, ServiceSet> arriving = new LinkedHashMap<>();
        names.forEach(n -> arriving.put(n, entries.contains(n) ? ServiceSet.ALL : ServiceSet.NONE));
        boolean changed = true;
        for (int round = 0; changed && round <= names.size() + 1; round++) {
            changed = false;
            for (String name : names) {
                ServiceSet out = arriving.get(name).intersect(filter.apply(name));
                for (String to : next.get(name)) {
                    ServiceSet before = arriving.get(to);
                    if (before == null) continue;
                    ServiceSet after = before.union(out);
                    if (!after.equals(before)) {
                        arriving.put(to, after);
                        changed = true;
                    }
                }
            }
        }
        ServiceSet reached = ServiceSet.NONE;
        for (String target : targets) {
            if (names.contains(target)) reached = reached.union(arriving.get(target).intersect(filter.apply(target)));
        }
        for (String name : mandatory) reached = reached.intersect(filter.apply(name));
        return reached;
    }

    // ------------------------------------------------------------------ one firewall

    private static final class Reached {
        private final PathAnswer.Rule rule;
        private final String list;
        private final Note note;
        private final boolean unverified;
        private final RuleDetails.Detail detail;

        private Reached(PathAnswer.Rule rule, String list, Note note, boolean unverified, RuleDetails.Detail detail) {
            this.detail = detail;
            this.rule = rule;
            this.list = list;
            this.note = note;
            this.unverified = unverified;
        }
    }

    private static final class Judged {
        private PathAnswer.Device device;
        private FirewallVerdict verdict;
        private UnknownReason unknownReason;
        private final List<Reached> reached = new ArrayList<>();
        private final Set<String> excluded = new HashSet<>();
        private int ignoredLists;
        /** What all rule lists of the firewall permit together, used for the {@code any} service only. */
        private ServiceSet.Bounds services = ServiceSet.Bounds.ALL;

        private void narrow(ServiceSet.Bounds list) {
            services = new ServiceSet.Bounds(services.low().intersect(list.low()), services.high().intersect(list.high()));
        }
    }

    private record Kept(PathAnswer.Rule rule, RuleDetails.Detail detail) {
    }

    private static Judged judge(PathAnswer.Device device, SourceTypes types, RuleDetails details, boolean onePort) {
        Judged out = new Judged();
        out.device = device;
        boolean checkPoint = letters(device.vendor()).contains("checkpoint");
        boolean cisco = letters(device.vendor()).contains("cisco");
        FirewallVerdict worst = null;
        for (PathAnswer.RuleList list : device.ruleLists()) {
            if (cisco && !onThisPath(list.name(), device)) {
                out.ignoredLists++;
                continue;
            }
            if (list.rules().isEmpty()) continue;
            List<Kept> kept = new ArrayList<>();
            for (PathAnswer.Rule rule : list.rules()) {
                boolean users = forUsers(rule, checkPoint, device.name(), types);
                RuleDetails.Detail detail = users ? null : details.of(device, rule).orElse(null);
                if (users || detail != null && detail.forUsers()) {
                    out.excluded.add(rule.uid() == null || rule.uid().isBlank() ? list.name() + "#" + rule.number() : rule.uid());
                } else {
                    kept.add(new Kept(rule, detail));
                }
            }
            // A list of user rules only says nothing about a server: it is unknown, not a permit and not a block.
            FirewallVerdict verdict = kept.isEmpty() ? FirewallVerdict.UNKNOWN
                    : list(list.name(), kept, checkPoint, onePort, device, types, out);
            if (kept.isEmpty()) out.narrow(ServiceSet.Bounds.unknown(device.name() + "|" + list.name()));
            if (kept.isEmpty() && out.unknownReason == null) out.unknownReason = UnknownReason.NO_RULES;
            if (worst == null || verdict.compareTo(worst) < 0) worst = verdict;
        }
        if (worst == null) {
            worst = FirewallVerdict.UNKNOWN;
            out.unknownReason = UnknownReason.NO_RULES;
            out.narrow(ServiceSet.Bounds.unknown(device.name()));
        }
        out.verdict = worst;
        if (worst != FirewallVerdict.UNKNOWN) out.unknownReason = null;
        return out;
    }

    private static FirewallVerdict list(String listName, List<Kept> rules, boolean checkPoint, boolean onePort,
            PathAnswer.Device device, SourceTypes types, Judged out) {
        UnknownReason unread = null;
        boolean permits = false;
        boolean permitsAllPorts = false;
        boolean partlyBlocked = false;
        boolean onlyExcept = false;
        boolean notEvaluated = false;
        // Traffic no rule above has taken yet, and what of it the list permits; each with what is certain and what may be.
        ServiceSet leftLow = ServiceSet.ALL;
        ServiceSet leftHigh = ServiceSet.ALL;
        ServiceSet permitLow = ServiceSet.NONE;
        ServiceSet permitHigh = ServiceSet.NONE;
        int position = 0;
        for (Kept kept : rules) {
            PathAnswer.Rule rule = kept.rule();
            String action = rule.action() == null ? "" : rule.action().strip().toLowerCase(Locale.ROOT);
            boolean everyService = isAll(rule.services()) && !rule.serviceNegated();
            boolean unlimited = isAll(rule.applications()) && isAll(rule.urlCategories());
            // Does the rule take all of the traffic asked about? For one port, the engine matched that port already.
            boolean takesAll = unlimited && (onePort || everyService);
            Note note;
            if (PERMIT.contains(action)) {
                permits = true;
                if (takesAll && !onePort) permitsAllPorts = true;
                note = takesAll && !onePort ? Note.PERMITS_ALL : Note.PERMITS;
                if (kept.detail() != null && kept.detail().unreadable() != null) {
                    unread = kept.detail().unreadable() == RuleDetails.Unreadable.RULE_NOT_READ
                            ? UnknownReason.RULE_NOT_READ : UnknownReason.OBJECT_NOT_READ;
                }
            } else if (DENY.contains(action)) {
                note = takesAll ? Note.BLOCKS_REMAINING : Note.BLOCKS_SERVICES;
                if (!takesAll) {
                    partlyBlocked = true;
                    onlyExcept |= rule.serviceNegated();
                }
            } else {
                notEvaluated = true;
                note = Note.ACTION_NOT_EVALUATED;
            }
            ServiceSet.Bounds takes = ServiceSet.of(rule, kept.detail(), device.name() + "|" + listName + "|" + position++);
            if (!DENY.contains(action)) {
                if (PERMIT.contains(action)) permitLow = permitLow.union(leftLow.intersect(takes.low()));
                permitHigh = permitHigh.union(leftHigh.intersect(takes.high()));
            }
            // A rule limited to some applications takes only part of its services; the rest goes on to the rules below.
            if (unlimited) {
                leftLow = leftLow.minus(takes.high());
                if (PERMIT.contains(action) || DENY.contains(action)) leftHigh = leftHigh.minus(takes.low());
            }
            out.reached.add(new Reached(rule, listName, note, checkPoint && notVerified(rule, device.name(), types),
                    kept.detail()));
            // Nothing below a rule that takes all remaining traffic is reached.
            if (note != Note.ACTION_NOT_EVALUATED && takesAll) break;
        }
        out.narrow(new ServiceSet.Bounds(permitLow, permitHigh));
        if (notEvaluated) {
            out.unknownReason = UnknownReason.ACTION_NOT_EVALUATED;
            return FirewallVerdict.UNKNOWN;
        }
        if (!permits) return FirewallVerdict.BLOCKS;
        if (unread != null) {
            out.unknownReason = unread;
            return FirewallVerdict.UNKNOWN;
        }
        if (!permitsAllPorts || onlyExcept) return FirewallVerdict.PERMITS_SPECIFIC;
        return partlyBlocked ? FirewallVerdict.PERMITS_ALL_EXCEPT : FirewallVerdict.PERMITS_ALL;
    }

    /** A Cisco list name carries its interface; a list of another interface is not on this path. */
    private static boolean onThisPath(String listName, PathAnswer.Device device) {
        String name = listName == null ? "" : listName.strip().toLowerCase(Locale.ROOT);
        List<String> interfaces = OUTGOING.matcher(name).find()
                ? device.next().stream().flatMap(n -> n.outgoingInterfaces().stream()).toList()
                : device.incomingInterfaces();
        String bare = name.replace("_in", "").replace("_out", "");
        return interfaces.stream().map(i -> i.strip().toLowerCase(Locale.ROOT)).filter(i -> !i.isEmpty())
                .anyMatch(i -> Pattern.compile("(?<![a-z0-9])" + Pattern.quote(i) + "(?![a-z0-9])").matcher(bare).find());
    }

    private static boolean forUsers(PathAnswer.Rule rule, boolean checkPoint, String firewall, SourceTypes types) {
        if (!isAll(rule.users())) return true;
        return checkPoint && Stream.concat(rule.sources().stream(), rule.destinations().stream())
                .anyMatch(v -> types.typeOf(firewall, v).filter(SourceTypes.ACCESS_ROLE::equals).isPresent());
    }

    private static boolean notVerified(PathAnswer.Rule rule, String firewall, SourceTypes types) {
        return Stream.concat(rule.sources().stream(), rule.destinations().stream())
                .filter(v -> !ALL_WORDS.contains(v.toLowerCase(Locale.ROOT)) && !ADDRESS.matcher(v).matches())
                .anyMatch(v -> types.typeOf(firewall, v).isEmpty());
    }

    private static RuleRow row(PathAnswer.Device device, Role role, Reached reached, SourceTypes types) {
        PathAnswer.Rule rule = reached.rule;
        RuleDetails.Detail detail = reached.detail;
        // The number inside a path answer can be older than the rule's current one.
        String number = detail == null || detail.ruleNumber() == null ? rule.number() : detail.ruleNumber();
        return new RuleRow(device.name(), device.vendor(), role, number, rule.name(), rule.uid(),
                values(device.name(), rule.sources(), types),
                rule.sourceNegated() || detail != null && detail.sourceNegated(),
                values(device.name(), rule.destinations(), types),
                rule.destinationNegated() || detail != null && detail.destinationNegated(),
                values(device.name(), rule.services(), types),
                rule.serviceNegated() || detail != null && detail.serviceNegated(),
                values(device.name(), rule.applications(), types), rule.action(), reached.list, reached.note, reached.unverified,
                detail);
    }

    private static List<Value> values(String firewall, List<String> names, SourceTypes types) {
        return names.stream().map(n -> new Value(n, types.typeOf(firewall, n).orElse(null))).toList();
    }
}
