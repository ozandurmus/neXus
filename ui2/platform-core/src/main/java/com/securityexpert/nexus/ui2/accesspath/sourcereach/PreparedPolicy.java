package com.securityexpert.nexus.ui2.accesspath.sourcereach;

import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Consumer;
import java.util.stream.Collectors;

import com.securityexpert.nexus.ui2.accesspath.rulequery.Intervals;
import com.securityexpert.nexus.ui2.accesspath.rulequery.PortSet;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.PolicyObjects.Addresses;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.PolicyObjects.Services;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.PortVerdict;
import com.securityexpert.nexus.ui2.accesspath.sourcereach.SourceReachResult.RuleRef;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.PolicyObject;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Rule;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot.Section;

/**
 * One policy with its rules read once, and its first match over whole sets: the source, destination and port box asked for
 * is cut by one rule after the other until nothing is left, so a /8 costs what one address costs.
 *
 * <p>A box a rule certainly matches is decided by it. A box it only could match is followed both ways: it stays with what is
 * left and remembers that rule, and whatever decides it below stands only if the rule would have said the same. A possible
 * permit over a permit passes, a possible drop over a drop (a rule or the implicit deny) is dropped, and everything else is
 * UNKNOWN with the possible rule and its reason. The verdict of a possible inline layer or unknown action is never known.
 * Check Point ordered layers must all pass, an inline layer decides what its parent rule matched, and what no rule of a
 * Check Point layer matched takes that layer's read setting (UNKNOWN when it was not read).</p>
 */
final class PreparedPolicy {

    static final String WORK_LIMIT = "work limit";
    static final String TIME = "time or content constraint";
    static final String ZONE_REQUIRED = "ZONE_REQUIRED";
    static final String INSTALL_ON_UNPROVEN = "INSTALL_ON_UNPROVEN";
    static final String PAN_TARGET_UNPROVEN = "PAN_TARGET_UNPROVEN";
    static final String SNAPSHOT_INCOMPLETE = "SNAPSHOT_INCOMPLETE";
    static final String UNSUPPORTED_VENDOR = "UNSUPPORTED_VENDOR";
    static final String ASA_INTERFACE_UNKNOWN = "ASA_INTERFACE_UNKNOWN";
    static final String FGT_INTRAZONE_UNKNOWN = "FGT_INTRAZONE_UNKNOWN";
    static final String PAN_DEFAULT_RULE_OVERRIDE = "PAN_DEFAULT_RULE_OVERRIDE";
    static final String LAYERS_UNPROVEN = "multiple ordered layers not evaluated";
    static final String INLINE_UNSUPPORTED = "inline layer evaluation unsupported";

    static final String END_NOT_READ = "implicit cleanup action not collected";

    private static final Set<String> PERMIT = Set.of("Accept", "allow", "permit", "accept");
    private static final Set<String> DENY = Set.of("Drop", "Reject", "deny", "drop", "reset-client", "reset-server",
            "reset-both");
    private static final Set<String> INERT = Set.of("tag", "layer-name", "last-modified", "last-modifier", "log-setting");
    private static final Set<String> PAN_TARGET = Set.of("target/negate", "target-selectors", "target-vsys", "target-tags",
            "target-unrecognized");
    private static final Intervals EMPTY = Intervals.none(Intervals.ADDRESS_MAX);
    private static final Intervals FULL = Intervals.all(Intervals.ADDRESS_MAX);
    private static final int MAX_DEPTH = 32;

    enum Action {
        PERMIT, DROP, APPLY, OTHER
    }

    /** Source and destination addresses a rule takes together. */
    record Box(Intervals source, Intervals destination) {
    }

    /**
     * @param certain  what the rule matches for sure, with {@code certainPorts}
     * @param possible what it could match, with {@code possiblePorts}
     * @param reason   why the part that is possible but not certain might not apply; said when it leaves a piece UNKNOWN
     * @param source   the source addresses of the rule's source cell alone, without its other conditions
     * @param userOnly the rule has a user or identity condition beside its source cell
     * @param unbounded what it could match without the member-read cluster bounds; empty where it rests on none
     * @param passedOver what is said of a part the rule is passed over for only by such a bound; else {@code null}
     */
    record Match(Rule rule, RuleRef ref, Action action, List<Box> certain, List<Box> possible, PortSet certainPorts,
            PortSet possiblePorts, String reason, Addresses destination, Services services, Addresses source,
            boolean userOnly, List<Box> unbounded, String passedOver) {

        /** Whether the source address alone does not decide the rule for this source: a user is needed too. */
        boolean needsUser(Intervals asked) {
            return userOnly || source.problems().contains(PolicyObjects.USER) && !source.lower().covers(asked);
        }
    }

    /** One protocol; ICMP and the other IP protocols have no ports and stand as one value each. */
    enum Protocol {
        TCP, UDP, ICMP, OTHER;

        private static final Intervals ONE = Intervals.of(0, 0, 0);
        private static final Intervals NONE = Intervals.none(0);

        Intervals of(PortSet set) {
            return switch (this) {
                case TCP -> set.tcp();
                case UDP -> set.udp();
                case ICMP -> set.icmp() ? ONE : NONE;
                case OTHER -> set.other() ? ONE : NONE;
            };
        }

        PortSet set(Intervals ports) {
            return switch (this) {
                case TCP -> new PortSet(ports, PortSet.NONE.udp(), false, false);
                case UDP -> new PortSet(PortSet.NONE.tcp(), ports, false, false);
                case ICMP -> PortSet.ICMP;
                case OTHER -> PortSet.OTHER_PROTOCOL;
            };
        }
    }

    record Piece(Intervals source, Intervals destination, Protocol protocol, Intervals ports) {
    }

    /** {@code passed}: the rules passed over for this piece by a member-read cluster bound. */
    record Decided(Piece piece, PortVerdict verdict, RuleRef rule, String reason, Set<String> passed) {
        Decided(Piece piece, PortVerdict verdict, RuleRef rule, String reason) {
            this(piece, verdict, rule, reason, Set.of());
        }
    }

    /** Passed-over rules said on one result; further ones are counted. */
    private static final int PASSED_NAMED = 3;

    /**
     * A part no rule has decided yet, with the rules above that might apply to all of it: the first one of each verdict, in
     * rule order, so at most three, however many rules there are.
     */
    private record Open(Piece piece, List<Match> pending, Set<String> passed) {
        Open(Piece piece, List<Match> pending) {
            this(piece, pending, Set.of());
        }

        boolean has(PortVerdict verdict) {
            return pending.stream().anyMatch(m -> verdict(m.action()) == verdict);
        }

        Open with(Match match) {
            List<Match> more = new ArrayList<>(pending);
            more.add(match);
            return new Open(piece, more, passed);
        }

        Open passing(String rule) {
            if (passed.contains(rule)) return this;
            Set<String> more = new LinkedHashSet<>(passed);
            more.add(rule);
            return new Open(piece, pending, more);
        }
    }

    /** What a Check Point layer does with what none of its rules matched. */
    record End(PortVerdict verdict, String reason) {
    }

    /** One layer's rules; {@code end} is null for the vendors whose end is not a layer setting. */
    record Layer(List<Match> matches, End end) {
    }

    /** What a rule does with what it matches; what a layer or an unknown action does is not known from the rule. */
    private static PortVerdict verdict(Action action) {
        return switch (action) {
            case PERMIT -> PortVerdict.PASSES;
            case DROP -> PortVerdict.DROPPED;
            case APPLY, OTHER -> PortVerdict.UNKNOWN;
        };
    }

    static final class WorkLimit extends RuntimeException {
        WorkLimit() {
            super(WORK_LIMIT, null, false, false);
        }
    }

    static final class Budget {
        private int left;

        Budget(int limit) {
            this.left = limit;
        }

        private void spend() {
            if (--left < 0) throw new WorkLimit();
        }
    }

    final String id;
    final String name;
    final PolicyObjects objects;
    /** The ordered layers; every vendor but Check Point has one. */
    final List<Layer> layers = new ArrayList<>();
    /** The name of each ordered layer, in the order of {@link #layers}; blank where the policy names none. */
    final List<String> layerNames = new ArrayList<>();
    /** Check Point inline layers by the id of their parent rule. */
    final Map<String, Layer> inline = new HashMap<>();
    /** Collected Palo Alto default overrides, after every rule. */
    private final List<Match> defaults = new ArrayList<>();
    /** Why nothing of this policy can be decided, or {@code null}. */
    private String problem;
    /** Why traffic no rule matched is UNKNOWN, or {@code null}: it has no matching rule. */
    private String unmatched;

    private final PolicySnapshot snapshot;
    private final SourceReachInput.Policy policy;
    private final Instant asOf;
    private final Map<String, Intervals> zones = new LinkedHashMap<>();
    private Intervals ambiguous = EMPTY;
    private Intervals zoned = EMPTY;

    PreparedPolicy(SourceReachInput.Policy policy, Instant asOf) {
        this.policy = policy;
        this.snapshot = policy.snapshot().withPageSplitsMerged();
        this.asOf = asOf;
        this.id = snapshot.metadata().id();
        this.name = snapshot.metadata().name();
        this.objects = new PolicyObjects(snapshot, policy.memberBounds());
        zones();
        read();
    }

    private String vendor() {
        return snapshot.metadata().vendor();
    }

    private void zones() {
        for (var zone : policy.zones().entrySet()) {
            Intervals set = Intervals.union(Intervals.ADDRESS_MAX,
                    zone.getValue().stream().map(n -> Intervals.network(n).orElse(EMPTY)).toList());
            ambiguous = ambiguous.union(zoned.intersect(set));
            zoned = zoned.union(set);
            zones.put(zone.getKey(), set);
        }
    }

    private void read() {
        String vendor = vendor();
        if (!Set.of("CP", "PAN", "ASA", "FGT").contains(vendor)) {
            problem = UNSUPPORTED_VENDOR;
            return;
        }
        if (!snapshot.ruleComplete()) problem = SNAPSHOT_INCOMPLETE;
        // Which access lists a packet meets depends on its interfaces, which are no part of this answer.
        else if (vendor.equals("ASA")) problem = ASA_INTERFACE_UNKNOWN;
        List<Section> sections = snapshot.sections().stream()
                .filter(s -> !PolicySnapshot.outsideSecurityEvaluation(snapshot.metadata(), s)).toList();
        if (vendor.equals("CP")) checkPoint(sections);
        else layers.add(new Layer(matches(sections.stream().flatMap(s -> s.rules().stream().map(r -> Map.entry(s, r))).toList()), null));
        if (vendor.equals("PAN")) panDefaults();
        if (vendor.equals("FGT")) fortiGateEnd();
    }

    /** Ordered layers are told apart by their label; inside one the rule numbers must rise, else the order is unproven. */
    private void checkPoint(List<Section> sections) {
        List<List<Map.Entry<Section, Rule>>> ordered = new ArrayList<>();
        Map<String, List<Map.Entry<Section, Rule>>> children = new LinkedHashMap<>();
        Map<String, Integer> lastNumber = new HashMap<>();
        String label = null;
        for (Section section : sections) {
            if (!"CP access layer".equals(section.source())) {
                if (problem == null) problem = LAYERS_UNPROVEN;
            }
            if (section.rules().isEmpty()) continue;
            String parent = section.parentRuleId();
            List<String> labels = section.rules().stream()
                    .map(r -> String.join("\n", r.extras().getOrDefault("layer-name", List.of()))).distinct().toList();
            boolean labelled = labels.size() == 1 && !labels.get(0).isBlank();
            List<Map.Entry<Section, Rule>> layer;
            if (parent == null) {
                if (ordered.isEmpty() || labelled && !labels.get(0).equals(label)) {
                    ordered.add(new ArrayList<>());
                    lastNumber.remove(null);
                } else if (!labelled && problem == null) {
                    problem = LAYERS_UNPROVEN;
                }
                label = labelled ? labels.get(0) : null;
                layer = ordered.get(ordered.size() - 1);
            } else {
                layer = children.computeIfAbsent(parent, k -> new ArrayList<>());
            }
            if (labels.size() > 1 && problem == null) problem = LAYERS_UNPROVEN;
            for (Rule rule : section.rules()) {
                if (rule.number() <= lastNumber.getOrDefault(parent, 0) && problem == null) problem = LAYERS_UNPROVEN;
                lastNumber.put(parent, rule.number());
                layer.add(Map.entry(section, rule));
            }
        }
        for (var layer : ordered) {
            layers.add(new Layer(matches(layer), end(sections(layer))));
            layerNames.add(layer.isEmpty() ? ""
                    : String.join(" ", layer.get(0).getValue().extras().getOrDefault("layer-name", List.of())));
        }
        children.forEach((parent, layer) -> inline.put(parent,
                new Layer(matches(layer), end(sections(layer)))));
        // A layer without any rule holds no rule to group it by, and its end still decides.
        for (List<Section> empty : snapshot.emptyLayers()) {
            Layer layer = new Layer(List.of(), end(empty));
            if (empty.get(0).parentRuleId() == null) {
                layers.add(layer);
                layerNames.add("");
            } else inline.putIfAbsent(empty.get(0).parentRuleId(), layer);
        }
        if (layers.isEmpty() && problem == null) problem = LAYERS_UNPROVEN;
    }

    /** The sections of a layer, told apart by reference: a section's equality compares every rule it holds. */
    private static List<Section> sections(List<Map.Entry<Section, Rule>> layer) {
        Set<Section> out = Collections.newSetFromMap(new IdentityHashMap<>());
        List<Section> inOrder = new ArrayList<>();
        for (Map.Entry<Section, Rule> entry : layer) if (out.add(entry.getKey())) inOrder.add(entry.getKey());
        return inOrder;
    }

    /** The layer's read setting; without one the rest is UNKNOWN, never an assumed drop. */
    private End end(List<Section> layer) {
        String action = snapshot.layerEndAction(layer);
        if (action == null) return new End(PortVerdict.UNKNOWN, END_NOT_READ);
        return new End(action.equals(PolicySnapshot.LAYER_END_ACCEPT) ? PortVerdict.PASSES : PortVerdict.DROPPED,
                SourceReachResult.endOfLayer(PolicySnapshot.layerName(layer)));
    }

    private List<Match> matches(List<Map.Entry<Section, Rule>> rules) {
        List<Match> out = new ArrayList<>();
        for (var entry : rules) {
            Match match = match(entry.getKey(), entry.getValue());
            if (match != null) out.add(match);
        }
        return out;
    }

    private static RuleRef ref(Section section, Rule rule) {
        return new RuleRef(rule.id(), String.valueOf(rule.number()), rule.name(), section.name());
    }

    /** {@code null}: the rule takes no part (disabled, not on this firewall, or proven expired). */
    private Match match(Section section, Rule rule) {
        if (Boolean.FALSE.equals(rule.enabled())) return null;
        RulePlacement.Placement placement = policy.placement().of(snapshot, rule);
        if (placement == RulePlacement.Placement.SKIP || expired(rule)) return null;
        String vendor = vendor();
        List<String> hard = new ArrayList<>();
        if (placement == RulePlacement.Placement.UNKNOWN) {
            hard.add(vendor.equals("CP") ? INSTALL_ON_UNPROVEN : PAN_TARGET_UNPROVEN);
        }
        Action action = PERMIT.contains(rule.action()) ? Action.PERMIT : DENY.contains(rule.action()) ? Action.DROP
                : vendor.equals("CP") && "Apply Layer".equals(rule.action()) ? Action.APPLY : Action.OTHER;
        if (action == Action.OTHER) hard.add("non-terminal or unknown action");
        if (rule.enabled() == null) hard.add("enabled state is unknown");
        constraints(rule, action, hard);
        Addresses source = objects.addresses(rule.source());
        Addresses destination = objects.addresses(rule.destination());
        Services services = objects.services(rule.service(), rule.application());
        application(rule, hard);

        boolean placed = vendor.equals("PAN") || vendor.equals("FGT");
        List<String> from = rule.extras().getOrDefault("from", List.of());
        List<String> to = rule.extras().getOrDefault("to", List.of());
        if (placed && (from.isEmpty() || to.isEmpty())) hard.add("zone evidence not collected");
        String type = String.join(",", rule.extras().getOrDefault("rule-type", List.of("universal")));
        if (!Set.of("universal", "intrazone", "interzone").contains(type)) hard.add("zone rule type constraint");

        List<Box> certain = new ArrayList<>();
        List<Box> possible = new ArrayList<>();
        // Zones that were not collected, or a rule type not known, may hold anything: the possible part must not be narrower.
        boolean anywhere = !placed || hard.contains("zone rule type constraint");
        List<String> fromZones = anywhere || from.isEmpty() ? List.of("any") : from;
        List<String> toZones = anywhere || to.isEmpty() ? List.of("any") : to;
        boxes(source, destination, fromZones, toZones, type, certain, possible);
        if (!hard.isEmpty()) certain = new ArrayList<>();
        List<Box> unbounded = new ArrayList<>();
        String passedOver = null;
        LocalDate membersRead = PolicyObjects.older(source.membersRead(), destination.membersRead());
        if (membersRead != null) {
            boxes(objects.unbounded().addresses(rule.source()), objects.unbounded().addresses(rule.destination()), fromZones,
                    toZones, type, new ArrayList<>(), unbounded);
            passedOver = "rule " + rule.number() + " passed over: the cluster's own addresses, read from its members on "
                    + membersRead;
        }
        List<String> why = new ArrayList<>(hard);
        why.addAll(source.problems());
        why.addAll(destination.problems());
        why.addAll(services.problems());
        return new Match(rule, ref(section, rule), action, certain, possible, services.lower(), services.upper(),
                why.isEmpty() ? ZONE_REQUIRED : why.get(0), destination, services, source, userCondition(rule), unbounded,
                passedOver);
    }

    /** A condition on who the user is; a URL category is none. */
    private boolean userCondition(Rule rule) {
        String vendor = vendor();
        List<String> user = rule.extras().get("source-user");
        return user != null && !user.equals(List.of("any"))
                || vendor.equals("ASA") && (rule.extras().containsKey("user") || rule.extras().containsKey("security-group"))
                || vendor.equals("FGT") && rule.extras().containsKey("user");
    }

    /** Everything a packet must also meet: with such a condition the rule never matches for sure. */
    private void constraints(Rule rule, Action action, List<String> hard) {
        String vendor = vendor();
        for (var entry : rule.extras().entrySet()) {
            String key = entry.getKey();
            List<String> values = entry.getValue();
            if (Set.of("time", "schedule", "vpn", "content").contains(key)) {
                for (String reference : values) {
                    PolicyObject object = snapshot.objects().get(reference);
                    if (object == null || !object.status().equals("RESOLVED") || !object.type().equals("any")) hard.add(TIME);
                }
            } else if (key.equals("source-user") || key.equals("category")) {
                if (!values.equals(List.of("any"))) hard.add(PolicyObjects.USER);
            } else if (vendor.equals("ASA") && (key.equals("user") || key.equals("security-group"))
                    || vendor.equals("FGT") && key.equals("user")) {
                hard.add(PolicyObjects.USER);
            } else if (!(INERT.contains(key) || Set.of("from", "to", "rule-type").contains(key)
                    || key.startsWith("track-") || key.startsWith("profile-setting/")
                    || vendor.equals("CP") && key.equals("install-on")
                    || vendor.equals("CP") && key.equals("inline-layer") && action == Action.APPLY
                    || vendor.equals("PAN") && PAN_TARGET.contains(key)
                    || vendor.equals("ASA") && (key.equals("asa-direction") || key.equals("asa-acl"))
                    || vendor.equals("FGT") && (key.equals("source-translation-type") || key.equals("translated-source")))) {
                hard.add("unsupported rule constraint");
            }
        }
        if (vendor.equals("CP") && !rule.extras().containsKey("time")) hard.add("time evidence not collected");
    }

    /** Palo Alto names applications in their own column; an empty one elsewhere means no limit. */
    private void application(Rule rule, List<String> hard) {
        var cell = rule.application();
        if (cell.refs().isEmpty() && !cell.negated()) {
            if (vendor().equals("PAN")) hard.add(PolicyObjects.APPLICATION);
            return;
        }
        boolean any = !cell.negated() && cell.refs().stream().anyMatch(reference -> {
            PolicyObject object = snapshot.objects().get(reference);
            return object != null && object.type().equals("any") && object.status().equals("RESOLVED");
        });
        if (!any) hard.add(PolicyObjects.APPLICATION);
    }

    /** As {@code PolicyScheduleExpiry}: only a rule whose every schedule is proven past its end cannot match. */
    private boolean expired(Rule rule) {
        if (asOf == null) return false;
        List<String> references = new ArrayList<>(rule.extras().getOrDefault("time", List.of()));
        references.addAll(rule.extras().getOrDefault("schedule", List.of()));
        return !references.isEmpty() && references.stream().allMatch(reference -> {
            PolicyObject object = snapshot.objects().get(reference);
            return object != null && "RESOLVED".equals(object.status()) && !"time-group".equals(object.type())
                    && object.schedule() != null && "expired".equals(object.schedule().status(asOf));
        });
    }

    // ------------------------------------------------------------------ zones

    private record Side(Intervals lower, Intervals upper) {
    }

    /** The addresses behind the zones: an address in no known zone, or in two, could be in any of them. */
    private Side side(List<String> names) {
        if (names.contains("any")) return new Side(FULL, FULL);
        Intervals listed = Intervals.union(Intervals.ADDRESS_MAX,
                names.stream().map(n -> zones.getOrDefault(n, EMPTY)).toList());
        return new Side(listed.minus(ambiguous), listed.union(zoned.complement()));
    }

    private void boxes(Addresses source, Addresses destination, List<String> from, List<String> to, String type,
            List<Box> certain, List<Box> possible) {
        List<Side[]> pairs = new ArrayList<>();
        Intervals unzoned = zoned.complement();
        List<String> known = List.copyOf(zones.keySet());
        if (type.equals("intrazone")) {
            for (String zone : from.contains("any") ? known : from) {
                Side side = side(List.of(zone));
                pairs.add(new Side[] {side, side});
            }
            pairs.add(new Side[] {new Side(EMPTY, unzoned), new Side(EMPTY, unzoned)});
        } else if (type.equals("interzone")) {
            for (String first : from.contains("any") ? known : from) {
                for (String second : to.contains("any") ? known : to) {
                    if (!first.equals(second)) pairs.add(new Side[] {side(List.of(first)), side(List.of(second))});
                }
            }
            pairs.add(new Side[] {new Side(EMPTY, unzoned), new Side(EMPTY, FULL)});
            pairs.add(new Side[] {new Side(EMPTY, FULL), new Side(EMPTY, unzoned)});
        } else {
            pairs.add(new Side[] {side(from), side(to)});
        }
        for (Side[] pair : pairs) {
            add(certain, source.lower().intersect(pair[0].lower()), destination.lower().intersect(pair[1].lower()));
            add(possible, source.upper().intersect(pair[0].upper()), destination.upper().intersect(pair[1].upper()));
        }
    }

    private static void add(List<Box> boxes, Intervals source, Intervals destination) {
        if (!source.isEmpty() && !destination.isEmpty()) boxes.add(new Box(source, destination));
    }

    // ------------------------------------------------------------------ what follows the last rule

    /**
     * A collected override of a local firewall's default rule that allows: traffic no rule matched could pass by it, so it
     * is judged as a last rule. Without one there is no matching rule; the vendor default is never assumed.
     */
    private void panDefaults() {
        List<Map.Entry<Section, Rule>> rules = snapshot.sections().stream()
                .filter(s -> PolicySnapshot.PAN_LOCAL_DEFAULT.equals(s.name()))
                .flatMap(s -> s.rules().stream().map(r -> Map.entry(s, r))).toList();
        if (rules.stream().noneMatch(e -> PERMIT.contains(e.getValue().action()))) return;
        for (var entry : rules) {
            Rule rule = entry.getValue();
            List<Box> certain = new ArrayList<>();
            List<Box> possible = new ArrayList<>();
            boxes(Addresses.exact(FULL), Addresses.exact(FULL), List.of("any"), List.of("any"),
                    String.join(",", rule.extras().getOrDefault("rule-type", List.of("universal"))), certain, possible);
            defaults.add(new Match(rule, ref(entry.getKey(), rule), PERMIT.contains(rule.action()) ? Action.PERMIT : Action.DROP,
                    certain, possible, PortSet.ALL, PortSet.ALL, PAN_DEFAULT_RULE_OVERRIDE, Addresses.exact(FULL),
                    Services.exact(PortSet.ALL), Addresses.exact(FULL), false, List.of(), null));
        }
    }

    /** Only the single implicit deny proves a drop; a zone's intrazone allow is not evaluated (A0-FG-10). */
    private void fortiGateEnd() {
        List<Section> implicit = snapshot.sections().stream().filter(s -> "FGT implicit".equals(s.source())).toList();
        boolean denyOnly = implicit.size() == 1 && implicit.get(0).rules().size() == 1
                && "deny".equals(implicit.get(0).rules().get(0).action());
        if (!denyOnly) unmatched = FGT_INTRAZONE_UNKNOWN;
    }

    // ------------------------------------------------------------------ first match

    /**
     * What this policy decides for every source, destination and port asked; each of them ends up in exactly one result.
     *
     * @param byLayer where given, takes what each ordered layer says on its own of what reached it, one list per layer
     */
    List<Decided> decide(Intervals source, Intervals destination, PortSet ports, Budget budget, List<List<Decided>> byLayer) {
        List<Decided> out = new ArrayList<>();
        List<Decided> passing = new ArrayList<>();
        for (Protocol protocol : Protocol.values()) {
            Intervals asked = protocol.of(ports);
            if (!asked.isEmpty()) {
                passing.add(new Decided(new Piece(source, destination, protocol, asked), PortVerdict.PASSES, null, null));
            }
        }
        if (problem != null) {
            return passing.stream().map(d -> new Decided(d.piece(), PortVerdict.UNKNOWN, null, problem)).toList();
        }
        // Every ordered layer must pass; a drop anywhere is a drop, else the first UNKNOWN stays.
        for (Layer layer : layers) {
            List<Decided> next = new ArrayList<>();
            List<Decided> own = new ArrayList<>();
            if (byLayer != null) byLayer.add(own);
            for (Decided before : passing) {
                List<Decided> here = new ArrayList<>();
                layer(layer, new Open(before.piece(), List.of()), here, 0, budget);
                own.addAll(here);
                for (Decided found : here) {
                    Decided d = passed(found, before.passed());
                    if (d.verdict() == PortVerdict.DROPPED) out.add(d);
                    else if (before.verdict() == PortVerdict.UNKNOWN) {
                        next.add(new Decided(d.piece(), before.verdict(), before.rule(), before.reason(), d.passed()));
                    } else if (d.verdict() == PortVerdict.PASSES && d.rule() == null && before.rule() != null) {
                        // A later layer that accepts the rest keeps the rule that permitted in an earlier one.
                        next.add(new Decided(d.piece(), d.verdict(), before.rule(), before.reason(), d.passed()));
                    } else if (d.verdict() == PortVerdict.PASSES && d.reason() == null && before.rule() != null) {
                        // What an earlier layer said of a rule that might apply stays on the answer.
                        next.add(new Decided(d.piece(), d.verdict(), d.rule(), before.reason(), d.passed()));
                    } else next.add(d);
                }
            }
            passing = next;
        }
        out.addAll(passing);
        return out.stream().map(PreparedPolicy::said).toList();
    }

    private static Decided passed(Decided d, Set<String> earlier) {
        if (earlier.isEmpty()) return d;
        Set<String> all = new LinkedHashSet<>(earlier);
        all.addAll(d.passed());
        return new Decided(d.piece(), d.verdict(), d.rule(), d.reason(), all);
    }

    /** A decided result names the rules a member-read bound passed over; an UNKNOWN one keeps its reason alone. */
    private static Decided said(Decided d) {
        if (d.passed().isEmpty() || d.verdict() == PortVerdict.UNKNOWN) return d;
        String note = d.passed().stream().limit(PASSED_NAMED).collect(Collectors.joining("; "));
        if (d.passed().size() > PASSED_NAMED) note += "; +" + (d.passed().size() - PASSED_NAMED) + " more rules passed over";
        return new Decided(d.piece(), d.verdict(), d.rule(), d.reason() == null ? note : d.reason() + "; " + note);
    }

    private void layer(Layer layer, Open asked, List<Decided> out, int depth, Budget budget) {
        List<Open> left = new ArrayList<>(List.of(asked));
        List<Match> all = layer.matches();
        if (depth == 0 && !defaults.isEmpty()) {
            all = new ArrayList<>(layer.matches());
            all.addAll(defaults);
        }
        for (Match match : all) {
            if (left.isEmpty()) break;
            for (Box box : match.certain()) {
                List<Open> rest = new ArrayList<>();
                for (Open open : left) {
                    take(open, box, match.certainPorts(), rest, budget, hit -> decided(match, hit, out, depth, budget));
                }
                left = rest;
            }
            PortVerdict own = verdict(match.action());
            for (Box box : match.possible()) {
                List<Open> next = new ArrayList<>();
                for (Open open : left) {
                    // A second rule with the same verdict changes nothing, so the piece is not cut for it.
                    if (open.has(own)) {
                        budget.spend();
                        next.add(open);
                    } else {
                        take(open, box, match.possiblePorts(), next, budget, hit -> next.add(hit.with(match)));
                    }
                }
                left = next;
            }
            if (match.passedOver() != null) left.replaceAll(open -> passedOver(open, match));
        }
        for (Open open : left) {
            if (layer.end() != null) settle(open, layer.end().verdict(), null, layer.end().reason(), out);
            else if (unmatched == null) settle(open, PortVerdict.DROPPED, null, SourceReachResult.NO_MATCHING_RULE, out);
            else settle(open, PortVerdict.UNKNOWN, null, unmatched, out);
        }
    }

    /** Notes on a piece the rule cannot touch, which it could without its member-read bound. */
    private static Open passedOver(Open open, Match match) {
        Piece piece = open.piece();
        boolean could = match.unbounded().stream().anyMatch(box -> touches(piece, box, match.possiblePorts()));
        boolean can = match.possible().stream().anyMatch(box -> touches(piece, box, match.possiblePorts()));
        return could && !can ? open.passing(match.passedOver()) : open;
    }

    private static boolean touches(Piece piece, Box box, PortSet ports) {
        return piece.source().intersects(box.source()) && piece.destination().intersects(box.destination())
                && piece.ports().intersects(piece.protocol().of(ports));
    }

    private void decided(Match match, Open hit, List<Decided> out, int depth, Budget budget) {
        switch (match.action()) {
            case PERMIT, DROP -> settle(hit, verdict(match.action()), match.ref(), null, out);
            case APPLY -> {
                Layer child = inline.get(Objects.requireNonNull(match.rule().id()));
                if (child == null || depth >= MAX_DEPTH) {
                    settle(hit, PortVerdict.UNKNOWN, match.ref(), INLINE_UNSUPPORTED, out);
                } else {
                    // The rules above that might apply stand above every rule of the inline layer too.
                    layer(child, hit, out, depth + 1, budget);
                }
            }
            case OTHER -> settle(hit, PortVerdict.UNKNOWN, match.ref(), match.reason(), out);
        }
    }

    /**
     * What the rules below say of a piece, held against the rules above that might apply to it: it stands when each of them
     * would say the same, and then names the first; else the piece is UNKNOWN by the first that would not.
     */
    private static void settle(Open open, PortVerdict verdict, RuleRef rule, String reason, List<Decided> out) {
        for (Match earlier : open.pending()) {
            if (verdict == PortVerdict.UNKNOWN || verdict(earlier.action()) != verdict) {
                out.add(new Decided(open.piece(), PortVerdict.UNKNOWN, earlier.ref(), earlier.reason(), open.passed()));
                return;
            }
        }
        if (!open.pending().isEmpty()) {
            String note = "earlier rule " + open.pending().get(0).ref().number() + " might apply too";
            reason = reason == null ? note : reason + "; " + note;
        }
        out.add(new Decided(open.piece(), verdict, rule, reason, open.passed()));
    }

    /** Hands the part of the piece the box takes to {@code hit} and adds the rest to {@code rest}. */
    private static void take(Open open, Box box, PortSet ports, List<Open> rest, Budget budget, Consumer<Open> hit) {
        budget.spend();
        Piece piece = open.piece();
        Intervals source = piece.source().intersect(box.source());
        Intervals destination = piece.destination().intersect(box.destination());
        Intervals taken = piece.ports().intersect(piece.protocol().of(ports));
        if (source.isEmpty() || destination.isEmpty() || taken.isEmpty()) {
            rest.add(open);
            return;
        }
        keep(rest, open, piece.source().minus(box.source()), piece.destination(), piece.ports());
        keep(rest, open, source, piece.destination().minus(box.destination()), piece.ports());
        keep(rest, open, source, destination, piece.ports().minus(taken));
        hit.accept(new Open(new Piece(source, destination, piece.protocol(), taken), open.pending(), open.passed()));
    }

    private static void keep(List<Open> out, Open of, Intervals source, Intervals destination, Intervals ports) {
        if (!source.isEmpty() && !destination.isEmpty() && !ports.isEmpty()) {
            out.add(new Open(new Piece(source, destination, of.piece().protocol(), ports), of.pending(), of.passed()));
        }
    }
}
