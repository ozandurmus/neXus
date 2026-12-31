package com.securityexpert.nexus.ui2.service.change;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import com.securityexpert.nexus.ui2.platform.policyedit.Containment;
import com.securityexpert.nexus.ui2.platform.policyedit.ResolvedObject;
import com.securityexpert.nexus.ui2.policy.CpObjectInventory;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.policy.RuleComparison;

/**
 * The stored data of a Check Point plan as the input of {@link Containment}. The old rule is read from the stored policy. An
 * existing object of a new rule is read from what is stored for it, never from the value it was looked up by: the object
 * list and, when the policy uses it, the policy; both readings have to be inside. A new object is read from the value it
 * would be created with.
 *
 * <p>An existing service that was chosen although it has a protocol handler counts as its port, in a new rule only and only
 * when nothing else that is stored for it says more; what the handler lets through beyond the port is a warning of the plan.
 * When the old rule holds the same service, it is inside by itself (Product Owner 2026-12-30).</p>
 */
final class EditContainment {

    /** Nesting beyond this is not read. */
    private static final int DEPTH = 32;
    /** What the stored lists keep of a service; anything else is not understood as a port with a handler. */
    private static final Set<String> HANDLER_FIELDS = Set.of("port", "protocol", "source-port");

    private static final Containment.Conditions NO_CONDITION =
            new Containment.Conditions(List.of(), List.of(), List.of(), List.of(), "Accept", List.of());

    private final PolicySnapshot snapshot;
    private final EditObjectIndex objects;
    private final Map<String, ResolvedObject> read = new HashMap<>();

    EditContainment(PolicySnapshot snapshot, EditObjectIndex objects) {
        this.snapshot = snapshot;
        this.objects = objects;
    }

    Containment.Rule old(PolicySnapshot.Rule rule, RuleComparison.Content content) {
        return new Containment.Rule(stored(rule.source()), stored(rule.destination()), stored(rule.service()),
                conditions(rule, content));
    }

    /** A rule that already stands in the policy; a cell with the anchor's own objects is the anchor's cell. */
    Containment.Rule standing(PolicySnapshot.Rule rule, PolicySnapshot.Rule anchor) {
        var content = com.securityexpert.nexus.ui2.policy.StoredRuleContent.of(snapshot, rule).orElseThrow();
        return new Containment.Rule(taken(rule.source(), anchor.source()), taken(rule.destination(), anchor.destination()),
                taken(rule.service(), anchor.service()), conditions(rule, content));
    }

    /**
     * A new rule: its three columns, and the anchor's action, track and install-on, as it would be written. It gets no VPN,
     * content or time condition.
     */
    Containment.Rule planned(List<List<EditPlan.Entry>> columns, RuleComparison.Content anchor,
            PolicySnapshot.Cell oldService) {
        List<EditPlan.Entry> services = columns.get(2).stream()
                .filter(entry -> entry.handler() == null || !holds(oldService, entry.uid())).toList();
        return new Containment.Rule(column(columns.get(0)), column(columns.get(1)),
                services.isEmpty() ? Containment.Cell.unchanged() : column(services),
                new Containment.Conditions(List.of(), List.of(), List.of(), restrictions(anchor.appliesTo()),
                        anchor.action(), anchor.log()));
    }

    /**
     * Whether one cell is inside another, asked of {@link Containment} alone: every other part of the two rules is the same.
     * A cell with the very same objects is inside, whatever they hold.
     */
    Containment.Verdict inside(Containment.Part part, PolicySnapshot.Cell now, PolicySnapshot.Cell wide) {
        var any = Containment.Cell.of(List.of(ResolvedObject.ANY));
        var same = Containment.Cell.unchanged();
        var old = stored(wide);
        var asked = taken(now, wide);
        return Containment.within(new Containment.Rule(part == Containment.Part.SOURCE ? old : any,
                part == Containment.Part.DESTINATION ? old : any, part == Containment.Part.SERVICE ? old : any, NO_CONDITION))
                .prove(new Containment.Rule(part == Containment.Part.SOURCE ? asked : same,
                        part == Containment.Part.DESTINATION ? asked : same, part == Containment.Part.SERVICE ? asked : same,
                        NO_CONDITION));
    }

    /** Whether one connection can match both rules, by their three cells; conditions are not looked at. */
    Containment.Overlap overlap(PolicySnapshot.Rule one, PolicySnapshot.Rule other) {
        return Containment.overlap(cells(one), cells(other));
    }

    private Containment.Rule cells(PolicySnapshot.Rule rule) {
        return new Containment.Rule(stored(rule.source()), stored(rule.destination()), stored(rule.service()), NO_CONDITION);
    }

    static EditPlan.Proof answer(Containment.Verdict verdict) {
        String cell = verdict.part() == null ? null : verdict.part().name().toLowerCase(Locale.ROOT);
        return new EditPlan.Proof(verdict.state().name(), cell, verdict.reason(), verdict.state().name());
    }

    static EditPlan.Total total(List<EditPlan.RulePlan> rules) {
        int inside = 0, wider = 0, cannotTell = 0;
        for (EditPlan.RulePlan rule : rules) {
            switch (Containment.State.valueOf(rule.notWider().state())) {
                case INSIDE -> inside++;
                case WIDER -> wider++;
                case CANNOT_TELL -> cannotTell++;
            }
        }
        var state = wider > 0 ? Containment.State.WIDER
                : cannotTell > 0 || inside == 0 ? Containment.State.CANNOT_TELL : Containment.State.INSIDE;
        return new EditPlan.Total(state.name(), inside, wider, cannotTell);
    }

    // ---- cells ----

    private Containment.Cell stored(PolicySnapshot.Cell cell) {
        return new Containment.Cell(false, cell.negated(),
                cell.refs().stream().map(reference -> object(reference, new HashSet<>())).toList());
    }

    private Containment.Cell taken(PolicySnapshot.Cell cell, PolicySnapshot.Cell anchor) {
        return cell.negated() == anchor.negated() && new HashSet<>(cell.refs()).equals(new HashSet<>(anchor.refs()))
                ? Containment.Cell.unchanged()
                : stored(cell);
    }

    /** Whether the cell names this object, itself or in a group. */
    private boolean holds(PolicySnapshot.Cell cell, String uid) {
        if (cell.negated()) return false;
        String wanted = PolicySnapshot.ref(snapshot.metadata().id(), "object", uid);
        var pending = new ArrayList<>(cell.refs());
        Set<String> seen = new HashSet<>();
        while (!pending.isEmpty()) {
            String reference = pending.remove(pending.size() - 1);
            if (!seen.add(reference)) continue;
            if (reference.equals(wanted)) return true;
            var object = snapshot.objects().get(reference);
            if (object != null && "RESOLVED".equals(object.status()) && "service-group".equals(object.type())) {
                pending.addAll(object.members());
            }
        }
        return false;
    }

    private Containment.Cell column(List<EditPlan.Entry> entries) {
        if (entries.stream().anyMatch(entry -> entry.state() == EditPlan.EntryState.SAME)) {
            return Containment.Cell.unchanged();
        }
        List<ResolvedObject> out = new ArrayList<>();
        for (EditPlan.Entry entry : entries) {
            switch (entry.state()) {
                case NEW -> out.add(created(entry));
                case FOUND -> {
                    var item = objects.stored(entry.uid());
                    out.add(item == null ? ResolvedObject.UNKNOWN : listed(item, entry.handler() != null));
                    String reference = PolicySnapshot.ref(snapshot.metadata().id(), "object", entry.uid());
                    if (snapshot.objects().containsKey(reference)) out.add(object(reference, new HashSet<>()));
                }
                case SAME, CANNOT_TELL -> out.add(ResolvedObject.UNKNOWN);
            }
        }
        return Containment.Cell.of(out);
    }

    // ---- objects ----

    private static ResolvedObject created(EditPlan.Entry entry) {
        for (EditObjectIndex.Kind kind : EditObjectIndex.Kind.values()) {
            if (kind.type.equals(entry.type())) return valued(new EditObjectIndex.Key(kind, entry.value()));
        }
        return ResolvedObject.UNKNOWN;
    }

    /** {@code withHandler}: the plan chose this service with its protocol handler. */
    private static ResolvedObject listed(CpObjectInventory.Item item, boolean withHandler) {
        if ("CpmiAnyObject".equals(item.type())) return ResolvedObject.ANY;
        Map<String, String> values = EditObjectIndex.values(item.values());
        for (EditObjectIndex.Kind kind : EditObjectIndex.Kind.values()) {
            if (!kind.type.equals(item.type())) continue;
            // A source port narrows the service and a protocol handler may open more than its port.
            if (kind.service() && (values.containsKey("source-port") || values.containsKey("protocol"))
                    && !(withHandler && HANDLER_FIELDS.containsAll(values.keySet())
                            && EditObjectIndex.handler(item) != null)) break;
            var key = EditObjectIndex.key(kind, values);
            return key == null ? ResolvedObject.UNKNOWN : valued(key);
        }
        return ResolvedObject.UNKNOWN;
    }

    private static ResolvedObject valued(EditObjectIndex.Key key) {
        String value = key.value();
        return switch (key.kind()) {
            case HOST -> ResolvedObject.host(value);
            case NETWORK -> ResolvedObject.network(value);
            case RANGE -> {
                int dash = value.indexOf('-');
                yield dash < 0 ? ResolvedObject.UNKNOWN
                        : ResolvedObject.range(value.substring(0, dash), value.substring(dash + 1));
            }
            case TCP -> ResolvedObject.tcp(value);
            case UDP -> ResolvedObject.udp(value);
        };
    }

    /** An object of the stored policy; a group is opened to its members. {@code open} holds the groups around it. */
    private ResolvedObject object(String reference, Set<String> open) {
        ResolvedObject known = read.get(reference);
        if (known != null) return known;
        var object = snapshot.objects().get(reference);
        if (object == null) return ResolvedObject.UNKNOWN;
        ResolvedObject out = ResolvedObject.UNKNOWN;
        if ("any".equals(object.type())) {
            out = ResolvedObject.ANY;
        } else if ("RESOLVED".equals(object.status())) {
            if ("group".equals(object.type()) || "service-group".equals(object.type())) {
                if (open.size() < DEPTH && open.add(reference)) {
                    out = new ResolvedObject.Group(object.members().stream().map(member -> object(member, open)).toList());
                    open.remove(reference);
                }
            } else if (!EditObjectIndex.values(object.values()).containsKey("exp")) {
                var key = EditObjectIndex.snapshotKey(object);
                if (key != null) out = valued(key);
            }
        }
        read.put(reference, out);
        return out;
    }

    // ---- the other fields ----

    private Containment.Conditions conditions(PolicySnapshot.Rule rule, RuleComparison.Content content) {
        return new Containment.Conditions(column(rule, "vpn"), column(rule, "content"), column(rule, "time"),
                restrictions(content.appliesTo()), content.action(), content.log());
    }

    /** The objects of a condition column without the Any object. */
    private List<String> column(PolicySnapshot.Rule rule, String column) {
        return rule.extras().getOrDefault(column, List.of()).stream().filter(reference -> {
            var object = snapshot.objects().get(reference);
            return object == null || !"any".equals(object.type());
        }).toList();
    }

    /** Install-on names without the two that restrict nothing. */
    private static List<String> restrictions(List<String> installOn) {
        return installOn.stream().filter(name -> !"Any".equals(name) && !"Policy Targets".equals(name)).toList();
    }
}
