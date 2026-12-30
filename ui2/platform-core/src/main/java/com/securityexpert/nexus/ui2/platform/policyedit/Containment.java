package com.securityexpert.nexus.ui2.platform.policyedit;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Objects;
import java.util.Set;

import com.securityexpert.nexus.ui2.accesspath.rulequery.Intervals;
import com.securityexpert.nexus.ui2.accesspath.rulequery.PortSet;

/**
 * The proof that a new rule is not wider than the old one (PO_DECISION_RECORD_2026_12_27_POLICY_EDITING_ENGINE section 2),
 * for one old rule and any number of planned rules. Pure: no database, no network. It compares resolved values only, so it
 * holds for stored objects and for objects read from a manager now alike.
 *
 * <p>{@code INSIDE} is said only when every value on both sides was read. An unknown object gives {@code CANNOT_TELL}; only
 * an old cell that is Any holds whatever stands on the other side. {@code WIDER} is said only when the new side certainly
 * holds something outside the old one: the old side was read whole, or the new side holds an address a negated old cell
 * names. No reason carries a value or a name, so it may be shown in a masked view.</p>
 *
 * <p>A negated source or destination of the old rule holds every address its objects do not name (Product Owner
 * 2026-12-30): a new cell is inside when it holds none of them. A negated cell of the new rule, a negated service and a
 * negated Any stay {@code CANNOT_TELL}.</p>
 */
public final class Containment {

    public enum State {
        INSIDE, WIDER, CANNOT_TELL
    }

    /** OTHER: VPN, content, time, install-on, action or track; the reason names which. */
    public enum Part {
        SOURCE, DESTINATION, SERVICE, OTHER
    }

    /** {@code part} is null for INSIDE. {@code reason} is one plain English sentence. */
    public record Verdict(State state, Part part, String reason) {
    }

    /** A source, destination or service cell. {@code same}: the old rule's own cell, taken over unchanged. */
    public record Cell(boolean same, boolean negated, List<ResolvedObject> objects) {
        public Cell {
            objects = List.copyOf(objects);
        }

        public static Cell of(List<ResolvedObject> objects) {
            return new Cell(false, false, objects);
        }

        public static Cell unchanged() {
            return new Cell(true, false, List.of());
        }
    }

    /**
     * The other fields. VPN, content, time and install-on list what restricts the rule, as identifiers that are equal for the
     * same object on both sides: empty is unrestricted (Any, Policy Targets), null is not known. {@code track} is the track
     * type and its settings.
     */
    public record Conditions(List<String> vpn, List<String> content, List<String> time, List<String> installOn,
            String action, List<String> track) {
    }

    public record Rule(Cell source, Cell destination, Cell service, Conditions conditions) {
    }

    private static final Verdict INSIDE = new Verdict(State.INSIDE, null, "Every part of the new rule is inside the old rule.");

    /** What one cell certainly holds; {@code unread} when it could hold more than that. */
    private record Held(boolean any, boolean unread, Intervals addresses, PortSet ports) {
    }

    private record Old(boolean negated, Held held) {
    }

    private final Old source;
    private final Old destination;
    private final Old service;
    private final Conditions conditions;

    private Containment(Rule old) {
        this.source = old(old.source(), false);
        this.destination = old(old.destination(), false);
        this.service = old(old.service(), true);
        this.conditions = old.conditions();
    }

    /** The old rule, read once for every planned rule. Its cells are never {@link Cell#unchanged()}. */
    public static Containment within(Rule old) {
        return new Containment(Objects.requireNonNull(old, "old"));
    }

    /** WIDER before CANNOT_TELL; of several, the first of source, destination, service, other. */
    public Verdict prove(Rule planned) {
        List<Verdict> found = new ArrayList<>();
        found.add(cell(planned.source(), source, Part.SOURCE));
        found.add(cell(planned.destination(), destination, Part.DESTINATION));
        found.add(cell(planned.service(), service, Part.SERVICE));
        other(planned.conditions(), found);
        Verdict open = INSIDE;
        for (Verdict verdict : found) {
            if (verdict.state() == State.WIDER) return verdict;
            if (verdict.state() == State.CANNOT_TELL && open == INSIDE) open = verdict;
        }
        return open;
    }

    /** Whether one connection can match both of two rules. */
    public enum Overlap {
        NONE, SOME, CANNOT_TELL
    }

    /**
     * By source, destination and service only; the other fields are not looked at. {@code NONE} is said only when one cell
     * certainly has nothing in common, {@code SOME} only when all three certainly do.
     */
    public static Overlap overlap(Rule one, Rule other) {
        List<Overlap> cells = List.of(meet(old(one.source(), false), old(other.source(), false)),
                meet(old(one.destination(), false), old(other.destination(), false)),
                meet(old(one.service(), true), old(other.service(), true)));
        return cells.contains(Overlap.NONE) ? Overlap.NONE
                : cells.contains(Overlap.CANNOT_TELL) ? Overlap.CANNOT_TELL : Overlap.SOME;
    }

    private static Overlap meet(Old one, Old other) {
        if (one.negated()) return other.negated() ? Overlap.CANNOT_TELL : meet(other, one);
        Held a = one.held(), b = other.held();
        if (other.negated()) {
            // The other cell holds everything but b.
            if (b.any()) return Overlap.CANNOT_TELL;
            boolean allExcluded = !a.any() && b.addresses().covers(a.addresses()) && b.ports().covers(a.ports());
            if (allExcluded) return a.unread() ? Overlap.CANNOT_TELL : Overlap.NONE;
            return b.unread() || b.addresses().isFull() || b.ports().isFull() ? Overlap.CANNOT_TELL : Overlap.SOME;
        }
        boolean shared = a.any() && (b.any() || known(b)) || b.any() && known(a)
                || a.addresses().intersects(b.addresses()) || !a.ports().intersect(b.ports()).equals(PortSet.NONE);
        return shared ? Overlap.SOME : a.unread() || b.unread() ? Overlap.CANNOT_TELL : Overlap.NONE;
    }

    /** Whether a cell certainly holds an address or a service. */
    private static boolean known(Held held) {
        return !held.addresses().isEmpty() || !held.ports().equals(PortSet.NONE);
    }

    // ---- the three cells ----

    private static Old old(Cell cell, boolean services) {
        if (cell.same()) throw new IllegalArgumentException("the old rule has its own cells");
        return new Old(cell.negated(), held(cell.objects(), services));
    }

    private static Verdict cell(Cell planned, Old old, Part part) {
        if (planned.same() || !old.negated() && old.held().any()) return INSIDE;
        String name = part.name().toLowerCase(java.util.Locale.ROOT);
        if (planned.negated()) return cannotTell(part, "The new rule's " + name + " is negated, so it cannot be compared.");
        boolean services = part == Part.SERVICE;
        if (old.negated() && (services || old.held().any())) {
            return cannotTell(part, "The old rule's " + name + " is negated, so it cannot be compared.");
        }
        Held now = held(planned.objects(), services);
        Held before = old.held();
        if (old.negated()) return outside(now, before, part, name);
        if (!before.unread()) {
            if (now.any()) {
                return wider(part, "The new rule's " + name + " is Any and the old rule's " + name + " is not.");
            }
            boolean outside = services ? !before.ports().covers(now.ports()) : !before.addresses().covers(now.addresses());
            if (outside) {
                return wider(part, services
                        ? "The new rule's service opens ports that the old rule's service does not."
                        : "The new rule's " + name + " holds addresses that the old rule's " + name + " does not.");
            }
        }
        if (before.unread()) {
            return cannotTell(part, "The old rule's " + name + " holds an object whose content cannot be read.");
        }
        if (now.unread()) {
            return cannotTell(part, "The new rule's " + name + " holds an object whose content cannot be read.");
        }
        return INSIDE;
    }

    /** The new cell against the addresses a negated old cell excludes: inside when it holds none of them. */
    private static Verdict outside(Held now, Held excluded, Part part, String name) {
        if (now.addresses().intersects(excluded.addresses()) || now.any() && !excluded.addresses().isEmpty()) {
            return wider(part, "The new rule's " + name + " holds addresses that the old rule's " + name + " excludes.");
        }
        if (excluded.unread()) {
            return cannotTell(part, "The old rule's " + name + " excludes an object whose content cannot be read.");
        }
        if (now.unread()) {
            return cannotTell(part, "The new rule's " + name + " holds an object whose content cannot be read.");
        }
        return INSIDE;
    }

    /** Groups opened to their members, each group once; a cell without any object is not read. */
    private static Held held(List<ResolvedObject> objects, boolean services) {
        List<Intervals> addresses = new ArrayList<>();
        PortSet ports = PortSet.NONE;
        boolean any = false;
        boolean unread = objects.isEmpty();
        var pending = new ArrayList<>(objects);
        Set<ResolvedObject> opened = Collections.newSetFromMap(new IdentityHashMap<>());
        while (!pending.isEmpty()) {
            switch (pending.remove(pending.size() - 1)) {
                case ResolvedObject.Any ignored -> any = true;
                case ResolvedObject.Addresses set -> {
                    if (services) unread = true;
                    else addresses.add(set.ipv4());
                }
                case ResolvedObject.Services set -> {
                    if (services) ports = ports.union(set.ports());
                    else unread = true;
                }
                case ResolvedObject.Group group -> {
                    if (group.members().isEmpty()) unread = true;
                    if (opened.add(group)) pending.addAll(group.members());
                }
                case ResolvedObject.Unknown ignored -> unread = true;
            }
        }
        return new Held(any, unread, Intervals.union(Intervals.ADDRESS_MAX, addresses), ports);
    }

    // ---- the other fields ----

    private void other(Conditions planned, List<Verdict> found) {
        restriction(conditions.vpn(), planned.vpn(), "VPN condition", found);
        restriction(conditions.content(), planned.content(), "content condition", found);
        restriction(conditions.time(), planned.time(), "time condition", found);
        restriction(conditions.installOn(), planned.installOn(), "install-on", found);
        String before = conditions.action(), now = planned.action();
        if (before == null || now == null) {
            found.add(cannotTell(Part.OTHER, "The action of one of the rules is not known."));
        } else if (!before.equals(now) && !blocks(now)) {
            found.add(blocks(before) && "accept".equalsIgnoreCase(now)
                    ? wider(Part.OTHER, "The action of the new rule accepts traffic and the old rule's action blocks it.")
                    : cannotTell(Part.OTHER, "The action of the new rule is not the old rule's own."));
        }
        if (conditions.track() == null || !conditions.track().equals(planned.track())) {
            found.add(cannotTell(Part.OTHER, "The track of the new rule is not the old rule's own."));
        }
    }

    /** The entries of such a field are alternatives, so fewer of them is narrower. */
    private static void restriction(List<String> before, List<String> now, String field, List<Verdict> found) {
        if (before != null && before.isEmpty()) return;
        if (before == null || now == null) {
            found.add(cannotTell(Part.OTHER, "The " + field + " of one of the rules is not known."));
        } else if (now.isEmpty()) {
            found.add(wider(Part.OTHER, "The new rule has no " + field + " and the old rule has one."));
        } else if (!new HashSet<>(before).containsAll(now)) {
            found.add(cannotTell(Part.OTHER, "The " + field + " of the new rule is not inside the old rule's."));
        }
    }

    private static boolean blocks(String action) {
        return "drop".equalsIgnoreCase(action) || "reject".equalsIgnoreCase(action);
    }

    private static Verdict wider(Part part, String reason) {
        return new Verdict(State.WIDER, part, reason);
    }

    private static Verdict cannotTell(Part part, String reason) {
        return new Verdict(State.CANNOT_TELL, part, reason);
    }
}
