package com.securityexpert.nexus.ui2.accesspath;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A set of services by protocol and port, so that services are compared by their definitions and never by their names. A
 * point is {@code protocol * 65536 + port} (for a protocol without ports the whole protocol block, for ICMP the type).
 *
 * <p>A service whose definition is not known has no point. It is carried as a <em>name token</em>: "something of this rule
 * passes, what is not known". A token overlaps the set of everything and nothing else, so it can prove that one firewall lets
 * something through and can never prove that two firewalls let the same thing through.</p>
 */
record ServiceSet(List<Range> ranges, boolean everyToken, Set<String> tokens) {

    record Range(int from, int to) {
    }

    /** The bounds of one rule or firewall: what it certainly takes and what it may take. */
    record Bounds(ServiceSet low, ServiceSet high) {
        static final Bounds ALL = new Bounds(ServiceSet.ALL, ServiceSet.ALL);
        static final Bounds NONE = new Bounds(ServiceSet.NONE, ServiceSet.NONE);

        static Bounds unknown(String token) {
            return new Bounds(ServiceSet.token(token), ServiceSet.ALL);
        }
    }

    private static final int BLOCK = 65536;
    private static final int LAST = 256 * BLOCK - 1;
    static final ServiceSet ALL = new ServiceSet(List.of(new Range(0, LAST)), true, Set.of());
    static final ServiceSet NONE = new ServiceSet(List.of(), false, Set.of());
    private static final int DESCRIBED = 40;
    private static final Pattern VALUE = Pattern.compile("(tcp|udp|[0-9]{1,3}) ([0-9]{1,5})(?:-([0-9]{1,5}))?");
    private static final Pattern PROTOCOL = Pattern.compile("ip ([0-9]{1,3})");

    static ServiceSet token(String name) {
        return new ServiceSet(List.of(), false, Set.of(name));
    }

    static ServiceSet of(int from, int to) {
        return new ServiceSet(List.of(new Range(from, to)), false, Set.of());
    }

    boolean isEmpty() {
        return ranges.isEmpty() && !everyToken && tokens.isEmpty();
    }

    boolean hasTokens() {
        return !everyToken && !tokens.isEmpty();
    }

    ServiceSet union(ServiceSet other) {
        Set<String> names = new HashSet<>(tokens);
        names.addAll(other.tokens);
        boolean every = everyToken || other.everyToken;
        List<Range> all = new ArrayList<>(ranges);
        all.addAll(other.ranges);
        return new ServiceSet(merged(all), every, every ? Set.of() : Set.copyOf(names));
    }

    ServiceSet intersect(ServiceSet other) {
        List<Range> out = new ArrayList<>();
        for (Range a : ranges) {
            for (Range b : other.ranges) {
                int from = Math.max(a.from(), b.from());
                int to = Math.min(a.to(), b.to());
                if (from <= to) out.add(new Range(from, to));
            }
        }
        Set<String> names;
        if (everyToken) {
            names = other.tokens;
        } else if (other.everyToken) {
            names = tokens;
        } else {
            names = new HashSet<>(tokens);
            names.retainAll(other.tokens);
        }
        return new ServiceSet(merged(out), everyToken && other.everyToken, Set.copyOf(names));
    }

    /** Removing any defined service takes the certainty of the tokens with it: their service may be the removed one. */
    ServiceSet minus(ServiceSet other) {
        if (other.ranges.isEmpty()) return this;
        List<Range> out = new ArrayList<>(ranges);
        for (Range cut : other.ranges) {
            List<Range> next = new ArrayList<>();
            for (Range r : out) {
                if (cut.to() < r.from() || cut.from() > r.to()) {
                    next.add(r);
                    continue;
                }
                if (cut.from() > r.from()) next.add(new Range(r.from(), cut.from() - 1));
                if (cut.to() < r.to()) next.add(new Range(cut.to() + 1, r.to()));
            }
            out = next;
        }
        return new ServiceSet(merged(out), false, Set.of());
    }

    private static List<Range> merged(List<Range> ranges) {
        List<Range> sorted = new ArrayList<>(ranges);
        sorted.sort(Comparator.comparingInt(Range::from).thenComparingInt(Range::to));
        List<Range> out = new ArrayList<>();
        for (Range r : sorted) {
            Range last = out.isEmpty() ? null : out.get(out.size() - 1);
            if (last != null && r.from() <= last.to() + 1) {
                out.set(out.size() - 1, new Range(last.from(), Math.max(last.to(), r.to())));
            } else {
                out.add(r);
            }
        }
        return List.copyOf(out);
    }

    // ------------------------------------------------------------------ definitions

    /** The definition of one service value as a path engine writes it; {@code null}: it defines nothing that can be compared. */
    static ServiceSet parse(String value) {
        if (value == null) return null;
        String text = value.strip().toLowerCase(java.util.Locale.ROOT);
        Matcher whole = PROTOCOL.matcher(text);
        if (whole.matches()) {
            int protocol = Integer.parseInt(whole.group(1));
            return protocol > 255 ? null : of(protocol * BLOCK, protocol * BLOCK + BLOCK - 1);
        }
        Matcher m = VALUE.matcher(text);
        if (!m.matches()) return null;
        int protocol = switch (m.group(1)) {
            case "tcp" -> 6;
            case "udp" -> 17;
            default -> Integer.parseInt(m.group(1));
        };
        if (protocol > 255) return null;
        // Only TCP, UDP, SCTP and ICMP have a second number that splits them; any other protocol is taken whole.
        if (protocol != 6 && protocol != 17 && protocol != 132 && protocol != 1 && protocol != 58) {
            return of(protocol * BLOCK, protocol * BLOCK + BLOCK - 1);
        }
        int from = Integer.parseInt(m.group(2));
        int to = m.group(3) == null ? from : Integer.parseInt(m.group(3));
        return from > to || to >= BLOCK ? null : of(protocol * BLOCK + from, protocol * BLOCK + to);
    }

    /** One port of TCP or UDP from a request's {@code tcp:443} form. */
    static ServiceSet ofRequest(String service) {
        return parse(service.replace(':', ' '));
    }

    /**
     * The bounds of the services one rule names. {@code token} stands for what of it could not be resolved. A negated list
     * takes everything outside it.
     */
    static Bounds of(PathAnswer.Rule rule, RuleDetails.Detail detail, String token) {
        boolean negated = rule.serviceNegated() || detail != null && detail.serviceNegated();
        Bounds named;
        if (AccessPathEvaluator.isAll(rule.services())) {
            named = Bounds.ALL;
        } else if (detail == null || detail.services().members().isEmpty()) {
            named = Bounds.unknown(token);
        } else {
            ServiceSet known = NONE;
            boolean unresolved = detail.services().total() > detail.services().members().size();
            for (RuleDetails.Member member : detail.services().members()) {
                if (!member.member().isEmpty() && AccessPathEvaluator.isAll(List.of(member.member()))) {
                    known = ALL;
                    continue;
                }
                ServiceSet one = parse(member.value());
                if (one == null) unresolved = true;
                else known = known.union(one);
            }
            named = unresolved ? new Bounds(known.union(token(token)), ALL) : new Bounds(known, known);
        }
        return negated ? new Bounds(ALL.minus(named.high()), ALL.minus(named.low())) : named;
    }

    // ------------------------------------------------------------------ words

    /** The defined services as words: {@code any}, {@code tcp 443}, {@code udp 500}, {@code ip 50}, or "any except" the rest. */
    List<String> describe() {
        if (ranges.equals(ALL.ranges)) return List.of("any");
        long size = ranges.stream().mapToLong(r -> (long) r.to() - r.from() + 1).sum();
        if (size > (LAST + 1L) / 2) {
            List<String> except = ALL.minus(this).words();
            return List.of("any except " + String.join(", ", except));
        }
        return words();
    }

    private List<String> words() {
        List<String> out = new ArrayList<>();
        for (Range r : ranges) {
            int first = r.from() / BLOCK;
            int last = r.to() / BLOCK;
            boolean fromStart = r.from() % BLOCK == 0;
            boolean toEnd = r.to() % BLOCK == BLOCK - 1;
            if (first != last && fromStart && toEnd) {
                out.add("ip " + first + "-" + last);
                continue;
            }
            for (int protocol = first; protocol <= last; protocol++) {
                int from = protocol == first ? r.from() % BLOCK : 0;
                int to = protocol == last ? r.to() % BLOCK : BLOCK - 1;
                String name = protocol == 6 ? "tcp" : protocol == 17 ? "udp" : "ip " + protocol;
                if (from == 0 && to == BLOCK - 1) out.add(name);
                else out.add(name + " " + from + (to == from ? "" : "-" + to));
            }
        }
        if (out.size() <= DESCRIBED) return out;
        List<String> capped = new ArrayList<>(out.subList(0, DESCRIBED));
        capped.add("+" + (out.size() - DESCRIBED) + " more");
        return capped;
    }
}
