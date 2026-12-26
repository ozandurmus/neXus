package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.Function;

import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer.Key;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer.Namespace;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyNameSealer.Sealed;
import com.securityexpert.nexus.ui2.persistence.topology.TopologyRow;
import com.securityexpert.nexus.ui2.worker.inventory.aci.AciJoin;
import com.securityexpert.nexus.ui2.worker.inventory.aci.AciObjects;
import com.securityexpert.nexus.ui2.worker.inventory.aci.AciObjects.ContractRef;
import com.securityexpert.nexus.ui2.worker.inventory.aci.AciOpaque;
import com.securityexpert.nexus.ui2.worker.inventory.aci.AciValue;

/**
 * The parsed objects of one complete APIC read as V439 rows (contract section 6.2). A {@code dn} or a name enters a row only
 * through the {@link TopologyNameSealer}: a keyed hash for joins and, where the contract names a kind, a pseudonym label.
 * Addresses are kept as addresses. A value the parser does not know is {@code UNKNOWN} (or null), never a default.
 *
 * <p>Where a column cannot be empty (the {@code dn} of an object, the prefix of a subnet or route) and the answer does not give
 * it, the whole read is {@link Unreadable}: a class is never stored in part.</p>
 */
final class ApicTopologyRows {

    /** A required value of an object is unknown. Carries no answer text. */
    static final class Unreadable extends RuntimeException {
        Unreadable() { super("APIC_OBJECT_UNREADABLE", null, false, false); }
    }

    private final TopologyNameSealer sealer;

    ApicTopologyRows(TopologyNameSealer sealer) {
        this.sealer = sealer;
    }

    /** The rows of one object of one read. */
    List<TopologyRow> of(Object object) {
        List<TopologyRow> rows = new ArrayList<>();
        switch (object) {
            case AciObjects.Vrf vrf -> vrf(vrf, rows);
            case AciObjects.BridgeDomain bd -> bridgeDomain(bd, rows);
            case AciObjects.Epg epg -> epg(epg, rows);
            case AciObjects.L3Out out -> l3Out(out, rows);
            case AciObjects.ExternalEpg external -> externalEpg(external, rows);
            case AciObjects.L3OutInterface port -> l3OutInterface(port, rows);
            case AciObjects.StaticRoute route -> staticRoute(route, rows);
            case AciObjects.Contract contract -> contract(contract, rows);
            case AciObjects.FilterEntry entry -> filterEntry(entry, rows);
            case AciObjects.VrfWide any -> vrfWide(any, rows);
            case AciObjects.ServiceGraph graph -> serviceGraph(graph, rows);
            case AciObjects.DeviceSelection selection -> deviceSelection(selection, rows);
            case AciObjects.RedirectPolicy policy -> redirectPolicy(policy, rows);
            case AciObjects.GraphInstance instance -> graphInstance(instance, rows);
            default -> throw new IllegalArgumentException("not an APIC read object");
        }
        return rows;
    }

    private void vrf(AciObjects.Vrf vrf, List<TopologyRow> rows) {
        String dn = required(vrf.dn());
        rows.add(new TopologyRow.AciObject("VRF", sealer.seal(Namespace.VRF, dn), tenant(dn), null,
                enforcement(vrf.enforcement()), null, null, null, stored(vrf.direction(), ApicTopologyRows::word, "UNKNOWN"),
                null, null));
    }

    private void bridgeDomain(AciObjects.BridgeDomain bd, List<TopologyRow> rows) {
        String dn = required(bd.dn());
        Sealed object = sealer.seal(Namespace.BRIDGE_DOMAIN, dn);
        rows.add(new TopologyRow.AciObject("BD", object, tenant(dn), key(Namespace.VRF, bd.vrf()), null, null, null,
                yesNo(bd.unicastRoute())));
        for (AciObjects.Subnet subnet : bd.subnets()) {
            rows.add(gatewaySubnet("BD", object.key(), subnet.prefix(), flags(subnet.scope())));
        }
    }

    private void epg(AciObjects.Epg epg, List<TopologyRow> rows) {
        String dn = required(epg.dn());
        Sealed object = sealer.seal(Namespace.EPG, dn);
        rows.add(new TopologyRow.AciObject("EPG", object, tenant(dn), key(Namespace.BRIDGE_DOMAIN, epg.bridgeDomain()),
                enforcement(epg.intraEpg()), membership(epg.preferredGroup()), yesNo(epg.attributeBased()), null, null,
                applicationProfile(dn), stored(epg.shutDown(), value -> value ? "yes" : "no", "unknown")));
        for (AciValue<AciOpaque> prefix : epg.subnets()) {
            // The scope of an EPG subnet is not in the parse scope.
            rows.add(gatewaySubnet("EPG", object.key(), prefix, List.of("UNKNOWN")));
        }
        relations(object.key(), epg.provided(), epg.consumed(), rows);
    }

    private void l3Out(AciObjects.L3Out out, List<TopologyRow> rows) {
        String dn = required(out.dn());
        rows.add(new TopologyRow.AciObject("L3OUT", sealer.seal(Namespace.L3OUT, dn), tenant(dn), key(Namespace.VRF, out.vrf()),
                null, null, null, null));
    }

    private void externalEpg(AciObjects.ExternalEpg external, List<TopologyRow> rows) {
        String dn = required(external.dn());
        Sealed object = sealer.seal(Namespace.EXTERNAL_EPG, dn);
        rows.add(new TopologyRow.AciObject("EXTERNAL_EPG", object, tenant(dn), l3OutOf(dn), enforcement(external.intraEpg()),
                membership(external.preferredGroup()), null, null));
        for (AciObjects.ExternalSubnet subnet : external.subnets()) {
            rows.add(new TopologyRow.AciSubnet("EXTERNAL_EPG", object.key(), network(required(subnet.prefix())), null,
                    flags(subnet.scope())));
        }
        relations(object.key(), external.provided(), external.consumed(), rows);
    }

    private void l3OutInterface(AciObjects.L3OutInterface port, List<TopologyRow> rows) {
        Key out = l3OutOf(required(port.dn()));
        // An interface may carry no address of its own (a vPC interface carries them on its members).
        address(out, port.address(), rows);
        port.secondary().forEach(value -> address(out, value, rows));
        for (AciObjects.Member member : port.members()) {
            address(out, member.address(), rows);
            member.secondary().forEach(value -> address(out, value, rows));
        }
    }

    private static void address(Key owner, AciValue<AciOpaque> value, List<TopologyRow> rows) {
        if (value.known()) rows.add(new TopologyRow.Address("ACI_L3OUT_IF", owner, value.value().raw(), null, null));
    }

    private void staticRoute(AciObjects.StaticRoute route, List<TopologyRow> rows) {
        Key out = l3OutOf(required(route.dn()));
        String destination = network(required(route.prefix()));
        for (AciObjects.NextHop hop : route.nextHops()) {
            String kind = hop.kind().known() ? hop.kind().value().name() : "UNKNOWN";
            String address = null;
            if (hop.kind().known() && hop.kind().value() == AciObjects.NextHopKind.IP) {
                if (hop.address().known()) address = hop.address().value().raw();
                else kind = "UNKNOWN";
            }
            rows.add(new TopologyRow.Route(out, null, destination, kind, address, null));
        }
        if (route.nextHops().isEmpty()) {
            rows.add(new TopologyRow.Route(out, null, destination,
                    route.withoutNextHop().known() ? route.withoutNextHop().value().name() : "UNKNOWN", null, null));
        }
    }

    private void contract(AciObjects.Contract contract, List<TopologyRow> rows) {
        String dn = required(contract.dn());
        Sealed sealed = sealer.seal(Namespace.CONTRACT, dn);
        String scope = contract.scope().known() ? word(contract.scope().value()) : "UNKNOWN";
        rows.add(new TopologyRow.Contract(sealed, name(Namespace.CONTRACT_NAME, lastPart(dn), "brc-"), tenant(dn), scope));
        int index = 0;
        for (AciObjects.Subject subject : contract.subjects()) {
            // A subject carries no name in the parse scope: it is known by its position in its contract.
            Key subjectKey = sealer.seal(Namespace.SUBJECT, dn + "#" + index++).key();
            SubjectWords words = new SubjectWords(sealed.key(), subjectKey, yesNo(subject.reverseFilterPorts()),
                    matchType(subject.consumerMatch()), matchType(subject.providerMatch()));
            for (AciObjects.FilterRef filter : subject.filters()) {
                String action = filter.action().known() ? word(filter.action().value()) : "UNKNOWN";
                rows.add(words.filter("BOTH", key(Namespace.FILTER, filter.filter()), action, priority(filter)));
            }
            for (AciValue<AciOpaque> graph : subject.graphs()) {
                rows.add(words.graph("BOTH", key(Namespace.GRAPH, graph)));
            }
            terms(words, "IN", subject.inTerms(), rows);
            terms(words, "OUT", subject.outTerms(), rows);
        }
    }

    /** What every clause row of one subject carries. */
    private record SubjectWords(Key contract, Key subject, String reverse, String consumerMatch, String providerMatch) {
        TopologyRow filter(String direction, Key filter, String action, String priorityOverride) {
            return new TopologyRow.ContractClause(contract, subject, "FILTER", direction, filter, action, reverse, null,
                    priorityOverride, consumerMatch, providerMatch);
        }

        TopologyRow graph(String direction, Key graph) {
            return new TopologyRow.ContractClause(contract, subject, "GRAPH", direction, null, null, reverse, graph, null,
                    consumerMatch, providerMatch);
        }
    }

    private void terms(SubjectWords words, String direction, List<AciObjects.Term> terms, List<TopologyRow> rows) {
        for (AciObjects.Term term : terms) {
            for (AciObjects.FilterRef filter : term.filters()) {
                rows.add(words.filter(direction, key(Namespace.FILTER, filter.filter()),
                        stored(filter.action(), ApicTopologyRows::word, "UNKNOWN"), priority(filter)));
            }
            for (AciValue<AciOpaque> graph : term.graphs()) {
                rows.add(words.graph(direction, key(Namespace.GRAPH, graph)));
            }
        }
    }

    private void filterEntry(AciObjects.FilterEntry entry, List<TopologyRow> rows) {
        String filterDn = AciJoin.parent(required(entry.dn()));
        if (filterDn == null) throw new Unreadable();
        String etherType = entry.etherType().known() ? entry.etherType().value().name().toLowerCase(Locale.ROOT) : "UNKNOWN";
        String protocol = !entry.protocol().known() ? "UNKNOWN"
                : entry.protocol().value().any() ? "unspecified" : Integer.toString(entry.protocol().value().number());
        rows.add(new TopologyRow.FilterEntry(sealer.seal(Namespace.FILTER, filterDn).key(), etherType, protocol,
                port(entry.sourceFrom()), port(entry.sourceTo()), port(entry.destinationFrom()), port(entry.destinationTo()),
                tcpRules(entry.tcpRules()), stored(entry.stateful(), value -> value ? "yes" : "no", "unknown"),
                stored(entry.applyToFragments(), value -> value ? "yes" : "no", "unknown"),
                stored(entry.icmpv4Type(), value -> value, "UNKNOWN"), stored(entry.icmpv6Type(), value -> value, "UNKNOWN"),
                stored(entry.dscp(), value -> value, "UNKNOWN")));
    }

    private void vrfWide(AciObjects.VrfWide any, List<TopologyRow> rows) {
        String dn = required(any.dn());
        String vrfDn = AciJoin.parent(dn);
        if (vrfDn == null) throw new Unreadable();
        // vzAny has no label of its own: it is shown through its VRF.
        Key object = sealer.seal(Namespace.VRF, dn).key();
        String preferred = !any.preferredGroup().known() ? "unknown"
                : any.preferredGroup().value() == AciObjects.PreferredGroup.ENABLED ? "yes" : "no";
        rows.add(new TopologyRow.AciObject("VZANY", new Sealed(object, null), tenant(dn),
                sealer.seal(Namespace.VRF, vrfDn).key(), null, preferred, null, null));
        relations(object, any.provided(), any.consumed(), rows);
    }

    private void serviceGraph(AciObjects.ServiceGraph graph, List<TopologyRow> rows) {
        String dn = required(graph.dn());
        graphNodes(dn, sealer.seal(Namespace.GRAPH, dn), name(Namespace.GRAPH_NAME, lastPart(dn), "AbsGraph-"), dn,
                null, null, graph.nodes(), rows);
    }

    /** The {@code dn} of a rendered graph names its contract and its template in brackets; anything else stays unknown. */
    private void graphInstance(AciObjects.GraphInstance instance, List<TopologyRow> rows) {
        String dn = required(instance.dn());
        String template = bracketed(dn, "-G-[");
        String contract = bracketed(dn, "GraphInst_C-[");
        String graph = template != null ? template : dn;
        graphNodes(dn, sealer.seal(Namespace.GRAPH, graph),
                template == null ? null : name(Namespace.GRAPH_NAME, lastPart(template), "AbsGraph-"), dn,
                contract == null ? null : sealer.seal(Namespace.CONTRACT, contract).key(),
                instance.state().known() ? word(instance.state().value()) : "UNKNOWN", instance.nodes(), rows);
    }

    private void graphNodes(String dn, Sealed graph, Key graphName, String nodeOwner, Key contract, String renderedState,
            List<AciObjects.ServiceNode> nodes, List<TopologyRow> rows) {
        int index = 0;
        for (AciObjects.ServiceNode node : nodes) {
            String function = !node.function().known() ? "UNKNOWN" : switch (node.function().value()) {
                case NONE -> "None";
                case GOTO -> "GoTo";
                case GOTHROUGH -> "GoThrough";
                case L1 -> "L1";
                case L2 -> "L2";
            };
            String routing = !node.routing().known() ? "UNKNOWN"
                    : node.routing().value() == AciObjects.RoutingMode.REDIRECT ? "Redirect" : "unspecified";
            rows.add(new TopologyRow.GraphNode(graph, graphName,
                    sealer.seal(Namespace.GRAPH_NODE, nodeOwner + "#" + index++).key(), null, contract, function, routing,
                    renderedState));
        }
        if (nodes.isEmpty()) {
            rows.add(new TopologyRow.GraphNode(graph, graphName, null, null, contract, null, null, renderedState));
        }
    }

    private void deviceSelection(AciObjects.DeviceSelection selection, List<TopologyRow> rows) {
        String dn = required(selection.dn());
        Key key = sealer.seal(Namespace.DEVICE_SELECTION, dn).key();
        Key contract = selector(Namespace.CONTRACT_NAME, selection.contract());
        Key graph = selector(Namespace.GRAPH_NAME, selection.graph());
        Key node = selector(Namespace.NODE_NAME, selection.node());
        Key device = key(Namespace.LOGICAL_DEVICE, selection.device());
        for (AciObjects.Connector connector : selection.connectors()) {
            String side = "UNKNOWN";
            if (connector.connector().known() && !connector.connector().value().any()) {
                String word = connector.connector().value().name().raw();
                if (word.equals("consumer") || word.equals("provider")) side = word;
            }
            rows.add(new TopologyRow.DeviceSelection(key, contract, graph, node, side,
                    key(Namespace.REDIRECT_POLICY, connector.redirectPolicy()),
                    key(Namespace.BRIDGE_DOMAIN, connector.bridgeDomain()),
                    key(Namespace.EXTERNAL_EPG, connector.externalEpg()), device));
        }
        if (selection.connectors().isEmpty()) {
            rows.add(new TopologyRow.DeviceSelection(key, contract, graph, node, null, null, null, null, device));
        }
    }

    private void redirectPolicy(AciObjects.RedirectPolicy policy, List<TopologyRow> rows) {
        Sealed sealed = sealer.seal(Namespace.REDIRECT_POLICY, required(policy.dn()));
        rows.add(new TopologyRow.RedirectPolicy(sealed,
                policy.hashing().known() ? word(policy.hashing().value()) : "UNKNOWN",
                yesNo(policy.resilientHash()), yesNo(policy.threshold()),
                policy.downAction().known() ? word(policy.downAction().value()) : "UNKNOWN",
                policy.destinationType().known() ? policy.destinationType().value().name() : "UNKNOWN"));
        for (AciObjects.Destination destination : policy.destinations()) {
            if (destination.address().reason() != AciValue.Unknown.UNSPECIFIED) {
                rows.add(new TopologyRow.RedirectDestination(sealed.key(), required(destination.address())));
            }
            if (destination.secondAddress().known()) {
                rows.add(new TopologyRow.RedirectDestination(sealed.key(), destination.secondAddress().value().raw()));
            }
        }
    }

    private void relations(Key group, List<ContractRef> provided, List<ContractRef> consumed, List<TopologyRow> rows) {
        for (ContractRef ref : provided) {
            rows.add(new TopologyRow.ContractRelation(group, "PROVIDES", key(Namespace.CONTRACT, ref.contract()),
                    matchType(ref.match())));
        }
        for (ContractRef ref : consumed) {
            rows.add(new TopologyRow.ContractRelation(group, "CONSUMES", key(Namespace.CONTRACT, ref.contract())));
        }
    }

    /**
     * The word of a contract detail column: null when the answer did not have the property, {@code unknown} for a value
     * that is not a documented word.
     */
    private static <T> String stored(AciValue<T> value, Function<T, String> word, String unknown) {
        if (value.known()) return word.apply(value.value());
        return value.reason() == AciValue.Unknown.MISSING ? null : unknown;
    }

    private static String priority(AciObjects.FilterRef filter) {
        return stored(filter.priorityOverride(), ApicTopologyRows::word, "UNKNOWN");
    }

    private static String matchType(AciValue<AciObjects.MatchType> value) {
        return stored(value, match -> switch (match) {
            case ALL -> "All";
            case ATLEAST_ONE -> "AtleastOne";
            case ATMOST_ONE -> "AtmostOne";
            case NONE -> "None";
        }, "UNKNOWN");
    }

    /** One member that is not documented makes the whole set {@code UNKNOWN}; null when the answer did not have it. */
    private static List<String> tcpRules(AciValue<Set<AciObjects.TcpRule>> value) {
        if (value.known()) return value.value().stream().map(ApicTopologyRows::word).sorted().toList();
        return value.reason() == AciValue.Unknown.MISSING ? null : List.of("UNKNOWN");
    }

    /** The key of the application profile that contains an EPG; null when its {@code dn} shows none. */
    private Key applicationProfile(String dn) {
        String parent = AciJoin.parent(dn);
        return parent != null && lastPart(parent).startsWith("ap-")
                ? sealer.seal(Namespace.APPLICATION_PROFILE, parent).key() : null;
    }

    private static TopologyRow gatewaySubnet(String ownerKind, Key owner, AciValue<AciOpaque> prefix, List<String> flags) {
        String text = required(prefix);
        return new TopologyRow.AciSubnet(ownerKind, owner, network(text), text.substring(0, text.indexOf('/')), flags);
    }

    private static String required(AciValue<AciOpaque> value) {
        if (!value.known()) throw new Unreadable();
        return value.value().raw();
    }

    private Key key(Namespace namespace, AciValue<AciOpaque> value) {
        return value.known() ? sealer.seal(namespace, value.value().raw()).key() : null;
    }

    /** The documented wildcard {@code any} is sealed as that word, so it stays apart from a selector that is unknown. */
    private Key selector(Namespace namespace, AciValue<AciObjects.Selector> value) {
        if (!value.known()) return null;
        return sealer.seal(namespace, value.value().any() ? "any" : value.value().name().raw()).key();
    }

    private Key name(Namespace namespace, String part, String prefix) {
        if (!part.startsWith(prefix) || part.length() == prefix.length()) return null;
        return sealer.seal(namespace, part.substring(prefix.length())).key();
    }

    /** The tenant that contains the object ({@code uni/tn-<name>}), from the model containment of its {@code dn}. */
    private Sealed tenant(String dn) {
        for (String part = dn; part != null; part = AciJoin.parent(part)) {
            if (lastPart(part).startsWith("tn-") && "uni".equals(AciJoin.parent(part))) {
                return sealer.seal(Namespace.TENANT, part);
            }
        }
        return null;
    }

    /** The key of the L3Out that contains the object; null when its {@code dn} shows none. */
    private Key l3OutOf(String dn) {
        for (String part = AciJoin.parent(dn); part != null; part = AciJoin.parent(part)) {
            if (lastPart(part).startsWith("out-")) return sealer.seal(Namespace.L3OUT, part).key();
        }
        return null;
    }

    /** The last part of a {@code dn}; a {@code /} inside brackets does not split. */
    private static String lastPart(String dn) {
        String parent = AciJoin.parent(dn);
        return parent == null ? dn : dn.substring(parent.length() + 1);
    }

    /** The text inside the brackets that follow {@code marker}, brackets inside it kept; null when there is none. */
    private static String bracketed(String dn, String marker) {
        int start = dn.indexOf(marker);
        if (start < 0) return null;
        int from = start + marker.length();
        int depth = 1;
        for (int i = from; i < dn.length(); i++) {
            char c = dn.charAt(i);
            if (c == '[') depth++;
            else if (c == ']' && --depth == 0) return i > from ? dn.substring(from, i) : null;
        }
        return null;
    }

    /** {@code address/length} with the host bits cleared. The parser accepted an address literal, so no name is resolved. */
    static String network(String prefix) {
        int slash = prefix.indexOf('/');
        try {
            byte[] bytes = InetAddress.getByName(prefix.substring(0, slash)).getAddress();
            int length = Integer.parseInt(prefix.substring(slash + 1));
            for (int bit = length; bit < bytes.length * 8; bit++) bytes[bit / 8] &= (byte) ~(0x80 >> (bit % 8));
            return InetAddress.getByAddress(bytes).getHostAddress() + "/" + length;
        } catch (UnknownHostException | NumberFormatException notAnAddress) {
            throw new Unreadable();
        }
    }

    private static String enforcement(AciValue<AciObjects.Enforcement> value) {
        return value.known() ? word(value.value()) : "UNKNOWN";
    }

    private static String membership(AciValue<AciObjects.GroupMembership> value) {
        if (!value.known()) return "unknown";
        return value.value() == AciObjects.GroupMembership.INCLUDE ? "yes" : "no";
    }

    private static String yesNo(AciValue<Boolean> value) {
        if (!value.known()) return "unknown";
        return value.value() ? "yes" : "no";
    }

    private static String port(AciValue<AciObjects.Port> value) {
        if (!value.known()) return "UNKNOWN";
        return value.value().any() ? "unspecified" : Integer.toString(value.value().number());
    }

    /** The fabric's own word of a closed value. */
    private static String word(Enum<?> value) {
        return value.name().toLowerCase(Locale.ROOT).replace('_', '-');
    }

    private static <E extends Enum<E>> List<String> flags(AciValue<Set<E>> value) {
        if (!value.known()) return List.of("UNKNOWN");
        return value.value().stream().map(ApicTopologyRows::word).sorted().toList();
    }
}
