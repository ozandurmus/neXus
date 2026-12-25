package com.securityexpert.nexus.ui2.worker.inventory.aci;

import java.util.List;
import java.util.Set;

/**
 * The typed objects of the reads A1-A14. Every name and value meaning is that of the T1 draft section 3 and the Cisco model
 * reference; redirect statements (A11-A14) are parsed and not used by anything yet. A child list is empty when the object
 * carried none; see {@link AciRead#classesNotSeen()} before reading that as "none".
 */
public final class AciObjects {
    private AciObjects() {}

    /** An object with a {@code dn}, the only join key. */
    public interface Identified {
        AciValue<AciOpaque> dn();
    }

    public enum Enforcement { ENFORCED, UNENFORCED }
    public enum PolicyDirection { INGRESS, EGRESS, MIXED }
    public enum SubnetScope { PRIVATE, PUBLIC, SHARED }
    public enum SubnetControl { UNSPECIFIED, QUERIER, ND, NO_DEFAULT_GATEWAY }
    public enum GroupMembership { INCLUDE, EXCLUDE }
    public enum PreferredGroup { ENABLED, DISABLED }
    public enum MatchType { ALL, ATLEAST_ONE, ATMOST_ONE, NONE }
    public enum ExternalScope { IMPORT_RTCTRL, EXPORT_RTCTRL, IMPORT_SECURITY, SHARED_SECURITY, SHARED_RTCTRL }
    public enum InterfaceType { UNSPECIFIED, SUB_INTERFACE, L3_PORT, EXT_SVI }
    public enum Side { A, B }
    public enum NextHopKind { IP, DISCARD }
    public enum ContractScope { APPLICATION_PROFILE, TENANT, CONTEXT, GLOBAL }
    public enum FilterAction { PERMIT, DENY }
    public enum PriorityOverride { DEFAULT, LEVEL1, LEVEL2, LEVEL3 }
    public enum TcpRule { UNSPECIFIED, SYN, ACK, FIN, RST, EST }
    public enum EtherType { UNSPECIFIED, IP, IPV4, IPV6, ARP, FCOE, MAC_SECURITY, MPLS_UCAST, TRILL }
    public enum FunctionType { NONE, GOTO, GOTHROUGH, L2, L1 }
    public enum RoutingMode { UNSPECIFIED, REDIRECT }
    public enum Hashing { SIP_DIP_PROTOTYPE, SIP, DIP }
    public enum DownAction { DENY, PERMIT, BYPASS }
    public enum DestinationType { L3, L2, L1 }
    public enum RenderState { NONE, APPLYING, APPLIED, FAILED_TO_APPLY }

    /** A1 {@code fvCtx}. */
    public record Vrf(AciValue<AciOpaque> dn, AciValue<Enforcement> enforcement, AciValue<PolicyDirection> direction)
            implements Identified {}

    /** An {@code fvSubnet}. */
    public record Subnet(AciValue<AciOpaque> prefix, AciValue<Set<SubnetScope>> scope, AciValue<Boolean> virtual,
                         AciValue<Set<SubnetControl>> control) {}

    /** A2 {@code fvBD}. */
    public record BridgeDomain(AciValue<AciOpaque> dn, AciValue<Boolean> unicastRoute, AciValue<AciOpaque> vrf, List<Subnet> subnets)
            implements Identified {}

    /** An {@code fvRsProv} or {@code fvRsCons}; {@code match} is read for providers only. */
    public record ContractRef(AciValue<AciOpaque> contract, AciValue<MatchType> match) {}

    /** A3 {@code fvAEPg}; {@code shutDown} is the EPG's {@code shutdown}. */
    public record Epg(AciValue<AciOpaque> dn, AciValue<Enforcement> intraEpg, AciValue<GroupMembership> preferredGroup,
                      AciValue<Boolean> attributeBased, AciValue<AciOpaque> bridgeDomain, List<ContractRef> provided,
                      List<ContractRef> consumed, List<AciValue<AciOpaque>> subnets, AciValue<Boolean> shutDown)
            implements Identified {}

    /** A4 {@code l3extOut}. */
    public record L3Out(AciValue<AciOpaque> dn, AciValue<AciOpaque> vrf) implements Identified {}

    /** An {@code l3extSubnet}. */
    public record ExternalSubnet(AciValue<AciOpaque> prefix, AciValue<Set<ExternalScope>> scope) {}

    /** A5 {@code l3extInstP}. */
    public record ExternalEpg(AciValue<AciOpaque> dn, AciValue<GroupMembership> preferredGroup, AciValue<Enforcement> intraEpg,
                              List<ExternalSubnet> subnets, List<ContractRef> provided, List<ContractRef> consumed)
            implements Identified {}

    /** An {@code l3extMember}: one side of a vPC SVI, with its secondary addresses. */
    public record Member(AciValue<Side> side, AciValue<AciOpaque> address, List<AciValue<AciOpaque>> secondary) {}

    /** A6 {@code l3extRsPathL3OutAtt}; {@code path} is the leaf path {@code tDn}. */
    public record L3OutInterface(AciValue<AciOpaque> dn, AciValue<AciOpaque> address, AciValue<InterfaceType> type,
                                 AciValue<AciOpaque> path, List<Member> members, List<AciValue<AciOpaque>> secondary)
            implements Identified {}

    /** An {@code ipNexthopP}; a {@code DISCARD} next hop has no address. */
    public record NextHop(AciValue<NextHopKind> kind, AciValue<AciOpaque> address, AciValue<Integer> preference) {}

    /** A7 {@code ipRouteP}. {@code kind} is {@code DISCARD} for a route with no next hop, when the answer shows next hops at all. */
    public record StaticRoute(AciValue<AciOpaque> dn, AciValue<AciOpaque> prefix, AciValue<Integer> preference,
                              AciValue<NextHopKind> withoutNextHop, List<NextHop> nextHops) implements Identified {}

    /** A {@code vzRsSubjFiltAtt} or a per-direction {@code vzRsFiltAtt}. */
    public record FilterRef(AciValue<AciOpaque> filter, AciValue<FilterAction> action,
                            AciValue<PriorityOverride> priorityOverride) {}

    /** A {@code vzInTerm} or {@code vzOutTerm}. */
    public record Term(List<FilterRef> filters, List<AciValue<AciOpaque>> graphs) {}

    /** A {@code vzSubj}. A subject with terms has them in {@code inTerms} / {@code outTerms}. */
    public record Subject(AciValue<Boolean> reverseFilterPorts, AciValue<MatchType> consumerMatch,
                          AciValue<MatchType> providerMatch, List<FilterRef> filters, List<AciValue<AciOpaque>> graphs,
                          List<Term> inTerms, List<Term> outTerms) {}

    /** A8 {@code vzBrCP}. */
    public record Contract(AciValue<AciOpaque> dn, AciValue<ContractScope> scope, List<Subject> subjects) implements Identified {}

    /** A port of a filter entry; {@code any} is the documented {@code unspecified}. */
    public record Port(boolean any, int number) {}

    /** An IP protocol; {@code any} is the documented {@code unspecified}. */
    public record Protocol(boolean any, int number) {}

    /**
     * A9 {@code vzEntry}; its filter is the parent of its {@code dn}. The ICMP types and {@code dscp} are the fabric's own
     * documented words.
     */
    public record FilterEntry(AciValue<AciOpaque> dn, AciValue<EtherType> etherType, AciValue<Protocol> protocol,
                              AciValue<Port> destinationFrom, AciValue<Port> destinationTo, AciValue<Port> sourceFrom,
                              AciValue<Port> sourceTo, AciValue<Set<TcpRule>> tcpRules, AciValue<Boolean> stateful,
                              AciValue<Boolean> applyToFragments, AciValue<String> icmpv4Type, AciValue<String> icmpv6Type,
                              AciValue<String> dscp) implements Identified {}

    /** A10 {@code vzAny}; its VRF is the parent of its {@code dn}. */
    public record VrfWide(AciValue<AciOpaque> dn, AciValue<PreferredGroup> preferredGroup, List<ContractRef> provided,
                          List<ContractRef> consumed) implements Identified {}

    /** A {@code vnsAbsNode} or {@code vnsNodeInst}; {@code copy} is read on the template node only. */
    public record ServiceNode(AciValue<FunctionType> function, AciValue<RoutingMode> routing, AciValue<Boolean> copy) {}

    /** A11 {@code vnsAbsGraph}. */
    public record ServiceGraph(AciValue<AciOpaque> dn, List<ServiceNode> nodes) implements Identified {}

    /** A device-selection selector: the documented wildcard {@code any}, or a name. */
    public record Selector(boolean any, AciOpaque name) {}

    /** A {@code vnsLIfCtx}; an absent relation is {@code NOT_SEEN}. */
    public record Connector(AciValue<Selector> connector, AciValue<Boolean> l3Destination, AciValue<AciOpaque> redirectPolicy,
                            AciValue<AciOpaque> bridgeDomain, AciValue<AciOpaque> externalEpg) {}

    /** A12 {@code vnsLDevCtx}. */
    public record DeviceSelection(AciValue<AciOpaque> dn, AciValue<Selector> contract, AciValue<Selector> graph,
                                  AciValue<Selector> node, AciValue<AciOpaque> device, List<Connector> connectors)
            implements Identified {}

    /**
     * A {@code vnsRedirectDest}, in answer order. The MAC is not kept. {@code weight} is the documented 1-10 number; its effect
     * is not established.
     */
    public record Destination(AciValue<AciOpaque> address, AciValue<AciOpaque> secondAddress, AciValue<Integer> pod,
                              AciValue<Integer> weight) {}

    /** A13 {@code vnsSvcRedirectPol}. */
    public record RedirectPolicy(AciValue<AciOpaque> dn, AciValue<Hashing> hashing, AciValue<Boolean> resilientHash,
                                 AciValue<Boolean> threshold, AciValue<DownAction> downAction, AciValue<Integer> minThresholdPercent,
                                 AciValue<Integer> maxThresholdPercent, AciValue<DestinationType> destinationType,
                                 AciValue<Boolean> anycast, AciValue<Boolean> programLocalPodOnly, AciValue<Boolean> l3OutRedirect,
                                 List<Destination> destinations) implements Identified {}

    /** A14 {@code vnsGraphInst}. */
    public record GraphInstance(AciValue<AciOpaque> dn, AciValue<RenderState> state, List<ServiceNode> nodes)
            implements Identified {}
}
