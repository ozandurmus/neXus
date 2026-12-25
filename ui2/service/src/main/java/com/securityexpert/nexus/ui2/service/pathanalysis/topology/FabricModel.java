package com.securityexpert.nexus.ui2.service.pathanalysis.topology;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * What the stored APIC read says about one ACI fabric (ACI-nodes amendment 2026-12-24, DRAFT). Names and object ids are
 * the keyed hashes and pseudonym labels of the V439 tables: a key joins, a label is shown, neither is a raw name.
 * Every value the read did not establish keeps its stored word ({@code UNKNOWN} / {@code unknown}) or is null.
 */
public final class FabricModel {
    private FabricModel() {
    }

    /**
     * One APIC as a topology source.
     *
     * @param name       the name the device list shows; never an identity
     * @param evidenceAt the oldest read time of the classes used
     * @param flags      facts about what was not read
     * @param stamp      the identity of the class reads used, for the inventory fingerprint
     */
    public record Facts(String deviceId, Optional<String> name, Instant evidenceAt, List<Vrf> vrfs, Policy policy,
            Set<TopologyGraph.NodeFlag> flags, String stamp) {
        public Facts {
            Objects.requireNonNull(deviceId, "deviceId");
            Objects.requireNonNull(evidenceAt, "evidenceAt");
            Objects.requireNonNull(policy, "policy");
            Objects.requireNonNull(stamp, "stamp");
            name = name == null ? Optional.empty() : name;
            vrfs = List.copyOf(vrfs);
            flags = Set.copyOf(flags);
        }

        String vrfEnforcement(String vrfKey) {
            return vrfs.stream().filter(v -> v.key().equals(vrfKey)).map(Vrf::enforcement).findFirst().orElse("UNKNOWN");
        }
    }

    /**
     * One VRF with what routes in it.
     *
     * @param enforcement    enforced, unenforced or UNKNOWN
     * @param routesRead     false when a routing class (A2, A4 to A7) was never read: only connected networks forward
     * @param sharedElsewhere networks another VRF of the fabric flags as shared (route leaking), never followed
     */
    public record Vrf(String key, String label, String enforcement, List<Gateway> gateways, List<L3OutAddress> l3OutAddresses,
            List<StaticRoute> staticRoutes, List<String> externalNetworks, List<String> sharedElsewhere,
            boolean routesRead) {
        public Vrf {
            Objects.requireNonNull(key, "key");
            Objects.requireNonNull(label, "label");
            gateways = List.copyOf(gateways);
            l3OutAddresses = List.copyOf(l3OutAddresses);
            staticRoutes = List.copyOf(staticRoutes);
            externalNetworks = List.copyOf(externalNetworks);
            sharedElsewhere = List.copyOf(sharedElsewhere);
        }
    }

    /** A bridge domain (or EPG) gateway: the address and its network; {@code routed} is yes, no or unknown. */
    public record Gateway(String bridgeDomain, String address, String network, String routed) {
    }

    /** An L3Out interface address as {@code a.b.c.d/len}. */
    public record L3OutAddress(String l3Out, String address) {
    }

    /** An L3Out static route: {@code kind} is IP, DISCARD or anything else (not understood). */
    public record StaticRoute(String l3Out, String destination, String kind, String nextHop) {
    }

    /**
     * What the redirect derivation and the contract question read for one VRF of one fabric. The two name sets say which
     * kind of side an attachment of the VRF is on (ACI-contracts amendment 2026-12-25 §3.2).
     */
    public record VrfPolicy(String vrfKey, String enforcement, Policy policy, Set<String> bridgeDomainInterfaces,
            Set<String> l3OutInterfaces) {
        public VrfPolicy {
            bridgeDomainInterfaces = Set.copyOf(bridgeDomainInterfaces);
            l3OutInterfaces = Set.copyOf(l3OutInterfaces);
        }

        public VrfPolicy(String vrfKey, String enforcement, Policy policy) {
            this(vrfKey, enforcement, policy, Set.of(), Set.of());
        }
    }

    /** Where stored rows or a stored count come from. */
    public record Read(String runId, Instant readAt) {
    }

    /** A complete count of one APIC class; a refused, missing or unreadable one has no record at all. */
    public record ObjectCount(long objects, Read read) {
    }

    /**
     * What a contract answer must prove beside the rules (ACI-contracts amendment 2026-12-25 §2). Present only when the
     * server setting for contract evaluation is on.
     *
     * @param latestRunId           the newest finished run of the fabric, or null
     * @param classes               contract row (A1, A2, ...) to the read behind its stored rows
     * @param counts                APIC class to its stored complete count
     * @param notStretched          a team confirmed that the fabric is not stretched over several sites
     * @param shutDown              EPG key to yes, no or unknown; a missing EPG was not read
     * @param enforcementDirections VRF key to ingress, egress, mixed or UNKNOWN; a missing VRF was not read
     * @param labels                group key to its stored pseudonym label
     */
    public record Proof(String latestRunId, Map<String, Read> classes, Map<String, ObjectCount> counts,
            boolean notStretched, Map<String, String> shutDown, Map<String, String> enforcementDirections,
            Map<String, String> labels) {
        public Proof {
            classes = Map.copyOf(classes);
            counts = Map.copyOf(counts);
            shutDown = Map.copyOf(shutDown);
            enforcementDirections = Map.copyOf(enforcementDirections);
            labels = Map.copyOf(labels);
        }
    }

    /**
     * The fabric's contracts and service graphs.
     *
     * @param contractsRead true when A8 was read: without it nothing says whether any traffic is redirected
     * @param complete      true when every class a redirect is derived from was read
     * @param proof         null while contract evaluation is switched off: the contracts are then never asked
     */
    public record Policy(boolean contractsRead, boolean complete, List<Group> groups, List<Relation> relations,
            Map<String, Contract> contracts, List<Clause> clauses, Map<String, List<FilterEntry>> filters,
            Map<String, Graph> graphs, List<Instance> instances, List<Selection> selections,
            Map<String, Redirect> redirects, Addressing addressing, Proof proof) {
        public static final Policy NOT_READ = new Policy(false, false, List.of(), List.of(), Map.of(), List.of(),
                Map.of(), Map.of(), List.of(), List.of(), Map.of());

        public Policy(boolean contractsRead, boolean complete, List<Group> groups, List<Relation> relations,
                Map<String, Contract> contracts, List<Clause> clauses, Map<String, List<FilterEntry>> filters,
                Map<String, Graph> graphs, List<Instance> instances, List<Selection> selections,
                Map<String, Redirect> redirects) {
            this(contractsRead, complete, groups, relations, contracts, clauses, filters, graphs, instances, selections,
                    redirects, Addressing.NOT_READ);
        }

        public Policy(boolean contractsRead, boolean complete, List<Group> groups, List<Relation> relations,
                Map<String, Contract> contracts, List<Clause> clauses, Map<String, List<FilterEntry>> filters,
                Map<String, Graph> graphs, List<Instance> instances, List<Selection> selections,
                Map<String, Redirect> redirects, Addressing addressing) {
            this(contractsRead, complete, groups, relations, contracts, clauses, filters, graphs, instances, selections,
                    redirects, addressing, null);
        }

        public Policy {
            groups = List.copyOf(groups);
            relations = List.copyOf(relations);
            contracts = Map.copyOf(contracts);
            clauses = List.copyOf(clauses);
            filters = Map.copyOf(filters);
            graphs = Map.copyOf(graphs);
            instances = List.copyOf(instances);
            selections = List.copyOf(selections);
            redirects = Map.copyOf(redirects);
            Objects.requireNonNull(addressing, "addressing");
        }
    }

    /**
     * The stored subnets an address can name a group by (ACI-contracts amendment 2026-12-25 §3.2).
     *
     * @param bridgeDomainsRead true when A2 and A3 were read: bridge domains, EPGs and their subnets
     * @param externalsRead     true when A4 and A5 were read: L3Outs, external EPGs and their prefixes
     */
    public record Addressing(boolean bridgeDomainsRead, boolean externalsRead, List<BridgeDomain> bridgeDomains,
            List<ExternalPrefix> externalPrefixes) {
        public static final Addressing NOT_READ = new Addressing(false, false, List.of(), List.of());

        public Addressing {
            bridgeDomains = List.copyOf(bridgeDomains);
            externalPrefixes = List.copyOf(externalPrefixes);
        }
    }

    /** One bridge domain of a VRF: the subnets stored on it or on one of its EPGs, and every EPG of it. */
    public record BridgeDomain(String vrfKey, List<String> networks, List<String> epgKeys) {
        public BridgeDomain {
            networks = List.copyOf(networks);
            epgKeys = List.copyOf(epgKeys);
        }
    }

    /**
     * A prefix of an external EPG that classifies ({@code import-security}) or has a flag that was not understood.
     */
    public record ExternalPrefix(String groupKey, String network, boolean unknownFlag) {
    }

    public enum GroupKind { EPG, EXTERNAL_EPG, VZANY }

    /**
     * An EPG, external EPG or the VRF-wide group.
     *
     * @param preferred yes, no or unknown (preferred group membership)
     * @param networks  EPG: the subnets of its bridge domain and its own; external EPG: its classification prefixes
     * @param tenantKey the group's tenant, or null when it is not known
     * @param isolation intra-group isolation: enforced, unenforced, UNKNOWN or null (not known)
     */
    public record Group(String key, GroupKind kind, String vrfKey, String preferred, List<String> networks,
            String tenantKey, String isolation) {
        public Group {
            networks = List.copyOf(networks);
        }

        public Group(String key, GroupKind kind, String vrfKey, String preferred, List<String> networks) {
            this(key, kind, vrfKey, preferred, networks, null, null);
        }
    }

    /** {@code contractKey} is null when the relation's target was not read. */
    public record Relation(String groupKey, boolean provides, String contractKey) {
    }

    public record Contract(String nameKey, String scope) {
    }

    /**
     * One filter reference or service graph of a subject; {@code direction} is BOTH, IN or OUT.
     *
     * @param priorityOverride the deny level: default, another stored word, or null (not stored)
     */
    public record Clause(String contractKey, String subjectKey, boolean graph, String direction, String filterKey,
            String action, String reversePorts, String graphKey, String priorityOverride) {
        public Clause(String contractKey, String subjectKey, boolean graph, String direction, String filterKey,
                String action, String reversePorts, String graphKey) {
            this(contractKey, subjectKey, graph, direction, filterKey, action, reversePorts, graphKey, null);
        }
    }

    public record FilterEntry(String etherType, String protocol, String sourceFrom, String sourceTo,
            String destinationFrom, String destinationTo, EntryFlags flags) {
        public FilterEntry {
            Objects.requireNonNull(flags, "flags");
        }

        public FilterEntry(String etherType, String protocol, String sourceFrom, String sourceTo,
                String destinationFrom, String destinationTo) {
            this(etherType, protocol, sourceFrom, sourceTo, destinationFrom, destinationTo, EntryFlags.NOT_STORED);
        }
    }

    /**
     * The further match fields of a filter entry; null is a field that is not stored.
     *
     * @param tcpRules         unspecified, or any of syn, est, ack, rst, fin
     * @param stateful         yes, no or unknown
     * @param applyToFragments yes, no or unknown
     * @param icmpv4Type       unspecified, or the type's word
     * @param dscp             unspecified, or the matched value's word
     */
    public record EntryFlags(Set<String> tcpRules, String stateful, String applyToFragments, String icmpv4Type,
            String dscp) {
        public static final EntryFlags NOT_STORED = new EntryFlags(null, null, null, null, null);

        public EntryFlags {
            tcpRules = tcpRules == null ? null : Set.copyOf(tcpRules);
        }
    }

    /** A service graph template. */
    public record Graph(String nameKey, List<GraphNode> nodes) {
        public Graph {
            nodes = List.copyOf(nodes);
        }
    }

    public record GraphNode(String function, String routing) {
    }

    /** A rendered graph instance of one contract. */
    public record Instance(String graphKey, String contractKey, String state) {
    }

    /** One connector of a device selection. */
    public record Selection(String contractNameKey, String graphNameKey, String connector, String redirectPolicyKey) {
    }

    public record Redirect(String thresholdEnabled, String downAction, String destinationType, List<String> addresses) {
        public Redirect {
            addresses = List.copyOf(addresses);
        }
    }
}
