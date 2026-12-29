package com.securityexpert.nexus.ui2.service.pathanalysis.engine;

/**
 * Fixed vocabulary of the path engine (F§4.7: a superset of the A2 hop reasons, which are carried verbatim). Codes
 * only: no value here carries an address, a name or a rule identity.
 */
public final class PathReasons {
    private PathReasons() {
    }

    // ---- verdicts ------------------------------------------------------------------------------------------------
    public static final String ALLOWED = "ALLOWED";
    public static final String DENIED = "DENIED";
    public static final String UNKNOWN = "UNKNOWN";
    public static final String PARTIAL = "PARTIAL";
    public static final String ALLOWED_TO_EDGE = "ALLOWED_TO_EDGE";
    /** A hop downstream of an UNKNOWN hop: its own evaluation holds only if the upstream unknown resolves favourably. */
    public static final String CONDITIONAL = "CONDITIONAL";
    /** A switch or fabric hop: it forwards only and neither allows nor denies. Never an overall verdict. */
    public static final String ROUTING_ONLY = "ROUTING_ONLY";

    // ---- branch terminations -------------------------------------------------------------------------------------
    public static final String DELIVERED = "DELIVERED";
    public static final String EXITS_KNOWN_TOPOLOGY = "EXITS_KNOWN_TOPOLOGY";
    public static final String BLOCKED = "BLOCKED";
    public static final String NO_ROUTE = "NO_ROUTE";
    public static final String ROUTING_LOOP = "ROUTING_LOOP";
    public static final String HOP_LIMIT = "HOP_LIMIT";
    public static final String ANALYSIS_BUDGET = "ANALYSIS_BUDGET";
    public static final String NEXT_HOP_AMBIGUOUS = "NEXT_HOP_AMBIGUOUS";
    public static final String NEXT_HOP_UNREACHABLE = "NEXT_HOP_UNREACHABLE";
    public static final String NEXT_HOP_KIND_UNKNOWN = "NEXT_HOP_KIND_UNKNOWN";
    public static final String NEXT_VR_UNRESOLVED = "NEXT_VR_UNRESOLVED";
    public static final String CONNECTED_SEGMENT_UNKNOWN = "CONNECTED_SEGMENT_UNKNOWN";
    public static final String ENGINE_DATA_ERROR = "ENGINE_DATA_ERROR";
    /** A switch or fabric route leaves through another VRF; the walk does not follow it. */
    public static final String NEXT_HOP_OTHER_VRF = "NEXT_HOP_OTHER_VRF";
    /** The branch crossed switches and fabric VRFs only: nothing on it decides whether the traffic is allowed. */
    public static final String NO_FIREWALL_ON_PATH = "NO_FIREWALL_ON_PATH";

    // ---- ACI fabric (ACI-nodes amendment 2026-12-24) -------------------------------------------------------------
    /** Only a learned route of an L3Out would explain the destination; learned routes are not in the approved reads. */
    public static final String FABRIC_DYNAMIC_ROUTE_NOT_READ = "FABRIC_DYNAMIC_ROUTE_NOT_READ";
    /** A routing class of the fabric was not read: only connected networks forward. */
    public static final String FABRIC_ROUTES_NOT_READ = "FABRIC_ROUTES_NOT_READ";
    /** What would decide a redirect was not read, or a filter cannot be evaluated against the packet. */
    public static final String FABRIC_REDIRECT_NOT_EVALUABLE = "FABRIC_REDIRECT_NOT_EVALUABLE";
    /** The groups the addresses may belong to give different answers. */
    public static final String FABRIC_REDIRECT_SELECTOR_AMBIGUOUS = "FABRIC_REDIRECT_SELECTOR_AMBIGUOUS";
    /** Which contract wins (another matching contract beside the redirect) is not derived. */
    public static final String FABRIC_CONTRACT_PRIORITY_UNPROVEN = "FABRIC_CONTRACT_PRIORITY_UNPROVEN";
    /** The redirect is not proven for this direction of the flow. */
    public static final String FABRIC_REDIRECT_DIRECTION_UNPROVEN = "FABRIC_REDIRECT_DIRECTION_UNPROVEN";
    /** No device selection, policy or destination was read, or no enrolled firewall holds the destination address. */
    public static final String FABRIC_REDIRECT_BINDING_MISSING = "FABRIC_REDIRECT_BINDING_MISSING";
    /** More than one unit or interface could be the redirect target. */
    public static final String FABRIC_REDIRECT_BINDING_AMBIGUOUS = "FABRIC_REDIRECT_BINDING_AMBIGUOUS";
    /**
     * A matching service graph or contract shape this engine does not model, or a redirect in a VRF of unknown
     * enforcement. (Not {@code FABRIC_REDIRECT_NOT_MODELLED}: that code marks an ACI cutover segment.)
     */
    public static final String FABRIC_POLICY_NOT_MODELLED = "FABRIC_POLICY_NOT_MODELLED";
    /** Contract evaluation (ACI-contracts amendment 2026-12-25 §6): blocked by the implicit deny. */
    public static final String FABRIC_CONTRACT_NO_PERMIT = "FABRIC_CONTRACT_NO_PERMIT";
    /** Blocked by a deny filter. */
    public static final String FABRIC_CONTRACT_DENY = "FABRIC_CONTRACT_DENY";
    /** Partly: the first packet passes and the reply does not, or only to particular client ports. */
    public static final String FABRIC_CONTRACT_RETURN_BLOCKED = "FABRIC_CONTRACT_RETURN_BLOCKED";
    /** Partly: the first packet passes only from particular source ports. */
    public static final String FABRIC_CONTRACT_SOURCE_PORT_ONLY = "FABRIC_CONTRACT_SOURCE_PORT_ONLY";
    /** Something the answer depends on is not read, or not proven absent. */
    public static final String FABRIC_CONTRACT_NOT_READ = "FABRIC_CONTRACT_NOT_READ";
    /** A filter, scope, term or flag cannot be decided. */
    public static final String FABRIC_CONTRACT_NOT_EVALUABLE = "FABRIC_CONTRACT_NOT_EVALUABLE";
    /** A class or count behind a contract answer is older than the freshness limit or not from the latest run. */
    public static final String FABRIC_CONTRACT_EVIDENCE_STALE = "FABRIC_CONTRACT_EVIDENCE_STALE";
    /** The groups the two addresses may belong to do not answer alike (ACI-contracts amendment §3.2). */
    public static final String FABRIC_GROUP_AMBIGUOUS = "FABRIC_GROUP_AMBIGUOUS";
    /** No stored group of the side holds the address. */
    public static final String FABRIC_GROUP_NOT_FOUND = "FABRIC_GROUP_NOT_FOUND";
    /** Several redirect destinations: which one a flow hashes to, in either direction, is not established. */
    public static final String PBR_HASH_SYMMETRY_UNVERIFIED = "PBR_HASH_SYMMETRY_UNVERIFIED";
    /** A failed redirect destination may let traffic pass without the firewall. */
    public static final String PBR_DOWN_ACTION_PERMIT = "PBR_DOWN_ACTION_PERMIT";
    public static final String PBR_DOWN_ACTION_BYPASS = "PBR_DOWN_ACTION_BYPASS";
    public static final String PBR_DOWN_ACTION_UNKNOWN = "PBR_DOWN_ACTION_UNKNOWN";

    // ---- overall / branch reasons --------------------------------------------------------------------------------
    public static final String ALL_HOPS_ALLOWED = "ALL_HOPS_ALLOWED";
    public static final String DENIED_AT_HOP = "DENIED_AT_HOP";
    /** A hop denies, but an earlier hop is UNKNOWN: DENIED is only claimed when every hop before the block is decided. */
    public static final String DENIED_AFTER_UNKNOWN_HOP = "DENIED_AFTER_UNKNOWN_HOP";
    public static final String UNKNOWN_HOP = "UNKNOWN_HOP";
    public static final String MIXED_BRANCH_VERDICTS = "MIXED_BRANCH_VERDICTS";
    public static final String ECMP_TRUNCATED = "ECMP_TRUNCATED";
    public static final String ASYMMETRIC_RETURN = "ASYMMETRIC_RETURN";
    public static final String AMBIGUOUS_INGRESS = "AMBIGUOUS_INGRESS";
    public static final String INGRESS_NOT_FOUND = "INGRESS_NOT_FOUND";
    public static final String INGRESS_HINT_NOT_FOUND = "INGRESS_HINT_NOT_FOUND";
    public static final String INGRESS_INTERFACE_NOT_FOUND = "INGRESS_INTERFACE_NOT_FOUND";
    /**
     * A branch ended {@code NO_ROUTE} on a unit whose route table holds no route at all in that context (nothing was
     * collected or attributed there): a collection or attribution gap, not a proven absence of a route. Still UNKNOWN.
     */
    public static final String ROUTE_TABLE_EMPTY = "ROUTE_TABLE_EMPTY";

    // ---- hop reasons the engine adds (A2 reasons are carried as they are) ----------------------------------------
    public static final String POLICY_BINDING_UNPROVEN = "POLICY_BINDING_UNPROVEN";
    /** More than one stored policy names this unit's device and policy context as a target: none is provably its own. */
    public static final String POLICY_BINDING_AMBIGUOUS = "POLICY_BINDING_AMBIGUOUS";
    /**
     * The unit's topology context has no proven policy context: a Check Point VSID is not the virtual-system reference a
     * policy target carries (AGENTS.md identity law: no invented equivalence), so the hop is UNKNOWN.
     */
    public static final String POLICY_CONTEXT_UNPROVEN = "POLICY_CONTEXT_UNPROVEN";
    /** A Check Point virtual system unit whose members report no virtual system name for its VSID. */
    public static final String VIRTUAL_SYSTEM_NAME_NOT_REPORTED = "VIRTUAL_SYSTEM_NAME_NOT_REPORTED";
    /** The name is reported by unrelated gateways or with two VSIDs, or the unit's members report different names. */
    public static final String VIRTUAL_SYSTEM_NAME_NOT_ONE = "VIRTUAL_SYSTEM_NAME_NOT_ONE";
    /** No stored policy has a target of the virtual system's name. */
    public static final String VIRTUAL_SYSTEM_NOT_A_POLICY_TARGET = "VIRTUAL_SYSTEM_NOT_A_POLICY_TARGET";
    /** Note: the hop's policy was tied by the virtual system's reported name, not by device and context. */
    public static final String POLICY_TIED_BY_VIRTUAL_SYSTEM_NAME = "POLICY_TIED_BY_VIRTUAL_SYSTEM_NAME";
    /** Note: several policies are assigned to the unit; the one the management reports as installed was used. */
    public static final String POLICY_INSTALLED_ONE_OF_SEVERAL = "POLICY_INSTALLED_ONE_OF_SEVERAL";
    /** Caveat: the hop's stored policy is bound to the unit but its manager no longer delivers it. Never changes a verdict. */
    public static final String POLICY_NOT_DELIVERED_BY_MANAGER = "POLICY_NOT_DELIVERED_BY_MANAGER";
    public static final String POLICY_SOURCE_FAILED = "POLICY_SOURCE_FAILED";
    public static final String POLICY_EVALUATION_FAILED = "POLICY_EVALUATION_FAILED";
    public static final String STALE_OR_OUT_OF_SYNC_POLICY = "STALE_OR_OUT_OF_SYNC_POLICY";
    public static final String UNSUPPORTED_NODE_VENDOR = "UNSUPPORTED_NODE_VENDOR";
    public static final String ACTIVE_MEMBER_UNPROVEN = "ACTIVE_MEMBER_UNPROVEN";
    public static final String RELATIONSHIP_INCONSISTENT = "RELATIONSHIP_INCONSISTENT";
    /** The route chosen by longest prefix has {@code is_active} NULL: whether it forwards is UNKNOWN. */
    public static final String ROUTE_ACTIVE_UNKNOWN = "ROUTE_ACTIVE_UNKNOWN";
    /** Several equally specific active routes that are neither all ECMP nor separated by a known metric. */
    public static final String ROUTE_SELECTION_AMBIGUOUS = "ROUTE_SELECTION_AMBIGUOUS";
    /** A route row whose IPv4 destination cannot be parsed: it might be more specific than the one chosen. */
    public static final String ROUTE_TABLE_UNPARSEABLE = "ROUTE_TABLE_UNPARSEABLE";
    /** Check Point: routing before or after destination NAT is not collected (§5) and the two lookups differ. */
    public static final String CP_ROUTE_AFTER_NAT_UNKNOWN = "CP_ROUTE_AFTER_NAT_UNKNOWN";
    /** The forwarding route is a discard (blackhole) route: the packet is dropped by routing. */
    public static final String ROUTE_DISCARD = "ROUTE_DISCARD";
    /** NAT was UNKNOWN: the packet is traced on untranslated, which the taint already marks as unproven. */
    public static final String NAT_UNKNOWN_TUPLE_UNCHANGED = "NAT_UNKNOWN_TUPLE_UNCHANGED";

    // ---- caveats (a verdict carrying one is never plain) ---------------------------------------------------------
    public static final String CLUSTER_UNCORROBORATED = "CLUSTER_UNCORROBORATED";
    public static final String CONFIG_DERIVED_INTERFACES = "CONFIG_DERIVED_INTERFACES";
    public static final String MANAGEMENT_DERIVED_PREFIX = "MANAGEMENT_DERIVED_PREFIX";
    public static final String PBR_PRESENT = "PBR_PRESENT";
    /** The return walk ended before reaching the source side without showing asymmetry: symmetry is unproven. */
    public static final String RETURN_PATH_UNPROVEN = "RETURN_PATH_UNPROVEN";
    /**
     * The source segment's prefix is held by several unjoined segments (duplicate private prefix): every candidate
     * first hop was traced and all of them gave the same decided verdict, so the verdict does not depend on which one
     * the source sits behind. The ingress itself stays {@code AMBIGUOUS_INGRESS}.
     */
    public static final String INGRESS_CANDIDATES_AGREE = "INGRESS_CANDIDATES_AGREE";
    /**
     * The source network is on a firewall and in an ACI fabric, and the fabric has no route at all to the destination: the
     * fabric was set aside and the path is assumed to start at the firewall (PO 2026-12-26). An assumption, never a proof.
     */
    public static final String INGRESS_FABRIC_WITHOUT_ROUTE_SET_ASIDE = "INGRESS_FABRIC_WITHOUT_ROUTE_SET_ASIDE";
    /** The same assumption for the reply: a fabric on the destination network with no route back was set aside. */
    public static final String RETURN_FABRIC_WITHOUT_ROUTE_SET_ASIDE = "RETURN_FABRIC_WITHOUT_ROUTE_SET_ASIDE";
    /**
     * An address is held by both sites and the holders at the passive site were left out (PO 2026-12-28): the Product
     * Owner's statement that the passive site carries no traffic, never evidence.
     */
    public static final String PASSIVE_SITE_HOLDER_LEFT_OUT = "PASSIVE_SITE_HOLDER_LEFT_OUT";
    /**
     * The query source is an address an enrolled unit holds itself: traffic the unit originates is not transit traffic,
     * and the rules that govern it (implied rules, management-plane handling) are not modelled. The result traces a
     * packet entering on that segment.
     */
    public static final String SOURCE_IS_UNIT_ADDRESS = "SOURCE_IS_UNIT_ADDRESS";
    /** The query destination is an address an enrolled unit holds itself (to-the-box traffic, not modelled as such). */
    public static final String DESTINATION_IS_UNIT_ADDRESS = "DESTINATION_IS_UNIT_ADDRESS";

    /** A switch hop is routing only: an access list there may still drop the traffic. */
    public static final String SWITCH_ACL_NOT_READ = "SWITCH_ACL_NOT_READ";
    /** The switch's routes, interfaces or HSRP groups are older than the inventory freshness limit. */
    public static final String SWITCH_EVIDENCE_STALE = "SWITCH_EVIDENCE_STALE";
    public static final String SWITCH_EVIDENCE_INCOMPLETE = "SWITCH_EVIDENCE_INCOMPLETE";
    public static final String SWITCH_HSRP_NOT_READ = "SWITCH_HSRP_NOT_READ";
    /** NAT is enabled on the switch and is not evaluated; the same code as the node flag, so it is shown once. */
    public static final String SWITCH_NAT_PRESENT = "SWITCH_NAT_PRESENT";

    /** A fabric hop forwards by what the APIC has configured, not by a switch's forwarding table. */
    public static final String FABRIC_CONFIG_DERIVED_ROUTING = "FABRIC_CONFIG_DERIVED_ROUTING";
    public static final String FABRIC_CONTRACTS_NOT_EVALUATED = "FABRIC_CONTRACTS_NOT_EVALUATED";
    public static final String FABRIC_ESG_MULTISITE_NOT_READ = "FABRIC_ESG_MULTISITE_NOT_READ";
    public static final String FABRIC_EVIDENCE_STALE = "FABRIC_EVIDENCE_STALE";
    public static final String FABRIC_EVIDENCE_INCOMPLETE = "FABRIC_EVIDENCE_INCOMPLETE";
    public static final String FABRIC_VRF_UNENFORCED = "FABRIC_VRF_UNENFORCED";
    /** A decided contract answer is APIC configuration intent, not the rules programmed on a leaf. */
    public static final String FABRIC_CONTRACTS_FROM_APIC_INTENT = "FABRIC_CONTRACTS_FROM_APIC_INTENT";
    /** The groups of a decided contract answer were found by address: every candidate pair answered alike. */
    public static final String FABRIC_GROUP_BY_ADDRESS = "FABRIC_GROUP_BY_ADDRESS";
    /** The hop's next unit comes from a service graph and redirect policy the APIC declares. */
    public static final String FABRIC_REDIRECT_FROM_APIC_INTENT = "FABRIC_REDIRECT_FROM_APIC_INTENT";

    // ---- load balancers (load balancer path hop contract) ----------------------------------------------------------
    /** The destination is a virtual address of the unit; what stands behind it is not evaluated (stage 2). */
    public static final String LB_VIRTUAL_SERVER_NOT_EVALUATED = "LB_VIRTUAL_SERVER_NOT_EVALUATED";
    /** No virtual server or setting proves what the unit does with a packet that is only routed through it. */
    public static final String LB_ROUTED_TRAFFIC_SEMANTICS_UNKNOWN = "LB_ROUTED_TRAFFIC_SEMANTICS_UNKNOWN";
    /** A virtual server or service takes or may take the packet, and which row wins is not decided. */
    public static final String LB_VS_MATCH_AMBIGUOUS = "LB_VS_MATCH_AMBIGUOUS";
    /** A disabled virtual server covers or may cover the packet: it may still win and reject. */
    public static final String LB_DISABLED_VS_PRECEDENCE = "LB_DISABLED_VS_PRECEDENCE";
    /** An iRule, policy or unmodelled setting is on such a server, or whether there is one is not known. */
    public static final String LB_PROGRAMMABLE_LOGIC = "LB_PROGRAMMABLE_LOGIC";
    /** The sender address after the unit is not proven unchanged. */
    public static final String LB_SOURCE_TRANSLATION_UNKNOWN = "LB_SOURCE_TRANSLATION_UNKNOWN";
    /** Caveat on every BIG-IP hop: packet filter, firewall module, protection profiles and limits are not read. */
    public static final String LB_FILTERS_NOT_READ = "LB_FILTERS_NOT_READ";
    /** Caveat: separate SNAT and NAT objects are not read; no firewall follows, so the sender no longer matters. */
    public static final String LB_STANDALONE_SNAT_NOT_READ = "LB_STANDALONE_SNAT_NOT_READ";
    /** Caveat of rule C2: that the global "use source IP" setting governs routed traffic is a reading, not a quotation. */
    public static final String LB_ROUTED_SOURCE_FROM_GLOBAL_SETTING = "LB_ROUTED_SOURCE_FROM_GLOBAL_SETTING";
    /** Caveat of rule C2: RNAT, policy routes, ACLs, {@code srcnat} and partitions are not read. */
    public static final String LB_RNAT_PBR_ACL_NOT_READ = "LB_RNAT_PBR_ACL_NOT_READ";
    /** The two units of a pair would not answer alike. */
    public static final String LB_PAIR_DIFFERS = "LB_PAIR_DIFFERS";
    /** Caveat on every load balancer hop: that the unit is in step with a partner, registered or not, is not read. */
    public static final String LB_PAIR_SYNC_NOT_READ = "LB_PAIR_SYNC_NOT_READ";
    /** The stored read of the source is older than the freshness limit. */
    public static final String TOPOLOGY_SOURCE_STALE = "TOPOLOGY_SOURCE_STALE";
    /** Caveat: the hop's routes are configuration, not the device's own route table. */
    public static final String CONFIG_DERIVED = "CONFIG_DERIVED";

    // ---- notes / warnings ----------------------------------------------------------------------------------------
    public static final String HA_ROUTE_DRIFT = "HA_ROUTE_DRIFT";
    public static final String OUT_OF_STATE_DROP_LIKELY = "OUT_OF_STATE_DROP_LIKELY";
    public static final String INGRESS_INFERRED = "INGRESS_INFERRED";
    public static final String RETURN_NOT_COMPUTED_AT_EDGE = "RETURN_NOT_COMPUTED_AT_EDGE";
    /** Hop note: the route that left the known topology is a default route ({@code 0.0.0.0/0}). */
    public static final String EXIT_VIA_DEFAULT_ROUTE = "EXIT_VIA_DEFAULT_ROUTE";
    /** Hop note: the route left through a VSX warp link, kept as a cloud segment until a measured fixture proves it. */
    public static final String EXIT_VIA_VSX_WARP = "EXIT_VIA_VSX_WARP";
    /**
     * Branch warning: the branch left the known topology although the destination lies on a segment an enrolled unit
     * is attached to. The unit in between is not enrolled (or not attached); the path beyond the exit is not evaluated.
     */
    public static final String DESTINATION_IN_KNOWN_TOPOLOGY = "DESTINATION_IN_KNOWN_TOPOLOGY";

    // ---- ingress modes and return statuses -----------------------------------------------------------------------
    public static final String GIVEN = "GIVEN";
    public static final String INFERRED = "INFERRED";
    /** Ingress status: the start is chosen, a fabric without a route to the destination was set aside. */
    public static final String RESOLVED_FABRIC_WITHOUT_ROUTE_SET_ASIDE = "RESOLVED_FABRIC_WITHOUT_ROUTE_SET_ASIDE";
    public static final String SYMMETRIC = "SYMMETRIC";
    public static final String ASYMMETRIC = "ASYMMETRIC";
    public static final String INCOMPLETE = "INCOMPLETE";
    public static final String NOT_COMPUTED = "NOT_COMPUTED";
}
