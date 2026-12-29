import type { ApiError, PathBranch, PathHop, PathResult, PathRule, PathSetAside } from "../../../auth/adminApi";
import type { Tone } from "../../../ui-kit/tone";
import { lookupRuleTimeLine } from "../policyRuleTime";

/**
 * The path engine's fixed vocabulary (`PathReasons`, `HopPolicyEvaluator`) in the words a firewall engineer reads:
 * one line per code, the code itself kept beside it. Nothing here is a verdict of its own -- a code the table does
 * not know is shown as the code, never dropped (fail closed: an unexplained reason is still a reason).
 */

export const VERDICT_WORD: Readonly<Record<string, string>> = {
  ALLOWED: "Allowed",
  DENIED: "Denied",
  UNKNOWN: "UNKNOWN",
  PARTIAL: "Partial",
  ASYMMETRIC: "Asymmetric",
  ALLOWED_TO_EDGE: "Allowed to the edge",
  CONDITIONAL: "Conditional",
  ROUTING_ONLY: "Routing only",
};

export function verdictWord(verdict: string | null | undefined): string {
  if (!verdict) return "UNKNOWN";
  return VERDICT_WORD[verdict] ?? verdict;
}

/** The colour role of a verdict word: UNKNOWN is hatched, a conditional or edge answer is attention, never green. */
export function verdictTone(verdict: string | null | undefined): Tone {
  switch (verdict) {
    case "ALLOWED": return "ok";
    case "DENIED": return "bad";
    case "UNKNOWN": return "unknown";
    case "PARTIAL": return "warn";
    case "ASYMMETRIC": return "warn";
    case "ALLOWED_TO_EDGE": return "attn";
    case "CONDITIONAL": return "attn";
    default: return "neutral";
  }
}

/** What the overall verdict means for the question "can A reach B", in one sentence. */
export const VERDICT_SENTENCE: Readonly<Record<string, string>> = {
  ALLOWED: "Every unit on the path allows this traffic and the return path crosses the same stateful units.",
  DENIED: "A unit on the path blocks this traffic; the blocking hop and every hop before it are decided.",
  UNKNOWN: "The stored evidence does not decide this path. The hops marked UNKNOWN say what is missing; later hops hold only if they resolve.",
  PARTIAL: "Equal-cost routes lead to different answers: whether the traffic passes depends on which branch it takes.",
  ASYMMETRIC: "Return traffic crosses a different set of stateful units than the forward path: an out-of-state drop is likely.",
  ALLOWED_TO_EDGE: "Allowed by every unit up to the edge of the known topology. What happens beyond the edge is not evaluated: this is not a delivery claim.",
};

/** A statement of the Product Owner, not evidence (2026-12-28); no unit is named. */
const PASSIVE_SITE_ASSUMPTION = "Assumption: the passive site's firewall also holds this address; it is taken as carrying no traffic.";

const WORDS: Readonly<Record<string, string>> = {
  // ---- overall and branch reasons
  ALL_HOPS_ALLOWED: "Every unit on the path allows this traffic.",
  DENIED_AT_HOP: "A unit on the path blocks this traffic; the hop is marked.",
  DENIED_AFTER_UNKNOWN_HOP: "A later unit would block this traffic, but an earlier hop is UNKNOWN, so the block is not claimed as certain.",
  UNKNOWN_HOP: "At least one unit could not be decided from the stored evidence.",
  MIXED_BRANCH_VERDICTS: "Equal-cost routes lead to different answers; the result depends on which branch the traffic takes.",
  ECMP_TRUNCATED: "More equal-cost branches exist than were followed (8 per hop, 16 in total): unfollowed branches may answer differently.",
  ASYMMETRIC_RETURN: "Return traffic crosses a different set of stateful units than the forward path.",
  AMBIGUOUS_INGRESS: "More than one unit could be the first hop for this source. Name the ingress unit to decide it.",
  INGRESS_NOT_FOUND: "No unit in the known topology holds a segment for this source address.",
  INGRESS_HINT_NOT_FOUND: "The ingress unit named in the query is not in the held topology.",
  INGRESS_INTERFACE_NOT_FOUND: "The ingress interface named in the query is not on that unit.",
  INGRESS_INFERRED: "The first hop was inferred from the source address, not given in the query.",
  INGRESS_CANDIDATES_AGREE: "Several ingress candidates were traced and all gave the same decided verdict, so the verdict does not depend on which one the source sits behind; the ingress itself stays ambiguous.",
  SOURCE_IS_UNIT_ADDRESS: "The source is an address an enrolled unit holds itself: the result traces a packet entering on that segment; the rules for traffic from the box itself are not modelled.",
  DESTINATION_IS_UNIT_ADDRESS: "The destination is an address an enrolled unit holds itself: traffic to the box is not modelled as such.",
  RESOLVED_FABRIC_WITHOUT_ROUTE_SET_ASIDE: "The start is chosen: an ACI fabric holding the source network has no route to the destination and was set aside.",
  INGRESS_FABRIC_WITHOUT_ROUTE_SET_ASIDE: "Assumption: an ACI fabric also holds the source network and has no route to the destination, so it was set aside and the path starts at the firewall.",
  RETURN_FABRIC_WITHOUT_ROUTE_SET_ASIDE: "Assumption: an ACI fabric also holds the destination network and has no route back to the source, so it was set aside and the reply starts at the firewall.",
  PASSIVE_SITE_HOLDER_LEFT_OUT: PASSIVE_SITE_ASSUMPTION,
  // ---- terminations
  DELIVERED: "The packet reaches the destination segment.",
  EXITS_KNOWN_TOPOLOGY: "The path leaves the known topology (a cloud or an unmanaged next hop); nothing beyond is evaluated.",
  BLOCKED: "The packet is dropped at the marked hop.",
  NO_ROUTE: "No route for the destination on this unit.",
  ROUTE_TABLE_EMPTY: "The unit's route table holds no route at all in this context: nothing was collected or attributed there. This is a collection gap, not proof that no route exists; the verdict stays UNKNOWN.",
  DESTINATION_IN_KNOWN_TOPOLOGY: "The path left the known topology although the destination lies on a segment an enrolled unit is attached to: the unit in between is not enrolled (or not attached) and the path beyond the exit is not evaluated.",
  ROUTING_LOOP: "The route returns to a unit already on the path: a routing loop.",
  HOP_LIMIT: "The hop limit was reached before the destination.",
  ANALYSIS_BUDGET: "The analysis budget was exhausted before the destination.",
  NEXT_HOP_AMBIGUOUS: "The next hop address is held by more than one unit; which one forwards is not decided.",
  NEXT_HOP_UNREACHABLE: "The next hop address is on no known segment.",
  NEXT_HOP_KIND_UNKNOWN: "The route's next-hop kind is not understood.",
  NEXT_VR_UNRESOLVED: "The route points to another virtual router that could not be resolved.",
  CONNECTED_SEGMENT_UNKNOWN: "The egress interface's connected segment is not known.",
  ENGINE_DATA_ERROR: "The engine met inconsistent stored data at this hop and stopped claiming anything.",
  NEXT_HOP_OTHER_VRF: "This unit resolves the next hop in another VRF; the path is not followed across VRFs.",
  NO_FIREWALL_ON_PATH: "Only switches, routers or fabric VRFs are on this branch: nothing on it decides whether the traffic is allowed.",
  // ---- switch hops
  ROUTING_ONLY: "This switch, router or fabric is read for routing only: it neither allows nor denies.",
  SWITCH_ACL_NOT_READ: "Access lists on this switch or router are not read.",
  SWITCH_EVIDENCE_STALE: "This switch's or router's routes were read more than 24 hours ago.",
  SWITCH_EVIDENCE_INCOMPLETE: "Some interfaces, routes or HSRP or VRRP groups of this switch or router could not be read.",
  SWITCH_HSRP_NOT_READ: "This switch's HSRP groups are not read, so its virtual addresses are not known.",
  SWITCH_NAT_PRESENT: "NAT is enabled on this switch and is not evaluated.",
  // ---- load balancer hops
  LB_RULES_NOT_EVALUATED: "The load balancer's rules are not evaluated yet: what it does with this traffic is not known.",
  LB_VIRTUAL_SERVER_NOT_EVALUATED: "The destination is a virtual address of this load balancer; what stands behind it is not evaluated yet. Check the virtual server's members on the load balancer and run the path to a member's address.",
  LB_ROUTED_TRAFFIC_SEMANTICS_UNKNOWN: "No virtual server or setting proves what this load balancer does with traffic it only routes. Check on the load balancer whether it forwards this traffic.",
  LB_VS_MATCH_AMBIGUOUS: "A virtual server or service takes, or may take, this traffic, and which one wins is not decided. Check which one matches this address and port on the load balancer.",
  LB_DISABLED_VS_PRECEDENCE: "A disabled virtual server covers, or may cover, this traffic: it may still win and reject it. Check that virtual server on the load balancer.",
  LB_PROGRAMMABLE_LOGIC: "A matching virtual server has an iRule, a policy or a setting that is not modelled, or whether it has one is not known. Check that virtual server on the load balancer.",
  LB_SOURCE_TRANSLATION_UNKNOWN: "It is not proven that the sender address stays the same after this load balancer. Check its SNAT and NAT settings: what follows may see another sender.",
  LB_FILTERS_NOT_READ: "This load balancer's packet filter, firewall module, protection profiles and limits are not read: they may still drop the traffic. Check them if the traffic does not arrive.",
  LB_STANDALONE_SNAT_NOT_READ: "Separate SNAT and NAT objects of this load balancer are not read. No firewall follows, so a changed sender changes no firewall answer; check them if the server sees another sender.",
  LB_ROUTED_SOURCE_FROM_GLOBAL_SETTING: "That the sender stays the client is read from the global 'use source IP' setting: a reading of the vendor's pages, not a quotation. Confirm which sender the server sees.",
  LB_RNAT_PBR_ACL_NOT_READ: "RNAT, policy routes, access lists, source NAT (srcnat) and partitions are not read: each could change the result. Check them on the load balancer.",
  LB_PAIR_DIFFERS: "The two load balancers of this pair would not handle this traffic alike, so the pair gets no answer. Compare their virtual servers, settings and routes.",
  LB_PAIR_SYNC_NOT_READ: "Whether this load balancer is in step with a partner unit is not read. Check its synchronisation state if the answer matters.",
  TOPOLOGY_SOURCE_STALE: "This load balancer was read more than 24 hours ago. Read it again before acting on the answer.",
  CONFIG_DERIVED: "Routes come from the load balancer's configuration, not from its route table.",
  LB_CONFIG_DERIVED_ROUTES: "Routes come from the load balancer's configuration, not from its route table.",
  // ---- ACI fabric hops
  FABRIC_CONFIG_DERIVED_ROUTING: "Routes are derived from the fabric's configuration on the APIC, not read from its switches.",
  FABRIC_CONTRACTS_NOT_EVALUATED: "The fabric's contracts are not evaluated: they may still drop the traffic.",
  FABRIC_ESG_MULTISITE_NOT_READ: "Endpoint security groups and multi-site settings of this fabric are not read.",
  FABRIC_EVIDENCE_STALE: "This fabric was last read from the APIC more than 24 hours ago.",
  FABRIC_EVIDENCE_INCOMPLETE: "Part of this fabric's configuration could not be read or placed, so routes may be missing.",
  FABRIC_VRF_UNENFORCED: "Contract enforcement is off in this VRF, so no contract redirects the traffic.",
  FABRIC_REDIRECT_FROM_APIC_INTENT: "The firewall after this hop comes from the redirect policy configured on the APIC, not from observed forwarding.",
  FABRIC_DYNAMIC_ROUTE_NOT_READ: "Only a route learned over an L3Out could explain this destination; learned routes are not read.",
  FABRIC_ROUTES_NOT_READ: "Part of this fabric's routing configuration was never read, so only its connected networks are followed.",
  FABRIC_REDIRECT_NOT_EVALUABLE: "Whether the fabric redirects this traffic cannot be decided: part of the contract data is missing or unclear.",
  FABRIC_REDIRECT_SELECTOR_AMBIGUOUS: "The addresses may belong to several groups that answer differently about a redirect.",
  FABRIC_CONTRACT_PRIORITY_UNPROVEN: "Another contract also matches this traffic; which one wins is not derived.",
  FABRIC_CONTRACT_NO_PERMIT: "No contract permits this traffic between the groups, so the fabric drops it (implicit deny).",
  FABRIC_CONTRACT_DENY: "A deny filter of a contract drops this traffic.",
  FABRIC_CONTRACT_RETURN_BLOCKED: "The first packet is permitted, but the reply to it is dropped.",
  FABRIC_CONTRACT_SOURCE_PORT_ONLY: "The first packet passes only if it is sent from a particular source port.",
  FABRIC_CONTRACT_NOT_READ: "Something that could change the answer was not read from the fabric and is not proven absent.",
  FABRIC_CONTRACT_NOT_EVALUABLE: "A contract filter, scope, term or flag cannot be decided from what is stored.",
  FABRIC_CONTRACT_EVIDENCE_STALE: "The contract data is too old, or comes from different reads of the fabric.",
  FABRIC_GROUP_AMBIGUOUS: "The addresses may belong to several groups, and the contracts answer differently between them.",
  FABRIC_GROUP_NOT_FOUND: "No fabric group could be found for one of the addresses.",
  FABRIC_CONTRACTS_FROM_APIC_INTENT: "The contract answer comes from what is configured on the APIC, not from the rules programmed on the switches.",
  FABRIC_GROUP_BY_ADDRESS: "The groups were found by address: which group a server really is in was not read.",
  FABRIC_REDIRECT_DIRECTION_UNPROVEN: "The redirect is not proven for this direction of the traffic.",
  FABRIC_REDIRECT_BINDING_MISSING: "The redirect does not resolve to an enrolled firewall: its device selection, policy or address is missing.",
  FABRIC_REDIRECT_BINDING_AMBIGUOUS: "The redirect addresses fit more than one firewall or interface; none is chosen.",
  FABRIC_POLICY_NOT_MODELLED: "A contract or service graph on this traffic has a shape that is not modelled, or the VRF's enforcement mode is not known.",
  PBR_HASH_SYMMETRY_UNVERIFIED: "The redirect has several destinations; which one each direction of a flow uses is not established.",
  PBR_DOWN_ACTION_PERMIT: "If the redirect destination is down, the fabric may let the traffic pass without the firewall.",
  PBR_DOWN_ACTION_BYPASS: "If the redirect destination is down, the fabric may bypass the firewall.",
  PBR_DOWN_ACTION_UNKNOWN: "What the fabric does when the redirect destination is down is not known.",
  // ---- hop reasons (routing, binding, policy)
  FIRST_MATCHING_RULE: "Decided by the first matching rule.",
  ALL_ORDERED_LAYERS_ALLOWED: "Every ordered layer allows it.",
  EXIT_VIA_DEFAULT_ROUTE: "The path leaves the known topology through a default route (0.0.0.0/0).",
  EXIT_VIA_VSX_WARP: "The route leaves through a VSX warp link; it is kept as a cloud segment until a measured fixture proves the far side.",
  ROUTE_DISCARD: "The forwarding route is a discard (blackhole) route: routing drops the packet before any rule.",
  ROUTE_ACTIVE_UNKNOWN: "The best route's active state is not recorded: whether it forwards is UNKNOWN.",
  ROUTE_SELECTION_AMBIGUOUS: "Several equally specific routes are neither all equal-cost nor separated by a known metric.",
  ROUTE_TABLE_UNPARSEABLE: "A route row could not be parsed; it might be more specific than the one used.",
  CP_ROUTE_AFTER_NAT_UNKNOWN: "Check Point: whether routing sees the pre-NAT or post-NAT destination is not collected; the two lookups differ.",
  NAT_UNKNOWN_TUPLE_UNCHANGED: "NAT was UNKNOWN here, so the packet is traced untranslated.",
  POLICY_BINDING_UNPROVEN: "No stored policy is proven to be this unit's own.",
  POLICY_BINDING_AMBIGUOUS: "More than one stored policy names this unit and context; none is provably its own.",
  POLICY_CONTEXT_UNPROVEN: "This unit's context (a Check Point VSID) has no proven policy context.",
  VIRTUAL_SYSTEM_NAME_NOT_REPORTED: "No gateway of this unit reports a virtual system name for its VSID, so no policy can be tied to it by name.",
  VIRTUAL_SYSTEM_NAME_NOT_ONE: "The virtual system name is reported by unrelated gateways or with two VSIDs, or this unit's members report different names.",
  VIRTUAL_SYSTEM_NOT_A_POLICY_TARGET: "No stored policy has a target of this virtual system's name.",
  POLICY_TIED_BY_VIRTUAL_SYSTEM_NAME: "Policy tied by the virtual system's name.",
  POLICY_INSTALLED_ONE_OF_SEVERAL: "Several policies are assigned to this firewall; the one the management reports as installed was used.",
  POLICY_SOURCE_FAILED: "The stored policy for this unit could not be read.",
  POLICY_EVALUATION_FAILED: "The rule evaluation failed on this unit.",
  STALE_OR_OUT_OF_SYNC_POLICY: "The stored policy is stale or out of sync with the gateway; the last-known rule is context only, not a verdict.",
  UNSUPPORTED_NODE_VENDOR: "This unit's vendor is not evaluated by the path engine.",
  ACTIVE_MEMBER_UNPROVEN: "Which cluster member is active is not proven; the cluster is traced as one unit.",
  RELATIONSHIP_INCONSISTENT: "The stored relationships of this unit contradict each other.",
  // ---- rule-engine reasons and caveats (A2)
  CP_ACCESS_NAT_ORDER_UNKNOWN: "Check Point: whether access rules see the pre-NAT or the post-NAT address is not established; the two evaluations disagree, so this hop is UNKNOWN.",
  APP_ID_ASSUMED: "Palo Alto application-default: matched on the application's default ports; the traffic's real App-ID is assumed, not observed.",
  PAN_LOCAL_RULES_NOT_COLLECTED: "Palo Alto: the firewall's own local rules were not collected; a Panorama post-rule decided, and a local rule in between could change it.",
  CP_IMPLIED_RULES_NOT_MODELED: "Check Point implied rules are not modelled.",
  CP_CLEANUP_NOT_COLLECTED: "Check Point: the cleanup rule was not collected; an unmatched packet's fate is not proven.",
  CP_LAYER_END_DROPS: "Check Point: no rule matched; the end of the layer drops the packet.",
  CP_LAYER_END_ACCEPTS: "Check Point: no rule matched; the end of the layer accepts the packet.",
  CP_SOURCE_NAT_ACCESS_ON_PRE_NAT: "Check Point: access rules were evaluated on the pre-NAT source.",
  EARLIER_RULE_UNRESOLVED: "An earlier rule could match but could not be resolved.",
  EVERY_POSSIBLE_RULE_ALLOWS: "Which rule matches is not certain, but every rule that could match allows.",
  INSTALL_ON_UNPROVEN: "Whether this rule is installed on this gateway is not proven.",
  LOOKUP_UNKNOWN: "The rule lookup could not decide.",
  NAT_UNKNOWN: "A NAT rule could match but could not be resolved: a translation may exist.",
  NAT_FIRST_MATCH: "First matching NAT rule in rulebase order.",
  NAT_NO_RULE_MATCHED: "No NAT rule matches: no translation.",
  TRANSLATED: "Translated.",
  NO_TRANSLATION: "No translation.",
  ORDERED_LAYER_UNKNOWN: "An ordered layer could not be decided.",
  PAN_DEFAULT_RULE_LEVELS_NOT_COLLECTED: "Palo Alto: the default rules' override levels were not collected.",
  PAN_DEFAULT_RULE_NOT_COLLECTED: "Palo Alto: no rule matched and the default rules were not collected; the vendor default is not assumed.",
  PAN_DEFAULT_RULE_OVERRIDE: "Palo Alto: decided by a collected default-rule override.",
  PAN_SECURITY_PRE_NAT_PORT: "Palo Alto: security rules were evaluated on the pre-NAT port.",
  PAN_TARGET_UNPROVEN: "Palo Alto: the rule's target selection for this firewall is not proven.",
  POLICY_SYNC_UNKNOWN: "Whether the stored policy matches the gateway is not known.",
  POST_NAT_EGRESS_ZONE_UNKNOWN: "Palo Alto: the post-NAT egress zone could not be determined.",
  SNAPSHOT_INCOMPLETE: "The policy snapshot is incomplete.",
  TARGET_CONTEXT_UNPROVEN: "The policy target's context is not proven to be this unit's.",
  UNSUPPORTED_PROTOCOL: "The protocol is not evaluated by the rule engine.",
  UNSUPPORTED_VENDOR: "The vendor is not evaluated by the rule engine.",
  ZONE_REQUIRED: "A zone is required to evaluate this rule and none is known for the hop.",
  APP_DEFAULT_PORTS_NOT_STORED: "The application's default ports are not stored: application-default cannot be matched.",
  ASA_IMPLICIT_DENY: "Cisco ASA: no access rule matched; the access list's implicit deny applies.",
  ASA_SECURITY_LEVEL_DEFAULT: "Cisco ASA: no access list applies; traffic from a higher to a lower security level is allowed by default.",
  ASA_SECURITY_LEVEL_UNPROVEN: "Cisco ASA: no access list applies and the security-level default for this direction is not proven.",
  ASA_SAME_SECURITY_INTER_DENIED: "Cisco ASA: both interfaces have the same security level and same-security traffic between interfaces is not permitted.",
  ASA_SAME_SECURITY_INTRA_DENIED: "Cisco ASA: traffic re-enters the same interface and same-security traffic within an interface is not permitted.",
  ASA_INTERFACE_UNKNOWN: "Cisco ASA: an interface or its security level is not in the stored configuration.",
  ASA_ACCESS_LIST_RESULTS: "Cisco ASA: decided by the inbound and outbound access lists together.",
  ASA_NAT_NOT_EVALUATED: "Cisco ASA: a NAT rule may translate this packet; ASA translation is not evaluated yet.",
  FGT_IMPLICIT_DENY: "FortiGate: no firewall policy matched; the VDOM's implicit deny applies.",
  FGT_INTRAZONE_UNKNOWN: "FortiGate: no firewall policy matched and a zone intrazone policy is not evaluated.",
  FGT_NAT_NOT_EVALUATED: "FortiGate: a VIP, central SNAT or policy SNAT rule may translate this packet; FortiGate translation is not evaluated yet.",
  // ---- hop NAT reasons
  NAT_NOT_COLLECTED: "Check Point: the NAT rulebase was not collected for this unit; whether a translation applies is not known, and a translation may exist.",
  NAT_COLLECTION_INCOMPLETE: "A collection failure is recorded for this unit's NAT rules: a rule that was not collected could translate this packet, so a translation may exist.",
  NAT_ORDER_UNPROVEN: "Check Point: the NAT rule numbers do not increase in the collected order, so which rule comes first is not proven; a translation may exist.",
  NAT_EARLIER_RULE_UNRESOLVED: "A NAT rule that could not be resolved might match this packet (ahead of the deciding rule, or when no resolved rule matches); a translation may exist. The rules that could match are listed.",
  NAT_AUTOMATIC_PAIR: "Check Point: two automatic NAT rules match, one translating the source and one the destination; the translation shown combines both.",
  NAT_ANALYSIS_BUDGET: "The NAT analysis reached its work limit before every rule was checked; a translation may exist.",
  NAT_UNSUPPORTED_VENDOR: "NAT is not evaluated for this unit's vendor; a translation may exist.",
  NAT_RULE_SELECTOR_UNRESOLVED: "An address or service of a NAT rule could not be resolved from the stored objects, so whether the rule matches is not decided; a translation may exist.",
  NAT_RULE_ENABLED_UNKNOWN: "Whether a NAT rule that otherwise matches is enabled is not in the stored configuration, so the rule is not decided; a translation may exist.",
  NAT_RULE_ZONE_UNKNOWN: "Palo Alto: a NAT rule's source or destination zone, or the zone of this hop, is not known, so the rule's zone condition is not decided; a translation may exist.",
  NAT_RULE_INTERFACE_UNKNOWN: "Palo Alto: a NAT rule's egress interface condition cannot be compared with this hop's egress interface; the rule is not decided and a translation may exist.",
  NAT_RULE_TYPE_UNSUPPORTED: "Palo Alto: a NAT rule is of a type that is not evaluated (not plain IPv4 NAT, or bound to an active/active device); the rule is not decided and a translation may exist.",
  NAT_TRANSLATION_NOT_EXPRESSIBLE: "A NAT rule matches but its translation cannot be expressed by the evaluator (it is not a single translated address and port of a modelled method); the translated packet is not computed.",
  CP_NAT_MANUAL_AUTOMATIC_COMBINATION_UNKNOWN: "Check Point: an automatic NAT rule and a later rule of another or unknown kind both match; how Check Point combines them is not established, so the translation is UNKNOWN.",
  CP_HIDE_NAT_SOURCE_PORT_NOT_MODELED: "Check Point: a hide NAT rule applies; the source port it assigns is not modelled.",
  PAN_NAT_BIDIRECTIONAL_REVERSE: "Palo Alto: the implicit reverse direction of a bi-directional static NAT rule may match this packet; that reverse rule is not modelled, so a translation may exist.",
  // ---- topology caveats, notes and warnings
  CLUSTER_UNCORROBORATED: "The cluster relationship rests on one member's claim; the peer has not corroborated it.",
  CLUSTER_MEMBERS_DISAGREE: "The cluster members disagree about their relationship.",
  POLICY_NOT_DELIVERED_BY_MANAGER: "The manager no longer delivers this unit's policy; the stored rules were still evaluated.",
  CONFIG_DERIVED_INTERFACES: "This unit's interfaces come from configuration, not from a runtime read.",
  MANAGEMENT_DERIVED_PREFIX: "A virtual address on this unit takes its prefix length from management configuration, not from a runtime read.",
  PBR_PRESENT: "Policy-based routing is present on this unit and is not evaluated; the route shown may not be the one used.",
  HA_ROUTE_DRIFT: "The HA members' routing tables differ.",
  RETURN_PATH_UNPROVEN: "The return walk ended before the source side without showing asymmetry: symmetry is unproven.",
  OUT_OF_STATE_DROP_LIKELY: "A stateful unit sees only one direction of the flow: an out-of-state drop is likely.",
  RETURN_NOT_COMPUTED_AT_EDGE: "The return path is not computed for a path that leaves the known topology.",
  FABRIC_REDIRECT_NOT_MODELLED: "An address of this query lies in an ACI cutover segment; the fabric redirect is not modelled, so this is the routed path before the redirect.",
  CUTOVER_SEGMENTS_UNREADABLE: "The stored ACI cutover segments could not be read, so it is not known whether an address of this query lies in one.",
  // ---- return statuses
  SYMMETRIC: "Return traffic crosses the same stateful units.",
  ASYMMETRIC: "Return traffic crosses different stateful units.",
  INCOMPLETE: "The return walk did not reach the source side.",
  NOT_COMPUTED: "Not computed.",
};

/** The one-line meaning of a code; a code the table does not know is written as it is. */
export function explain(code: string): string {
  return WORDS[code] ?? code;
}

/** Where a shared code's words name a switch, or need the load balancer's own case. */
const LOAD_BALANCER_WORDS: Readonly<Record<string, string>> = {
  ROUTING_ONLY: "This load balancer passes this traffic on by its routes: it neither allows nor denies; the firewalls on the way decide.",
  NO_FIREWALL_ON_PATH: "Only load balancers, switches, routers or fabric VRFs are on this branch: nothing on it decides whether the traffic is allowed.",
};

/** The reply's way through a load balancer, said only where the walk itself could not prove it there. */
export const LOAD_BALANCER_RETURN_UNPROVEN = "The return way is not proven: whether a reply follows the load balancer's routes or goes back where the packet came from is not read, and its routes do not prove the same way back. Check the reply's way on the load balancer.";

/** {@link explain} for a code of a load balancer hop, or of a path that has one. */
export function explainFor(code: string, loadBalancer: boolean): string {
  return (loadBalancer ? LOAD_BALANCER_WORDS[code] : undefined) ?? explain(code);
}

/** The node ids of the load balancer hops of these branches. */
export function loadBalancerNodes(branches: readonly PathBranch[]): ReadonlySet<string> {
  return new Set(branches.flatMap((b) => b.hops).filter((h) => h.node_kind === "LOAD_BALANCER").map((h) => h.node_id));
}

/**
 * The code that says how a branch ended. A branch that ended without a route on an UNKNOWN verdict can carry a more
 * specific reason than its termination (`ROUTE_TABLE_EMPTY`: nothing was collected; `ACTIVE_MEMBER_UNPROVEN`: the
 * route table was withheld). The termination alone ("no route") would read as a proven absence of a route, so the
 * specific reason is the one that is written.
 */
/** The pill of a decided verdict that rests on a set-aside fabric. */
export const ASSUMPTION_PILL = "Decided with an assumption";

/**
 * The assumption an answer rests on, one sentence per set-aside fabric with the fabric named as the device list names it
 * (masked for a masked session by the server), and one for holders of the passive site that were left out. Empty when
 * nothing was set aside.
 */
export function assumptionLines(result: Pick<PathResult, "ingress" | "branches"> & Partial<Pick<PathResult, "caveats">>): string[] {
  const named = (a: PathSetAside) => `ACI fabric ${a.hostname ?? a.node_id}${a.routing_context ? ` (VRF ${a.routing_context})` : ""}`;
  const start = (result.ingress.set_aside ?? []).map((a) =>
    `Assumption: ${named(a)} also holds the source network and has no route to the destination; it was set aside and the path starts at the firewall.`);
  const reply = result.branches.flatMap((b) => b.return_path?.set_aside ?? []).map((a) =>
    `Assumption: ${named(a)} also holds the destination network and has no route back to the source; it was set aside and the reply starts at the firewall.`);
  const passive = result.caveats?.includes("PASSIVE_SITE_HOLDER_LEFT_OUT") ? [PASSIVE_SITE_ASSUMPTION] : [];
  return [...new Set([...passive, ...start, ...reply])];
}

export function branchEndCode(branch: Pick<PathBranch, "termination" | "verdict" | "verdict_reason">): string {
  const refined = branch.verdict === "UNKNOWN" && branch.termination === "NO_ROUTE"
    && (branch.verdict_reason === "ROUTE_TABLE_EMPTY" || branch.verdict_reason === "ACTIVE_MEMBER_UNPROVEN");
  return refined ? branch.verdict_reason : branch.termination;
}

/** The hops that must resolve favourably before this hop's own evaluation counts: every earlier UNKNOWN hop of the branch. */
export function dependsOn(branch: PathBranch, hop: PathHop): number[] {
  if (hop.verdict !== "CONDITIONAL") return [];
  return branch.hops.filter((h) => h.hop_index < hop.hop_index && h.verdict === "UNKNOWN").map((h) => h.hop_index);
}

/** `#2 · RULE-DENY-01 · Local rules · deny`; an unnamed rule keeps its number. */
export function ruleLabel(rule: PathRule): string {
  const number = rule.rule_number != null ? `#${rule.rule_number}` : null;
  const name = rule.rule_name?.trim() || null;
  return [number, name, rule.section_name, rule.action].filter(Boolean).join(" · ");
}

/** At most this many skipped rules are named on a hop; the rest is "+N more". */
export const SKIPPED_EXPIRED_NAMED = 10;

export interface SkippedExpiredNote {
  /** `N rule(s) skipped: every schedule they use had ended as of` -- the instant follows it. */
  readonly lead: string;
  readonly asOf: string | null;
  readonly named: readonly string[];
  /** Rules counted in the total that are not named (past the cap, or withheld from a caller without policy_read). */
  readonly more: number;
  readonly total: number;
}

/**
 * The line a hop prints when its policy evaluation left out rules whose every schedule had ended (PO decision 2026-12-01
 * 08:25 item 8). `null` = nothing was skipped, so nothing is printed. The count is the server's full total, never the
 * length of the capped list; a rule without identity (withheld) is counted, not named.
 */
export function skippedExpiredNote(hop: Pick<PathHop, "skipped_expired_rules" | "skipped_expired_total" | "skipped_expired_as_of">): SkippedExpiredNote | null {
  const rows = hop.skipped_expired_rules ?? [];
  const total = Math.max(hop.skipped_expired_total ?? 0, rows.length);
  if (total <= 0) return null;
  const named = rows.filter((r) => r.rule_identity === undefined).slice(0, SKIPPED_EXPIRED_NAMED).map((r) => {
    const number = r.rule_number != null ? `#${r.rule_number}` : null;
    return [number, r.rule_name?.trim() || null].filter(Boolean).join(" · ");
  });
  return { lead: `${total} rule(s) skipped: every schedule they use had ended as of`, asOf: hop.skipped_expired_as_of ?? null, named, more: total - named.length, total };
}

/** Said under a deciding rule whose schedule is not active (or not readable): the verdict is conditional on the schedule. Fixed text, no probability. */
export const TIME_LIMITED_VERDICT_SENTENCE = "This rule is time-limited; the verdict holds only while its schedule is active.";

/** `2026-12-13 02:00 UTC` for the instant the rules' schedules were judged at; null when there is none or it does not read (never today's time). */
export function ruleTimeAsOfText(iso: string | null | undefined): string | null {
  if (!iso) return null;
  const time = Date.parse(iso);
  return Number.isNaN(time) ? null : `${new Date(time).toISOString().slice(0, 16).replace("T", " ")} UTC`;
}

/**
 * The time line under a rule a hop names (deciding or could match): the words of the Policy lookup's line
 * ({@link lookupRuleTimeLine}) on the rule's `time_status`, end and zone caveat, then "as of" the instant the hop judged them at.
 * `null` for a rule with no time limit (the server sends none of the keys), so a permanent rule gains no line.
 */
export function pathRuleTimeLine(rule: PathRule, asOf: string | null | undefined): string | null {
  if (rule.time_status === undefined) return null;
  return lookupRuleTimeLine({
    timeStatus: rule.time_status, expiring: rule.expiring ?? false, timeStatusReason: rule.time_status_reason,
    schedules: rule.schedules ? [...rule.schedules] : [],
  }, ruleTimeAsOfText(asOf));
}

/** Whether a deciding rule's verdict is conditional on its schedule: not active now (not yet, or its state is not readable). */
export function decidingRuleScheduleConditional(rule: PathRule | null | undefined): boolean {
  return rule?.time_status === "upcoming" || rule?.time_status === "unknown";
}

/** A decided hop whose rule is not in the body: the server withheld it (fail-closed rule map, or a masked view). */
export function ruleWithheld(verdict: string, rule: PathRule | null | undefined, reason?: string): boolean {
  // Allowed whichever rule matches: no rule is named because none is proven to decide, not because one is hidden.
  if (reason === "EVERY_POSSIBLE_RULE_ALLOWS") return false;
  return (verdict === "ALLOWED" || verdict === "DENIED") && !rule;
}

export type PathFailureKind = "not_built" | "refused" | "busy" | "rate_limited" | "audit" | "invalid" | "restricted" | "offline" | "error";

export interface PathFailure {
  readonly kind: PathFailureKind;
  readonly code: string | null;
  readonly status: number;
}

/** The server's refusal, classified by status and code; nothing about the inputs is echoed back (the codes never carry a value). */
export function classifyPathFailure(error: unknown): PathFailure {
  const failure = (error ?? {}) as Partial<ApiError>;
  const status = typeof failure.status === "number" ? failure.status : -1;
  const body = failure.body ?? {};
  const code = typeof body.code === "string" ? body.code : typeof body.error === "string" ? body.error : null;
  if (status === 0) return { kind: "offline", code: code ?? "TIMEOUT", status };
  if (status === 403) return { kind: "restricted", code, status };
  if (status === 409 && code === "TOPOLOGY_NOT_BUILT") return { kind: "not_built", code, status };
  if (status === 422 && code === "PSEUDONYM_REFUSED") return { kind: "refused", code, status };
  if (status === 429) return { kind: "rate_limited", code: code ?? "PATH_QUERY_RATE_LIMIT", status };
  if (status === 503 && code === "POLICY_BUSY") return { kind: "busy", code, status };
  if (status === 503 && code === "AUDIT_UNAVAILABLE") return { kind: "audit", code, status };
  if (status === 400) return { kind: "invalid", code: code ?? "INVALID_REQUEST", status };
  return { kind: "error", code, status };
}

const IPV4_HOST = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

export interface PathFormValues {
  readonly src: string;
  readonly dst: string;
  readonly protocol: "tcp" | "udp";
  readonly port: string;
  readonly ingressNode: string;
  readonly ingressInterface: string;
  readonly edge: boolean;
}

/** What the query is still waiting for, in field order; empty when it can be sent (the same syntax the server checks). */
export function pathFormMissing(values: PathFormValues): string[] {
  const missing: string[] = [];
  if (!values.src.trim()) missing.push("a source");
  else if (!IPV4_HOST.test(values.src.trim())) missing.push("an IPv4 source host (no prefix)");
  if (!values.dst.trim()) missing.push("a destination");
  else if (!IPV4_HOST.test(values.dst.trim())) missing.push("an IPv4 destination host (no prefix)");
  const port = Number(values.port);
  if (!values.port.trim()) missing.push("a port");
  else if (!Number.isInteger(port) || port < 1 || port > 65535) missing.push("a port between 1 and 65535");
  if (values.ingressInterface.trim() && !values.ingressNode.trim()) missing.push("the ingress unit of that interface");
  return missing;
}
