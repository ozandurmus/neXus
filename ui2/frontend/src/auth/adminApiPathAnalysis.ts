import { call } from "./adminApi";
import type { PolicySchedule } from "../modules/policy/api";

// ---- Path analysis (PATH_ANALYSIS_DESIGN.md §5, stage A5a API / A5b screen) ------------------------------------------

/** The query body of `POST /api/v2/path-analysis/query`: IPv4 hosts, tcp or udp, a destination port, an optional ingress hint. */
export interface PathQueryRequest {
  readonly src: string;
  readonly dst: string;
  readonly protocol: "tcp" | "udp";
  readonly port: number;
  readonly ingress_node_id?: string;
  readonly ingress_interface_name?: string;
  readonly edge_mode?: boolean;
}

export interface PathTuple { readonly src: string; readonly dst: string; readonly protocol: string; readonly port: number }
export interface PathEndpoint {
  readonly attachment_id: string | null;
  readonly segment_id: string | null;
  readonly interface_name: string | null;
  readonly zone: string | null;
}
export interface PathRoute {
  readonly route_id: string;
  readonly destination: string;
  readonly next_hop: string | null;
  readonly interface_name: string | null;
  readonly protocol: string;
  readonly next_hop_kind: string | null;
  readonly ecmp_branch: boolean;
}
export interface PathRule {
  readonly rule_id: string | null;
  readonly rule_number: number | null;
  readonly rule_name: string | null;
  readonly section_id: string | null;
  readonly section_name: string | null;
  readonly action: string | null;
  readonly lookup_reason?: string;
  readonly path_reason?: string;
  /** Only on a rule with a time limit (absent = no limit): the state the lookup judged at the hop's `rule_time_as_of`. Closed words, no name. */
  readonly time_status?: "active" | "upcoming" | "expired" | "unknown";
  readonly expiring?: boolean;
  /** "TIMEZONE_UNKNOWN" when `time_status` is "unknown" only because the device time zone is not stored. */
  readonly time_status_reason?: "TIMEZONE_UNKNOWN";
  readonly schedules?: readonly PolicySchedule[];
}
export interface PathNat {
  readonly nat_status: string;
  readonly nat_reason: string;
  readonly applied: boolean;
  readonly nat_rules: readonly PathRule[];
  readonly nat_undecidable_rules: readonly PathRule[];
}
export interface PathSecurity {
  readonly security_verdict: string;
  readonly security_reason: string;
  readonly deciding_rule: PathRule | null;
  readonly undecidable_rules: readonly PathRule[];
}
/** A rule the hop's access evaluation left out as proven expired: identity, or only the withheld marker for a caller without policy_read. */
export interface PathSkippedRule {
  readonly rule_id?: string | null;
  readonly rule_number?: number | null;
  readonly rule_name?: string | null;
  readonly rule_identity?: string;
}
/** One candidate group pair of a fabric hop; the groups are stored pseudonym labels. */
export interface PathFabricPair {
  readonly source_group: string;
  readonly destination_group: string;
  readonly answer: string;
  readonly reason: string | null;
}
/** What the fabric's contracts let through at one entry into a fabric VRF (PERMITTED / BLOCKED / PARTLY / UNKNOWN). */
export interface PathFabricContracts {
  readonly answer: string;
  readonly reason: string | null;
  /** The kinds of construct that are not proven absent (closed words). */
  readonly not_read: readonly string[];
  /** The first pairs only; `pair_count` is every pair asked. */
  readonly pairs: readonly PathFabricPair[];
  readonly pair_count: number;
}
export interface PathHop {
  readonly hop_index: number;
  readonly node_id: string;
  readonly node_kind: string;
  readonly vendor: string;
  readonly context: string;
  readonly routing_context: string | null;
  readonly device_id: string | null;
  readonly ingress: PathEndpoint;
  readonly egress: PathEndpoint;
  readonly packet_in: PathTuple | null;
  readonly packet_out: PathTuple | null;
  readonly route: PathRoute | null;
  readonly nat: PathNat | null;
  readonly security: PathSecurity | null;
  readonly post_nat_security: PathSecurity | null;
  /** Rules skipped because every schedule they use had ended (capped list, full count, instant judged at); absent = none reported. */
  readonly skipped_expired_rules?: readonly PathSkippedRule[];
  readonly skipped_expired_total?: number;
  readonly skipped_expired_as_of?: string | null;
  /** The instant the rules' time state (`time_status`) was judged at; null/absent = none reported, so no "as of" is printed. */
  readonly rule_time_as_of?: string | null;
  readonly policy_stale: boolean;
  readonly policy_collected_at: string | null;
  /** Only where the installed one of several assigned policies was used: when the management's list saying so was read. */
  readonly policy_installed_list_collected_at?: string;
  readonly own_verdict: string;
  readonly verdict: string;
  readonly verdict_reason: string;
  readonly reasons: readonly string[];
  readonly caveats: readonly string[];
  readonly notes: readonly string[];
  readonly flags: readonly string[];
  /** Switch (`node_kind` ROUTER), fabric (FABRIC_VRF) and load balancer hops only: the name the device list shows and when its routes were read. */
  readonly hostname?: string | null;
  readonly evidence_collected_at?: string | null;
  /** Only a load balancer hop answered by a pair: the second unit. */
  readonly paired_unit?: { readonly device_id?: string | null; readonly hostname?: string | null; readonly evidence_collected_at?: string | null };
  /** Only a fabric hop whose contracts were asked (contract evaluation on); it takes no part in any verdict. */
  readonly fabric_contracts?: PathFabricContracts;
}
export interface PathReturnHop {
  readonly hop_index: number;
  readonly node_id: string;
  readonly src: string;
  readonly dst: string;
  readonly reverse_translated: boolean;
  readonly route: PathRoute | null;
  readonly egress: PathEndpoint;
  readonly reasons: readonly string[];
  readonly device_id?: string | null;
  readonly hostname?: string | null;
  readonly evidence_collected_at?: string | null;
}
export interface PathReturnBranch { readonly termination: string; readonly return_status: string; readonly hops: readonly PathReturnHop[] }
/** A fabric without a route to the other end, not taken as a start next to a firewall: the answer's assumption. */
export interface PathSetAside extends PathIngressCandidate {
  readonly routing_context: string | null;
  readonly device_id?: string | null;
  readonly hostname?: string | null;
  readonly evidence_collected_at?: string | null;
}
export interface PathReturnPath { readonly return_status: string; readonly return_reason: string; readonly branches: readonly PathReturnBranch[]; readonly set_aside?: readonly PathSetAside[] }
export interface PathBranch {
  readonly branch_id: string;
  readonly verdict: string;
  readonly verdict_reason: string;
  readonly termination: string;
  readonly blocking_hop_index: number | null;
  readonly caveats: readonly string[];
  readonly warnings: readonly string[];
  readonly hops: readonly PathHop[];
  readonly return_path: PathReturnPath;
}
export interface PathHopRef { readonly branch_id: string; readonly hop_index: number }
export interface PathIngressCandidate { readonly node_id: string; readonly attachment_id: string | null; readonly segment_id: string | null }
export interface PathResult {
  readonly status: "COMPUTED";
  readonly snapshot_id: string;
  readonly computed_at: string;
  readonly query: {
    readonly src: string; readonly dst: string; readonly protocol: string; readonly port: number;
    readonly ingress_node_id: string | null; readonly ingress_interface_name: string | null; readonly edge_mode: boolean;
  };
  readonly verdict: string;
  readonly verdict_reason: string;
  readonly plain: boolean;
  readonly caveats: readonly string[];
  readonly warnings: readonly string[];
  readonly ecmp_truncated: boolean;
  readonly asymmetric: boolean;
  readonly blocking_hop: PathHopRef | null;
  readonly ingress: { readonly ingress_mode: string; readonly ingress_status: string; readonly candidates: readonly PathIngressCandidate[]; readonly set_aside?: readonly PathSetAside[] };
  readonly executive_summary: {
    readonly headline: string;
    readonly blocking_hops: readonly PathHopRef[];
    readonly unknown_hops: readonly PathHopRef[];
    readonly asymmetry_detected: boolean;
    readonly ecmp_branch_count: number;
    readonly ecmp_truncated: boolean;
    readonly freshness_status: string;
  };
  readonly branches: readonly PathBranch[];
  readonly limitations: string;
}

/**
 * One path query. Nothing is stored on the client; the server writes one masked audit row per query (D-2). Refusals keep
 * `call`'s error shape: 400 `INVALID_REQUEST`, 409 `TOPOLOGY_NOT_BUILT`, 422 `PSEUDONYM_REFUSED`, 429
 * `PATH_QUERY_RATE_LIMIT`, 503 `POLICY_BUSY` (`error`) or `AUDIT_UNAVAILABLE` (`code`).
 */
export const queryPath = (request: PathQueryRequest) => call<PathResult>("/api/v2/path-analysis/query", "POST", request);

/** The answer of `POST /api/v2/topology/rebuild`: the topology was built from the stored inventory; the header describes it. */
export interface TopologyRebuildResponse {
  readonly status: "BUILT";
  readonly snapshot?: Readonly<Record<string, unknown>>;
}

/**
 * One topology rebuild from the stored inventory (PATH_ANALYSIS_DESIGN.md §5; no device is contacted). Security
 * Administrator only; refusals keep `call`'s error shape: 401 `UNAUTHENTICATED`, 403 `WRONG_ROLE`, 409
 * `TOPOLOGY_REBUILD_IN_PROGRESS`, 422 `TOPOLOGY_INPUT_TOO_LARGE`.
 */
export const rebuildTopology = () => call<TopologyRebuildResponse>("/api/v2/topology/rebuild", "POST");

export interface TopologyNodeView {
  readonly node_id: string;
  readonly node_kind: string;
  readonly vendor: string;
  readonly cluster_member_ref?: string | null;
  readonly context?: string | null;
  readonly routing_context?: string | null;
  readonly active_member_device_id?: string | null;
  readonly flags?: readonly string[];
}
export interface TopologySegmentView {
  readonly segment_id: string;
  readonly segment_kind: string;
  readonly network: string | null;
  readonly override_id?: string | null;
}
export interface TopologyAttachmentView {
  readonly attachment_id: string;
  readonly node_id: string;
  readonly segment_id: string;
  readonly interface_name: string | null;
  readonly address: string | null;
  readonly address_role?: string | null;
  readonly zone: string | null;
  readonly corroborated?: boolean;
  readonly source?: string;
  readonly evidence_grade?: string | null;
}
/** Counts of one built topology (header and body use the same keys); every key is optional so an unknown shape stays UNKNOWN. */
export interface TopologyCountsView {
  readonly devices?: number;
  readonly nodes?: number;
  readonly segments?: number;
  readonly attachments?: number;
  readonly conflicts?: number;
  readonly overrides_applied?: number;
  readonly overrides_unmatched?: number;
}
/** The header of one stored build (`latest_snapshot`): what the newest stored topology was built from, not the held one. */
export interface TopologySnapshotHeaderView {
  readonly snapshot_id?: string;
  readonly built_at?: string;
  readonly counts?: TopologyCountsView;
  readonly conflicts_stored?: number;
}
/** One conflict the builder refused to guess (TOPOLOGY_CONFLICTS_GUIDE section 3): `resolution` is `OPEN` or `OVERRIDDEN`. */
export interface TopologyConflictView {
  readonly conflict_id: string;
  readonly conflict_kind: string;
  readonly resolution: "OPEN" | "OVERRIDDEN" | string;
  readonly device_id?: string | null;
  readonly peer_device_id?: string | null;
  readonly context?: string | null;
  readonly network?: string | null;
  readonly override_id?: string | null;
  readonly node_ids?: readonly string[];
}
export interface TopologySnapshotView {
  readonly status: "BUILT" | "NOT_BUILT" | string;
  readonly snapshot_id?: string;
  readonly built_at?: string;
  readonly nodes: readonly TopologyNodeView[];
  readonly segments: readonly TopologySegmentView[];
  readonly attachments: readonly TopologyAttachmentView[];
  readonly counts?: TopologyCountsView;
  readonly conflicts?: readonly TopologyConflictView[];
  readonly latest_snapshot?: TopologySnapshotHeaderView | null;
  readonly held_is_latest?: boolean;
}

/** Reads the held topology (`GET /api/v2/topology`, masked for aiview) to resolve neighbour segments attached to path nodes. */
export const getTopology = () => call<TopologySnapshotView>("/api/v2/topology", "GET");

export interface TopologyExitView {
  readonly address: string;
  readonly network?: string | null;
  readonly route_count: number;
  readonly firewall_count: number;
  readonly default_route: boolean;
  readonly vsx_link: boolean;
  readonly share_percent: number;
}
export interface TopologyExitsResponse {
  readonly status: "BUILT" | "NOT_BUILT" | string;
  readonly built_at?: string;
  readonly total_addresses?: number;
  readonly total_routes?: number;
  readonly unplaced_routes?: number;
  readonly units_without_routes?: number;
  readonly devices_without_inventory?: number;
  readonly exits: readonly TopologyExitView[];
}

/** Reads the next-hop addresses no known device holds (`GET /api/v2/topology/exits`, masked for aiview). */
export const getTopologyExits = () => call<TopologyExitsResponse>("/api/v2/topology/exits", "GET");

export interface TopologyOverrideEnd {
  readonly device_id?: string | null;
  readonly context?: string | null;
  readonly interface_name?: string | null;
}
/**
 * One operator link override (`GET /api/v2/topology/overrides`). `override_status` is `APPLIED`, `NO_EFFECT` or `NO_MATCH`
 * from the held graph, else `REVOKED` or `PENDING_REBUILD`. `override_note` and `created_by` are sent only to an
 * unmasked caller.
 */
export interface TopologyOverrideView {
  readonly override_id: string;
  readonly override_action: string;
  readonly link_kind?: string | null;
  readonly a?: TopologyOverrideEnd | null;
  readonly b?: TopologyOverrideEnd | null;
  readonly assumed_subnet?: string | null;
  readonly reason_code?: string | null;
  readonly created_at?: string | null;
  readonly revoked_at?: string | null;
  readonly orphaned?: boolean;
  readonly override_status: "APPLIED" | "NO_EFFECT" | "NO_MATCH" | "REVOKED" | "PENDING_REBUILD" | string;
  readonly no_match_reason?: string | null;
  readonly override_note?: string | null;
  readonly created_by?: string | null;
}
export interface TopologyOverridesResponse { readonly overrides: readonly TopologyOverrideView[] }

/** Reads every stored link override with its status against the held topology (`GET /api/v2/topology/overrides`). */
export const getTopologyOverrides = () => call<TopologyOverridesResponse>("/api/v2/topology/overrides", "GET");

/**
 * Revokes one override (`POST /api/v2/topology/overrides/{id}/revoke`, no body; Security Administrator only). The held
 * topology changes only at the next rebuild. Refusals keep `call`'s error shape: 401 `UNAUTHENTICATED`, 403 `WRONG_ROLE`,
 * 404 `OVERRIDE_NOT_FOUND`, 409 `OVERRIDE_ALREADY_REVOKED`.
 */
export const revokeTopologyOverride = (overrideId: string) =>
  call<{ readonly override_id: string; readonly override_status: string }>(
    `/api/v2/topology/overrides/${encodeURIComponent(overrideId)}/revoke`, "POST");

// ---- Path analysis stage A6: real-environment validation of a computed result ---------------------------------------

/** One vendor matcher's outcome on one hop: enums and a reason code only, never the device's answer. */
export interface PathValidationCheck {
  /** `CP_ROUTE`, `PAN_FIB`, `PAN_SECURITY` or `PAN_NAT`. */
  readonly check: string;
  readonly result: "MATCH" | "MISMATCH" | "NOT_EVALUABLE" | string;
  readonly reason: string;
}
export interface PathValidationHop {
  readonly ordinal: number;
  readonly branch_id: string;
  readonly hop_index: number;
  readonly node_id: string;
  readonly vendor: string;
  readonly device_id: string | null;
  readonly job_id: string | null;
  readonly job_state: string | null;
  /** `PENDING` while the device job runs; then `MATCH`, `MISMATCH` or `NOT_EVALUABLE`. */
  readonly result: "PENDING" | "MATCH" | "MISMATCH" | "NOT_EVALUABLE" | string;
  readonly checks: readonly PathValidationCheck[];
  readonly reasons: readonly string[];
  readonly evaluated_at: string | null;
}
/**
 * `POST /api/v2/path-analysis/validate` (202) and `GET /api/v2/path-analysis/validate/{id}`: the recorded state of one
 * verification. `result` is `MISMATCH` when any hop mismatches, else `PENDING` while any hop waits, else `MATCH` when
 * any hop matched, else `NOT_EVALUABLE`. Only the first `MAX_HOPS` unit hops of one branch are asked; the rest are
 * counted in `hops_not_validated`.
 */
export interface PathValidation {
  readonly validation_id: string;
  readonly submitted_at: string;
  readonly topology_snapshot_id: string;
  readonly path_verdict: string;
  readonly result: "PENDING" | "MATCH" | "MISMATCH" | "NOT_EVALUABLE" | string;
  readonly hops_not_validated: number;
  readonly hops: readonly PathValidationHop[];
  readonly limitations: string;
}

/** The server's per-request hop cap (`PathValidation.MAX_HOPS`): one job per hop, at most this many. */
export const PATH_VALIDATION_MAX_HOPS = 4;

/**
 * Asks the devices of one computed path to confirm it. The body is the path query itself (the server computes the path
 * again; the browser names no command, device, context, zone or rule) plus the branch to verify when the route splits.
 * Refusals keep `call`'s error shape: 400 `INVALID_REQUEST`, 403, 404 `BRANCH_NOT_FOUND`, 409 `TOPOLOGY_NOT_BUILT` or
 * `OUTSIDE_JOB_WINDOW`, 422 `PSEUDONYM_REFUSED`, 429 `PATH_VALIDATION_RATE_LIMIT`, 503 `POLICY_BUSY` or `AUDIT_UNAVAILABLE`.
 */
export const validatePath = (request: PathQueryRequest, branchId?: string) =>
  call<PathValidation>("/api/v2/path-analysis/validate", "POST", branchId ? { ...request, branch_id: branchId } : request);
export const getPathValidation = (validationId: string) =>
  call<PathValidation>(`/api/v2/path-analysis/validate/${encodeURIComponent(validationId)}`, "GET");

// ---- Network map: the bounded drawing of the held topology ----------------------------------------------------------

export interface TopologyMapMember {
  readonly device_id: string;
  readonly hostname: string | null;
  readonly ha_role?: string | null;
  readonly collected_at: string | null;
}
export interface TopologyMapNode extends TopologyNodeView {
  readonly members: readonly TopologyMapMember[];
  readonly route_count: number;
}
export interface TopologyMapNetwork extends TopologySegmentView {
  readonly node_ids: readonly string[];
}
export interface TopologyMapLink {
  readonly node_id: string;
  readonly segment_id: string;
  readonly interface_name: string | null;
  readonly address: string | null;
  readonly zone: string | null;
}
export interface TopologyMapExit extends TopologyExitView {
  readonly segment_id: string;
  readonly node_ids: readonly string[];
}
export interface TopologyMapCounts {
  readonly devices: number;
  readonly devices_without_inventory: number;
  readonly units: number;
  readonly networks: number;
  readonly exits: number;
  readonly units_without_routes: number;
  readonly unplaced_routes: number;
  /** The two totals above split by reason; absent from an older server. */
  readonly units_without_routes_by_reason?: readonly TopologyReasonCount[];
  readonly unplaced_routes_by_reason?: readonly TopologyReasonCount[];
  readonly units_without_collected_at: number;
  readonly oldest_collected_at: string | null;
  /** Only when load balancers are part of the map (server setting). */
  readonly load_balancers?: TopologyLoadBalancerCounts;
}
/** One reason's share of a total: `count` of it, over `units` units, of which at most 20 are listed in `node_ids`. */
export interface TopologyReasonCount {
  readonly reason_code: string;
  readonly count: number;
  readonly units: number;
  readonly node_ids: readonly string[];
}
export interface TopologyLoadBalancerCounts {
  readonly entered: number;
  readonly not_entered: number;
  readonly not_entered_by_reason: Readonly<Record<string, number>>;
  readonly missing_classes: Readonly<Record<string, number>>;
  readonly next_hop_addresses_held_by_two: number;
  readonly answered_together: number;
}
/** What stands between the firewalls, when path records or a device read say so (`middle` of the map answer). */
export interface TopologyMiddleDevice {
  readonly id: string;
  readonly kind: "switch" | "router" | "aci" | "load_balancer" | "other" | string;
  readonly vendor: string;
  readonly name: string;
  readonly members: readonly string[];
  /** Several hops drawn as one object: a drawing choice, not a proven pair. */
  readonly shown_together: boolean;
  readonly site: string | null;
  readonly evidence: "PATH_RECORDS" | "DEVICE_READ" | string;
  readonly records: number;
  readonly read_at: string | null;
  /** What attaches it to the drawing; absent from an older server. */
  readonly attached_by?: "NETWORK" | "DEFAULT_GATEWAY" | null;
  /** Point-to-point ends whose other side no read device holds; absent from an older server. */
  readonly unread_links?: number;
}
/** One such end. `other_addresses`: the far side's address where the network or a next hop says it. */
export interface TopologyUnreadLink {
  readonly device_id: string;
  readonly address: string;
  readonly network: string;
  readonly other_addresses: readonly string[];
}
export interface TopologyMiddleGateway {
  readonly id: string;
  readonly device_id: string;
  readonly address: string;
  readonly network: string | null;
  /** A public address. */
  readonly outside: boolean;
  readonly records: number;
  /** Records that name another device for this gateway. */
  readonly against: number;
  /** "DEVICE_READ", "PATH_RECORDS", or "NONE" for a gateway with no known device; absent on an older server. */
  readonly evidence?: string;
}
export interface TopologyMiddleAttachment {
  readonly gateway_id: string;
  readonly node_id: string;
  readonly address: string | null;
  readonly other_addresses: readonly string[];
  readonly interface_name: string | null;
  readonly route_count: number;
  readonly default_route: boolean;
}
export interface TopologyMiddle {
  readonly status: "BUILT" | "NONE" | string;
  readonly records: number;
  readonly oldest_record_at: string | null;
  readonly newest_record_at: string | null;
  readonly devices: readonly TopologyMiddleDevice[];
  readonly gateways: readonly TopologyMiddleGateway[];
  readonly attachments: readonly TopologyMiddleAttachment[];
  /** `a` is a middle id, `b` a middle id or a map node id. */
  readonly links: readonly {
    readonly a: string;
    readonly b: string;
    readonly records: number;
    /** Connected networks both hold an address in, and where the link comes from; absent from an older server. */
    readonly shared_networks?: number;
    readonly evidence?: "PATH_RECORDS" | "DEVICE_READ" | string;
  }[];
  /** Read switches that are not drawn, in the shape of `devices`; absent from an older server, as `unread_links`. */
  readonly other_switches?: readonly TopologyMiddleDevice[];
  readonly unread_links?: readonly TopologyUnreadLink[];
  readonly unit_sites: readonly { readonly node_id: string; readonly site: string }[];
  readonly standby_copies: readonly {
    readonly node_ids: readonly string[];
    readonly of_node_ids: readonly string[];
    readonly same_addresses: number;
    readonly addresses: number;
  }[];
  /** A read device stands on a map network with this address of its own; absent on an older server, as the next two. */
  readonly networks_of?: readonly {
    readonly device_id: string;
    readonly network_id: string;
    readonly address: string;
    readonly evidence: string;
    readonly floating: boolean;
    readonly management?: boolean;
  }[];
  /** Next hops of the read devices' own routes; `holder_id` is a middle id, a map node id, or null: not known. */
  readonly next_hops?: readonly {
    readonly device_id: string;
    readonly address: string;
    readonly holder_id: string | null;
    readonly default: boolean;
  }[];
  /** Read devices by kind: `read` is `drawn` plus the counts of `not_drawn`, keyed by a closed reason. */
  readonly coverage?: readonly {
    readonly kind: string;
    readonly read: number;
    readonly drawn: number;
    readonly not_drawn: Readonly<Record<string, number>>;
    /** Of those read, how many have a known link to a firewall or a device. */
    readonly linked?: number;
  }[];
  readonly cut: {
    readonly devices: number; readonly gateways: number; readonly attachments: number; readonly links: number;
    readonly networks_of?: number; readonly next_hops?: number; readonly other_switches?: number; readonly unread_links?: number;
  };
}
export interface TopologyMapResponse {
  readonly status: "BUILT" | "NOT_BUILT" | string;
  readonly snapshot_id?: string;
  readonly built_at?: string;
  readonly counts?: TopologyMapCounts;
  readonly cut?: { readonly units: number; readonly networks: number; readonly links: number; readonly exits: number };
  readonly nodes: readonly TopologyMapNode[];
  readonly networks: readonly TopologyMapNetwork[];
  readonly links: readonly TopologyMapLink[];
  readonly exits: readonly TopologyMapExit[];
  /** Absent on an older server. */
  readonly middle?: TopologyMiddle;
}
export interface TopologyMapRoute {
  readonly destination: string;
  readonly next_hop: string | null;
  readonly interface_name: string | null;
  readonly protocol: string;
  readonly next_hop_kind: string | null;
  readonly active: boolean | null;
}
export interface TopologyMapRoutesResponse {
  readonly snapshot_id: string;
  readonly node_id: string;
  readonly total: number;
  readonly cut: number;
  readonly routes: readonly TopologyMapRoute[];
}

/** The Network map's drawing (`GET /api/v2/topology/map`, bounded, masked for aiview). */
export const getTopologyMap = () => call<TopologyMapResponse>("/api/v2/topology/map", "GET");
/** One unit's routes (`GET /api/v2/topology/map/nodes/{id}/routes`); an id of an older snapshot answers 404. */
export const getTopologyMapRoutes = (nodeId: string) =>
  call<TopologyMapRoutesResponse>(`/api/v2/topology/map/nodes/${encodeURIComponent(nodeId)}/routes`, "GET");
