/**
 * Devices (inventory, management tree, enrollment confirmation, lifecycle, HTTPS trust): this module's API client
 * (ui2/MODULE_MAP.yaml; FABLE_MODULE_INDEPENDENCE_REVIEW_2026_12_02.md section 3.3).
 * Split out of adminApi.ts unchanged; adminApi.ts re-exports this file, so existing importers keep working.
 */
import { DEVICES_STALE_MS, call, invalidateDevicesAfter, readSharedCache } from "../../auth/apiClient";

/**
 * Device enrollment (NXS-LOCAL-0157). `add-single` (platform-shared module) is the one write path;
 * every other function here is a read against a device the backend already
 * knows about. `job.state` is a C2 job state machine -- callers must treat
 * an unrecognized value as `OUTCOME_UNKNOWN`-shaped rather than throwing.
 */
export type Vendor = "check_point" | "palo_alto" | "infoblox" | "radware" | "bluecoat" | "cisco_asa" | "fortinet" | "pulse_secure" | "citrix_adc";

export interface JobView {
  readonly job_id: string;
  readonly state: string;
  readonly outcome: string | null;
  readonly terminal_reason: string | null;
}

export interface DeviceFacts {
  readonly hostname: string | null;
  readonly model: string | null;
  readonly software_version: string | null;
  readonly ha_role: string | null;
}

/** V77 onboarding flow (DEVICE_ONBOARDING_FLOW_CONTRACT): identity, then inventory, then configuration. */
export interface OnboardingView {
  readonly state: "RUNNING" | "COMPLETED" | "STOPPED";
  readonly step: "identity" | "inventory" | "configuration";
  readonly step_number: number;
  readonly step_total: number;
  readonly step_job_id: string | null;
  readonly reason: string | null;
  /** Steps this vendor/role has no read for, "step:CODE". */
  readonly skipped: readonly string[];
  readonly source: string;
  readonly started_at: string | null;
  readonly completed_at: string | null;
}

export function retryOnboarding(deviceId: string): Promise<{ admitted: boolean; step: string; job_id: string }> {
  return invalidateDevicesAfter(call(`/devices/${encodeURIComponent(deviceId)}/onboarding/retry`, "POST", {}));
}

export interface DeviceDetail {
  readonly device_id: string;
  readonly vendor_hint: string;
  readonly enrollment_state: string;
  readonly disabled: boolean;
  readonly facts: DeviceFacts | null;
  readonly peer_follow_outcome: "NONE" | "CORROBORATED" | "NOT_CONFIRMED" | null;
  readonly peer_follow_reason: string | null;
  readonly identity_mismatch_state: "NONE" | "OPEN";
  readonly cluster_member_ref: string | null;
  readonly job: JobView | null;
  /** null for a device added before the flow existed (treated as onboarded). */
  readonly onboarding?: OnboardingView | null;
  /**
   * V401: a name declared at registration (e.g. from the Tufin device list), present only while the device reports no hostname of
   * its own. Presentation only, never an identity; masked for aiview like a hostname. `name_basis` says which name the row carries.
   */
  readonly declared_name?: string | null;
  readonly declared_name_source?: string | null;
  readonly name_basis?: "observed" | "declared" | null;
  readonly identity_check?: IdentityCheckView;
}

/**
 * What "Identity verified" rests on (PO decision 2026-10-18): the worker's last comparison of the SSH host key or HTTPS
 * certificate the device presented with the fingerprint pinned for it. VERIFIED matched; MISMATCH did not match (or the
 * device's recorded first-contact identity is in conflict); NOT_VERIFIED means no comparison is on record (never
 * compared, pinned on first use, or a transport with no pin). A verdict and a time, never a fingerprint.
 */
export interface IdentityCheckView {
  readonly state: "VERIFIED" | "MISMATCH" | "NOT_VERIFIED";
  readonly basis: "SSH_HOST_KEY" | "HTTPS_CERTIFICATE" | "RECORDED_IDENTITY" | "NONE";
  /** The newest connection pinned the fingerprint itself, so there was nothing to compare yet. */
  readonly first_use: boolean;
  readonly checked_at: string | null;
}

export interface DeviceSummary {
  readonly device_id: string;
  readonly role?: string;
  readonly vendor_hint: string;
  readonly backup_receiver_supported?: boolean;
  readonly enrollment_state: string;
  readonly hostname: string | null;
  /**
   * V401: a name declared at registration (e.g. from the Tufin device list), present only while the device reports no hostname of
   * its own. Presentation only, never an identity; masked for aiview like a hostname. `name_basis` says which name the row carries.
   */
  readonly declared_name?: string | null;
  readonly declared_name_source?: string | null;
  readonly name_basis?: "observed" | "declared" | null;
  readonly model: string | null;
  readonly software_version: string | null;
  readonly ha_role: string | null;
  readonly cluster_member_ref: string | null;
  readonly ha_peer_unconfirmed?: boolean;
  /** Present only when this device has a stored pair claim: one side's word, with the time a read last recorded it. */
  readonly ha_pair_claim?: import("../../contracts/dtos").PairClaimDto | null;
  readonly latest_job_state?: string | null;
  readonly latest_job_type?: string | null;
  readonly latest_job_terminal_reason?: string | null;
  readonly virtual_systems?: string | null;
  readonly management_ip?: string | null;
  readonly ip_addresses?: string | null;
  readonly backup_target?: boolean;
  /** Platform identity facts (V46); null = not collected, and the screen says UNKNOWN. */
  readonly serial_number?: string | null;
  readonly hotfix_level?: string | null;
  readonly platform_family?: string | null;
  readonly content_versions?: Readonly<Record<string, string>> | null;
  readonly uptime_text?: string | null;
  readonly platform_facts_observed_at?: string | null;
  /** Which read produced the platform facts (read-kind token; amendment A-2026-09-23). */
  readonly platform_facts_source?: string | null;
  /**
   * Set only for a Palo Alto firewall (PO 2026-10-21): show system info is retired, so content versions, uptime and
   * platform family are withheld (UNKNOWN) and this says why, once. Serial, model and software version come from the
   * type=version read (`platform_facts_source` is `pan_type_version`). Null for every other device.
   */
  readonly platform_facts_not_collected_reason?: string | null;
  /** Installed policy (V60), read every evening at 23:00 Europe/Istanbul: name (Check Point), time parsed and as reported, read time. */
  readonly policy_name?: string | null;
  readonly policy_installed_at?: string | null;
  readonly policy_installed_at_text?: string | null;
  readonly policy_read_at?: string | null;
  /** Newest inventory run of the device (Overview "inventory evidence age" filters). */
  readonly inventory_collected_at?: string | null;
  /** Present only while the device's onboarding flow is RUNNING or STOPPED. */
  readonly onboarding?: OnboardingView | null;
  /** The last pinned-identity comparison (PO decision 2026-10-18); absent from an older service, read as NOT_VERIFIED. */
  readonly identity_check?: IdentityCheckView;
}

export type DeviceRole = "gateway" | "management_server" | "appliance";

export function getDevice(deviceId: string): Promise<DeviceDetail> {
  return call(`/devices/${encodeURIComponent(deviceId)}`, "GET");
}

/**
 * Shell-level device list cache (`DEVICES_STALE_MS` = 30 s): shared across screens so navigating between Devices,
 * Backups, Operations, Administration and GlobalSearch does not re-fetch `/devices` within the staleness window.
 * Invalidated after device mutations and bypassed while a device job is actively executing/claimed/requested.
 */
export function listDevices(): Promise<{ devices: DeviceSummary[] }> {
  return readSharedCache(
    "devices",
    DEVICES_STALE_MS,
    () => call<{ devices: DeviceSummary[] }>("/devices", "GET"),
    (result) =>
      !(result.devices ?? []).some((d) => {
        const state = d.latest_job_state?.toUpperCase();
        return state === "EXECUTING" || state === "CLAIMED" || state === "REQUESTED";
      }),
  );
}

/**
 * The whole registry, Generic Devices (switches, ACI, NetScaler, F5) included: for the Administration registry only.
 * `listDevices` is the Inventory list and leaves them out. Not cached.
 */
export function listRegisteredDevices(): Promise<{ devices: DeviceSummary[] }> {
  return call("/devices?include=generic", "GET");
}

export type GenericConnectionResult =
  "REACHABLE" | "NO_ROUTE_OR_REFUSED" | "NO_TLS_ANSWER" | "CERTIFICATE_CHANGED" | "NO_SSH_BANNER" | "TIMEOUT";

/** One Generic Device with its connection state; `connection_state` is UNKNOWN until checks have said something. */
export interface GenericDeviceRow {
  readonly device_id: string;
  readonly name: string | null;
  readonly vendor: string;
  readonly disabled: boolean;
  readonly connection_state: "UNKNOWN" | "REACHABLE" | "NOT_REACHABLE";
  readonly last_check_result: GenericConnectionResult | null;
  readonly last_checked_at: string | null;
  readonly state_changed_at: string | null;
  readonly check_requested: boolean;
  readonly last_successful_read_at: string | null;
  readonly enrollment_state: string;
  /** A Cisco NX-OS switch, a Cisco APIC and a NetScaler have a regular read. */
  readonly read_supported: boolean;
  /** A later read presented another serial or board id than the recorded one. */
  readonly identity_warning: boolean;
  readonly last_job: { readonly kind: "confirm" | "read"; readonly state: string; readonly reason: string | null } | null;
  readonly read: GenericReadView | null;
  /** The daily read: newest run that answered every class, whether it is stale, and the next planned one. */
  readonly last_complete_read_at?: string | null;
  readonly read_stale?: boolean | null;
  readonly next_scheduled_read_at?: string | null;
  readonly scheduled_reads_off?: boolean;
  /** F5 only. Which of this answer's F5 units share an account: an ordinal, never the credential reference. */
  readonly login_account?: number | null;
  /** F5 only: its account is held after refused logins; only a unit started by itself logs in. */
  readonly login_held?: boolean;
  /** F5 only: this unit's own last login was refused; a bulk action leaves it out. */
  readonly login_refused?: boolean;
  readonly last_login_at?: string | null;
}

/** The regular read of a switch, an APIC or a NetScaler: counts and closed codes only. A class keeps the age of the read it came from. */
export interface GenericReadView {
  /** COMPLETE_EXCEPT_COUNTS: read; only F5 pools, counted and not evaluated yet, are missing. */
  readonly state: "COMPLETE" | "COMPLETE_EXCEPT_COUNTS" | "PARTIAL" | "FAILED";
  readonly finished_at: string;
  readonly rows: { readonly row: string; readonly outcome: "OK" | "NOT_READ" | "NOT_SENT" | "NOT_APPLICABLE"; readonly reason: string | null }[];
  readonly classes: { readonly row: string; readonly outcome?: "OK" | "NOT_APPLICABLE"; readonly items: number | null; readonly skipped: number; readonly read_at: string }[];
}

export interface GenericDevicesAnswer {
  readonly devices: GenericDeviceRow[];
  readonly total: number;
  readonly check_interval_minutes: number;
}

export function listGenericDevices(): Promise<GenericDevicesAnswer> {
  return call("/api/v2/generic-devices", "GET");
}

/** A value of one table cell; null is "not applicable", an unreadable value is the word UNKNOWN. */
export type GenericCell = string | number | null;

export interface GenericColumn {
  readonly key: string;
  readonly label: string;
}

export interface GenericTableRow {
  readonly [key: string]: GenericCell | ReadonlyArray<Readonly<Record<string, GenericCell>>> | undefined;
  /** The rows that open under this one (a virtual server's real servers). */
  readonly children?: ReadonlyArray<Readonly<Record<string, GenericCell>>>;
  readonly children_note?: string | null;
}

/** One kind of fact of one device. NOT_READ has no total: it is never shown as empty or as zero. */
export interface GenericDeviceTable {
  readonly key: string;
  readonly title: string;
  readonly state: "READ" | "NOT_READ" | "NOT_APPLICABLE";
  readonly read_at: string | null;
  readonly skipped: number;
  readonly note: string | null;
  readonly columns: readonly GenericColumn[];
  readonly child_columns: readonly GenericColumn[];
  readonly total: number | null;
  readonly matched: number | null;
  readonly offset: number;
  readonly rows: readonly GenericTableRow[];
}

export interface GenericDeviceDetail {
  readonly device: GenericDeviceRow & { readonly model: string | null; readonly software_version: string | null };
  readonly last_read: {
    readonly state: "RUNNING" | "COMPLETE" | "COMPLETE_EXCEPT_COUNTS" | "PARTIAL" | "FAILED";
    readonly finished_at: string | null;
    readonly could_not_read: ReadonlyArray<{ readonly part: string; readonly reason: string }>;
    /** F5 only: why the run failed or stopped, as a closed code. */
    readonly failure_code?: string | null;
  } | null;
  /** F5 only: the hold on refused logins of the unit's account, and how it is cleared. */
  readonly hold?: { readonly code: string; readonly reason: string; readonly how_cleared: string } | null;
  readonly limit: number;
  readonly tables: readonly GenericDeviceTable[];
}

export interface GenericTableQuery {
  readonly table?: string;
  readonly filter?: string;
  readonly offset?: number;
  readonly limit?: number;
}

/** One Generic Device and what was read of it; the service filters and pages the tables. */
export function readGenericDevice(deviceId: string, query: GenericTableQuery = {}): Promise<GenericDeviceDetail> {
  const params = new URLSearchParams();
  for (const [name, value] of Object.entries(query)) {
    if (value !== undefined && value !== "") params.set(name, String(value));
  }
  const suffix = params.toString();
  return call(`/api/v2/generic-devices/${encodeURIComponent(deviceId)}${suffix ? `?${suffix}` : ""}`, "GET");
}

/** An APIC's contracts as who may talk to whom, or the groups without a contract; the service pages and searches. */
export interface AciContractsAnswer {
  readonly limit: number;
  readonly table: GenericDeviceTable;
  readonly found_groups: readonly string[];
  readonly found_more: number;
  readonly address_note: string | null;
}

export interface AciContractsQuery {
  readonly no_contract?: boolean;
  readonly address?: string;
  readonly offset?: number;
}

export function readAciContracts(deviceId: string, query: AciContractsQuery = {}): Promise<AciContractsAnswer> {
  const params = new URLSearchParams();
  if (query.no_contract) params.set("no_contract", "true");
  if (query.address) params.set("address", query.address);
  if (query.offset) params.set("offset", String(query.offset));
  const suffix = params.toString();
  return call(`/api/v2/generic-devices/${encodeURIComponent(deviceId)}/contracts${suffix ? `?${suffix}` : ""}`, "GET");
}

export type SwitchConfigSectionKey = "interfaces" | "vrfs" | "routes" | "access_lists" | "other";

export interface SwitchConfigVersion {
  readonly version_id: string;
  readonly first_read_at: string;
  readonly last_read_at: string;
  readonly line_count: number;
}

/** A switch's stored configuration (PO 2026-12-24). An aiview session gets `sections` alone. */
export interface SwitchConfigOverview {
  readonly sections: ReadonlyArray<{ readonly section: SwitchConfigSectionKey; readonly line_count: number }>;
  readonly versions?: readonly SwitchConfigVersion[];
  readonly version?: SwitchConfigVersion | null;
  readonly withheld_values?: number | null;
  readonly withheld_lines?: number | null;
  readonly last_read_job?: { readonly state: string; readonly reason: string | null } | null;
  readonly read_blocked?: string | null;
}

/** One line with secret values already withheld by the service; `n` is its line number in the stored text. */
export interface SwitchConfigLine {
  readonly n: number;
  readonly section: SwitchConfigSectionKey;
  readonly text: string;
}

export interface SwitchConfigText {
  readonly total: number;
  readonly offset: number;
  readonly limit: number;
  readonly lines: readonly SwitchConfigLine[];
}

export interface SwitchConfigComparison {
  readonly ordered: boolean;
  readonly added: number;
  readonly removed: number;
  readonly more: number;
  readonly changes: ReadonlyArray<SwitchConfigLine & { readonly change: "added" | "removed" }>;
}

export interface SwitchConfigTextQuery {
  readonly version?: string;
  readonly section?: string;
  readonly filter?: string;
  readonly offset?: number;
  readonly limit?: number;
}

function switchConfigPath(deviceId: string): string {
  return `/api/v2/generic-devices/${encodeURIComponent(deviceId)}/configuration`;
}

function withParams(path: string, query: object): string {
  const params = new URLSearchParams();
  for (const [name, value] of Object.entries(query)) {
    if (value !== undefined && value !== "") params.set(name, String(value));
  }
  const suffix = params.toString();
  return suffix ? `${path}?${suffix}` : path;
}

export function readSwitchConfiguration(deviceId: string, version?: string): Promise<SwitchConfigOverview> {
  return call(withParams(switchConfigPath(deviceId), { version }), "GET");
}

export function readSwitchConfigurationText(deviceId: string, query: SwitchConfigTextQuery = {}): Promise<SwitchConfigText> {
  return call(withParams(`${switchConfigPath(deviceId)}/text`, query), "GET");
}

export function compareSwitchConfiguration(deviceId: string, from: string, to: string): Promise<SwitchConfigComparison> {
  return call(withParams(`${switchConfigPath(deviceId)}/compare`, { from, to }), "GET");
}

/**
 * Inventory read model (NXS-LOCAL-0160): the READ CONTRACT shared with
 * NXS-LOCAL-0159's persistence layer. `collected_at` is `null` until a
 * device's first inventory run lands -- never a placeholder timestamp.
 */
export interface InventoryAddress {
  readonly address: string;
  readonly family: "ipv4" | "ipv6";
  readonly role: "member" | "cluster_virtual";
}

export interface InventoryInterface {
  readonly name: string;
  readonly parent: string | null;
  readonly kind: string;
  readonly state: string;
  readonly vlan_id: number | null;
  /** V148: the link-layer address the device reported for this interface; masked to its vendor prefix for aiview. */
  readonly mac_address?: string | null;
  /** V148: Palo Alto zone the interface is bound to; a pseudonym for aiview. */
  readonly zone?: string | null;
  readonly addresses: InventoryAddress[];
}

/** device_inventory_ha (migration V17): a context's HA role and cluster mode, when the run recorded one. */
export interface InventoryHa {
  readonly role: string;
  readonly cluster_mode: string | null;
}

export interface InventoryRoute {
  readonly destination: string;
  readonly next_hop: string | null;
  readonly interface: string | null;
  readonly protocol: string;
  readonly table: string | null;
}

export interface InventoryContext {
  readonly context: string;
  readonly vs_name?: string | null;
  readonly interfaces: InventoryInterface[];
  readonly routes: InventoryRoute[];
  readonly ha: InventoryHa | null;
}

/** V72: one Infoblox grid member as the Grid Manager reports it; the name arrives masked for aiview like a virtual system. */
export interface GridMemberView {
  readonly virtual_system: string;
  readonly address: string | null;
  readonly platform: string | null;
  readonly hardware_type: string | null;
  readonly hypervisor: string | null;
  readonly grid_master: boolean;
  readonly master_candidate: boolean;
  readonly ha_enabled: boolean;
  readonly ha_status: string | null;
  readonly node_status: string | null;
  readonly replication: string | null;
  readonly disk_percent: number | null;
  readonly memory_percent: number | null;
  readonly cpu_percent: number | null;
  readonly db_percent: number | null;
  readonly services: readonly { readonly service: string; readonly status: string }[];
  /** A Management Center's managed-device health (V271, manager-reported); absent or null when the read was not made. */
  readonly health_state?: "ERROR" | "WARNING" | "OK" | "INACTIVE" | "UNKNOWN" | null;
  readonly health_errors?: number | null;
  readonly health_warnings?: number | null;
  readonly health_checked_at?: string | null;
  /** At most three scrubbed vendor texts, or the closed reason token of an UNKNOWN (GATE_NOT_APPROVED, HEALTH_READ_FAILED, ...). */
  readonly health_messages?: readonly string[] | null;
}

export interface DeviceInventory {
  readonly device_id: string;
  readonly collected_at: string | null;
  readonly job: JobView | null;
  readonly contexts: InventoryContext[];
  readonly virtual_systems?: readonly string[] | string | null;
  readonly grid_members?: readonly GridMemberView[];
  readonly grid_summary?: GridSummaryView | null;
  /**
   * Reads this run deliberately did not send (PO 2026-10-21: a Palo Alto firewall read switched off), as read-kind
   * tokens -- e.g. `pan_show_interface_all`. What they provide is UNKNOWN, never "none".
   */
  readonly not_collected?: readonly string[];
  readonly not_collected_reason?: string | null;
  /**
   * PO 2026-10-24 (replace_12): `configuration` when this run's interfaces were derived from the stored configuration
   * (PAN-OS 12 or later): configured, not observed -- link state UNKNOWN except HA ports. Null otherwise.
   */
  readonly interfaces_source?: "configuration" | null;
}

export interface GridSummaryView {
  readonly dns_views: number | null;
  readonly dns_views_at_least: boolean;
  readonly auth_zones: number | null;
  readonly auth_zones_at_least: boolean;
  readonly dhcp_networks: number | null;
  readonly dhcp_networks_at_least: boolean;
  readonly dhcp_ranges: number | null;
  readonly dhcp_ranges_at_least: boolean;
  readonly top_networks: readonly { readonly network: string; readonly percent: number }[] | null;
  readonly licenses: readonly { readonly member: string; readonly type?: string; readonly kind?: string; readonly expiry_date?: string }[] | null;
}

export interface ClusterMember {
  readonly device_id: string;
  readonly hostname: string | null;
  readonly ha_role?: string | null;
  readonly latest_job_state?: string | null;
  readonly latest_job_type?: string | null;
  readonly latest_job_terminal_reason?: string | null;
  readonly virtual_systems?: string | null;
}

/** `"all"` when every member has the row; otherwise the member device ids that do. */
export type Presence = "all" | string[];

export interface ClusterDifference {
  readonly device_id: string;
  readonly field: string;
  readonly value: string;
}

export interface ClusterInterface {
  readonly name: string;
  readonly kind: string;
  /** Present when the row came from a single device's own inventory (toClusterContexts); the cluster API does not carry it. */
  readonly vlan_id?: number | null;
  readonly addresses: InventoryAddress[];
  readonly presence: Presence;
  readonly differences: ClusterDifference[];
  readonly member_addresses?: Record<string, InventoryAddress[]>;
  readonly member_states?: Record<string, string>;
  /** V148: each member's own link-layer address (member-specific, never merged). */
  readonly member_macs?: Record<string, string>;
  /** V148: each member's zone for this interface. */
  readonly member_zones?: Record<string, string>;
}

export interface ClusterRoute {
  readonly destination: string;
  readonly next_hop: string | null;
  readonly interface: string | null;
  readonly protocol: string;
  readonly presence: Presence;
  readonly differences: ClusterDifference[];
}

export interface ClusterContext {
  readonly context: string;
  readonly vs_name?: string | null;
  readonly interfaces: ClusterInterface[];
  readonly routes: ClusterRoute[];
}

export interface ClusterInventory {
  readonly cluster_member_ref: string;
  readonly members: ClusterMember[];
  readonly contexts: ClusterContext[];
  readonly virtual_systems?: readonly string[];
}

export function getDeviceInventory(deviceId: string): Promise<DeviceInventory> {
  return call(`/devices/${encodeURIComponent(deviceId)}/inventory`, "GET");
}

/** GET /devices/{id}/management-tree: what a Check Point management server manages (latest discovery run). */
export interface ManagementTreeNode {
  readonly kind: string;
  readonly cluster_member_ref?: string;
  readonly hostname?: string;
  readonly virtual_system?: string;
  readonly device_id: string | null;
  readonly imported: boolean;
  readonly ha_role: string | null;
  readonly enrollment_state: string | null;
  readonly last_collection_state: string | null;
  readonly last_collection_at: string | null;
  readonly category: "cluster" | "virtual_system" | "management_appliance" | "device";
  readonly model: string | null;
  readonly candidate_id: string | null;
  readonly ack_token: string | null;
  readonly acknowledged: boolean;
  readonly acknowledged_reason: string | null;
  readonly children: readonly ManagementTreeNode[];
}

/** One Multi-Domain Server hosting a Domain Management Server for a Domain, and whether that one is the Active one. */
export interface DomainHaServer {
  readonly hostname: string;
  readonly active: boolean;
}

/** A Domain's Active/Standby placement across the Multi-Domain Servers (servers sorted active first by the backend). */
export interface DomainHaEntry {
  readonly domain: string;
  readonly servers: readonly DomainHaServer[];
}

/**
 * Per-Domain HA placement of a Check Point MDS, from the latest policy collection. `observed_at` is null when it was
 * never collected; the list may name Domains the tree has no section for (Global, a Domain with no gateways).
 */
export interface DomainHa {
  readonly observed_at: string | null;
  readonly domains: readonly DomainHaEntry[];
}

export interface ManagementTree {
  readonly device_id: string;
  readonly vendor: string;
  readonly run_id: string | null;
  readonly discovered_at: string | null;
  readonly domains: ReadonlyArray<{ readonly domain: string | null; readonly nodes: readonly ManagementTreeNode[] }>;
  readonly counts: {
    readonly domains?: number; readonly clusters?: number; readonly gateways?: number; readonly virtual_systems?: number;
    readonly imported?: number; readonly management_appliances?: number; readonly not_in_nexus?: number; readonly acknowledged?: number;
  };
  /** Only for vendor check_point, and only from backends that collect it: absent otherwise. */
  readonly domain_ha?: DomainHa;
}

export function acknowledgeManagedItem(deviceId: string, token: string, acknowledge: boolean, reason?: string): Promise<{ ok: boolean }> {
  return invalidateDevicesAfter(call(`/devices/${encodeURIComponent(deviceId)}/management-tree/acknowledge`, "POST", { token, acknowledge, reason }));
}

export function getManagementTree(deviceId: string): Promise<ManagementTree> {
  return call(`/devices/${encodeURIComponent(deviceId)}/management-tree`, "GET");
}

export function getClusterInventory(clusterMemberRef: string): Promise<ClusterInventory> {
  return call(`/clusters/${encodeURIComponent(clusterMemberRef)}/inventory`, "GET");
}

export function requestInventoryCollect(deviceId: string, nonce?: string): Promise<{ job_id: string }> {
  return invalidateDevicesAfter(call(`/devices/${encodeURIComponent(deviceId)}/inventory/collect`, "POST", nonce ? { nonce } : {}));
}

export function retryDeviceConfirm(deviceId: string): Promise<{ admitted: boolean; job_id: string }> {
  return invalidateDevicesAfter(call(`/devices/${encodeURIComponent(deviceId)}/confirm`, "POST", {}));
}

export function requestBulkInventoryCollect(): Promise<{ enrolled_devices: number; admitted: number; refused: number }> {
  return invalidateDevicesAfter(call(`/devices/inventory/collect-all`, "POST", {}));
}


export interface HttpsCertificateView {
  readonly available: boolean;
  readonly strict?: boolean;
  readonly certificate_changed?: boolean;
  readonly can_accept?: boolean;
  readonly can_set_strict?: boolean;
  readonly certificates?: readonly {
    trust_entry_id: string;
    status: "ACTIVE" | "PENDING";
    fingerprint_sha256: string;
    subject_cn: string;
    issuer_cn: string;
    not_after: string;
  }[];
}

export function getHttpsCertificate(deviceId: string): Promise<HttpsCertificateView> {
  return call(`/devices/${encodeURIComponent(deviceId)}/https-certificate`, "GET");
}

export function acceptHttpsCertificate(deviceId: string, trustEntryId: string): Promise<unknown> {
  return invalidateDevicesAfter(call(`/devices/${encodeURIComponent(deviceId)}/https-certificate/accept`, "POST", { trustEntryId }));
}

export function setHttpsCertificateStrict(deviceId: string, strict: boolean): Promise<unknown> {
  return invalidateDevicesAfter(call(`/devices/${encodeURIComponent(deviceId)}/https-certificate/strict`, "PUT", { strict }));
}

/** One management server whose reads are paused (V458). `reminder` turns true after 24 hours. */
export interface PausedManager {
  readonly device_id: string;
  readonly vendor_hint: string;
  readonly hostname: string | null;
  readonly paused_at: string;
  readonly paused_by: string | null;
  readonly reason: string | null;
  readonly reminder: boolean;
}

export interface ManagerReadsState {
  readonly managers_total: number;
  readonly paused: readonly PausedManager[];
}

/** One manager by its device id, or every manager. */
export type ManagerReadsTarget = { readonly device_id: string } | { readonly all: true };

export function getManagerReads(): Promise<ManagerReadsState> {
  return call("/api/v2/manager-reads", "GET");
}

export function pauseManagerReads(target: ManagerReadsTarget, reason: string, cancelRunning: boolean):
Promise<{ paused: number; already_paused: number; cancelled_jobs: number }> {
  return invalidateDevicesAfter(call("/api/v2/manager-reads/pause", "POST", { ...target, reason, cancel_running: cancelRunning }));
}

export function resumeManagerReads(target: ManagerReadsTarget): Promise<{ resumed: number; not_paused: number }> {
  return invalidateDevicesAfter(call("/api/v2/manager-reads/resume", "POST", { ...target }));
}
