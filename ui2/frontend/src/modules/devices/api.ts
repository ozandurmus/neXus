/**
 * Devices (inventory, discovery, enrollment, credentials, SSH and HTTPS trust): this module's API client
 * (ui2/MODULE_MAP.yaml; FABLE_MODULE_INDEPENDENCE_REVIEW_2026_12_02.md section 3.3).
 * Split out of adminApi.ts unchanged; adminApi.ts re-exports this file, so existing importers keep working.
 */
import { DEVICES_STALE_MS, call, invalidateDevicesAfter, readSharedCache } from "../../auth/apiClient";

/**
 * 2026-09-14 PO decision record CS-1..CS-5: credential store administration.
 * `secret`/`passphrase` are write-only on every call below -- no function
 * here, and no server response it reads, ever returns one back.
 */
export interface SnmpSettings {
  readonly securityLevel: "noAuthNoPriv" | "authNoPriv" | "authPriv";
  readonly authProtocol: string | null;
  readonly privProtocol: string | null;
}

export interface CredentialView {
  readonly credential_id: string;
  readonly credential_reference_id: string;
  readonly display_name: string;
  readonly kind: "ssh_password" | "ssh_private_key" | "api_password" | "snmp_v1_v2c" | "snmp_v3";
  readonly snmp?: SnmpSettings;
  readonly community?: "set" | "not set";
  readonly auth_secret?: "set" | "not set";
  readonly priv_secret?: "set" | "not set";
  readonly username: string;
  readonly allows_check_point: boolean;
  readonly allows_palo_alto: boolean;
  readonly created_at: string;
  readonly secret_set_at: string;
}

export function listCredentials(): Promise<{ credentials: CredentialView[] }> {
  return call("/credentials", "GET");
}

export function createCredential(
  displayName: string,
  kind: string,
  username: string,
  allowsCheckPoint: boolean,
  allowsPaloAlto: boolean,
  secret: string,
  passphrase: string,
  snmp?: SnmpSettings,
): Promise<CredentialView> {
  return call("/credentials", "POST", {
    display_name: displayName,
    kind,
    username,
    allows_check_point: allowsCheckPoint,
    allows_palo_alto: allowsPaloAlto,
    secret,
    passphrase: passphrase || undefined,
    snmp,
  });
}

export function replaceCredentialSecret(
  credentialId: string,
  secret: string,
  passphrase: string,
  snmp?: SnmpSettings,
  usernameOverride?: string,
): Promise<CredentialView> {
  return call("/credentials/replace-secret", "POST", {
    credential_id: credentialId,
    username: usernameOverride,
    secret,
    passphrase: passphrase || undefined,
    snmp,
  });
}

export function deleteCredential(credentialId: string): Promise<{ credential_id: string; deleted: boolean }> {
  return call("/credentials/delete", "POST", { credential_id: credentialId });
}

/**
 * Device enrollment (NXS-LOCAL-0157). `add-single` is the one write path;
 * every other function here is a read against a device the backend already
 * knows about. `job.state` is a C2 job state machine -- callers must treat
 * an unrecognized value as `OUTCOME_UNKNOWN`-shaped rather than throwing.
 */
export type Vendor = "check_point" | "palo_alto" | "infoblox" | "radware" | "bluecoat" | "cisco_asa" | "fortinet" | "pulse_secure";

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

export interface AddDeviceSingleResult {
  readonly device_id: string;
  readonly job_id: string;
  readonly enrollment_state: "DRAFT";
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
  readonly model: string | null;
  readonly software_version: string | null;
  readonly ha_role: string | null;
  readonly cluster_member_ref: string | null;
  readonly ha_peer_unconfirmed?: boolean;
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

export function addDeviceSingle(
  address: string,
  role: DeviceRole,
  vendor: Vendor,
  credentialReferenceId: string,
  exportPassphraseCredentialReferenceId?: string,
): Promise<AddDeviceSingleResult> {
  // One call, one transaction: the device, its export passphrase (Radware) and its confirm job, or none of them.
  return invalidateDevicesAfter(call("/devices/add-single", "POST", {
    address,
    role,
    vendor,
    credential_reference_id: credentialReferenceId,
    ...(exportPassphraseCredentialReferenceId ? { export_passphrase_credential_reference_id: exportPassphraseCredentialReferenceId } : {}),
  }));
}

/** Replace a device's login credential (a reference, never a value); the next job uses it. */
export function setDeviceCredential(deviceId: string, credentialReferenceId: string): Promise<{ ok: boolean; changed: boolean }> {
  return invalidateDevicesAfter(call(`/devices/${encodeURIComponent(deviceId)}/credential`, "PUT", { credential_reference_id: credentialReferenceId }));
}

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

export type BackupDisposition = "KEEP" | "REMOVE";

export function deleteDevice(deviceId: string, backupDisposition?: BackupDisposition): Promise<{ deleted: boolean; device_id: string; backup_artefact_count: number }> {
  return invalidateDevicesAfter(call(`/devices/${encodeURIComponent(deviceId)}/delete`, "POST",
    backupDisposition ? { backup_disposition: backupDisposition } : undefined));
}

export interface TransportEntry {
  readonly endpoint_id: string;
  readonly transport_kind: string;
}

export interface TransportSummary {
  readonly presence: "PRESENT" | "MISSING";
  readonly transports: TransportEntry[];
}

export interface ActionAffordance {
  readonly outcome: "PERMITTED" | "NO_APPLICABLE_AUTHORITY" | "DENIED" | "AUTHZ_NOT_EVALUATED";
  readonly authority: string | null;
  readonly reason_code: string | null;
}

export interface DeviceWorkspaceView {
  readonly device_id: string;
  readonly vendor_hint: string;
  readonly registration_source: string;
  readonly created_at: string;
  readonly is_test_target: boolean;
  readonly credential_configured: boolean;
  readonly enrollment_state: "DRAFT" | "ENROLLED" | "UNREACHABLE" | "DEGRADED" | "NOT_EVALUABLE";
  readonly disabled: boolean;
  readonly transport: TransportSummary;
  readonly action_affordance: Record<string, ActionAffordance>;
}

export function getDeviceWorkspace(deviceId: string): Promise<DeviceWorkspaceView> {
  return call(`/devices/${encodeURIComponent(deviceId)}`, "GET");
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

/**
 * Discovery from the UI (14F section 3): the management-server toggle's own
 * three routes. `outcome_summary` is counts-only (PR-3); a candidate row's
 * `own_address`/`management_address`/`display_name` are CLASS 2 and shown
 * only here, never logged. `import_outcome` is `null` until import runs.
 */
export type DiscoveryRunState = "REQUESTED" | "RUNNING" | "FINISHED" | "FAILED";

export interface DiscoveryCandidate {
  readonly candidate_id: string;
  readonly kind: string;
  readonly importable: boolean;
  readonly display_name: string | null;
  readonly own_address: string | null;
  readonly management_address: string | null;
  readonly cluster_reference: string | null;
  readonly parent_candidate_id: string | null;
  readonly model: string | null;
  readonly software_version: string | null;
  readonly connection_state: string | null;
  readonly import_outcome: "new" | "already_imported" | "conflicting" | null;
  /**
   * The read-time RD-5 projection (NXS-LOCAL-0173 AC-1): what the device
   * registry says right now, computed on every read -- distinct from
   * `import_outcome` above, which stays `null` until an import runs and then
   * records what that import actually did.
   */
  readonly registry_state: "new" | "already_imported" | "conflicting";
  readonly existing_device_id: string | null;
}

export interface DiscoveryRunView {
  readonly run_id: string;
  readonly vendor: Vendor;
  readonly state: DiscoveryRunState;
  readonly job_id: string | null;
  readonly outcome_summary: Record<string, number>;
  readonly candidates: DiscoveryCandidate[];
}

export interface StartDiscoveryRunResult {
  readonly run_id: string;
  readonly job_id: string;
}

export function startDiscoveryRun(
  managementAddress: string,
  vendor: Vendor,
  credentialReferenceId: string,
): Promise<StartDiscoveryRunResult> {
  return call("/discovery/runs", "POST", {
    management_address: managementAddress,
    vendor,
    credential_reference_id: credentialReferenceId,
  });
}

export function getDiscoveryRun(runId: string): Promise<DiscoveryRunView> {
  return call(`/discovery/runs/${encodeURIComponent(runId)}`, "GET");
}

export interface DiscoveryImportResult {
  readonly candidate_id: string;
  readonly outcome: "new" | "already_imported" | "conflicting" | "refused";
  readonly device_id: string | null;
  readonly job_id: string | null;
  readonly reason: string | null;
}

export function importDiscoveryCandidates(
  runId: string,
  candidateIds: string[],
  credentialReferenceId?: string,
  exportPassphraseCredentialReferenceId?: string,
): Promise<{ results: DiscoveryImportResult[] }> {
  return invalidateDevicesAfter(call(`/discovery/runs/${encodeURIComponent(runId)}/import`, "POST", {
    candidate_ids: candidateIds,
    credential_reference_id: credentialReferenceId,
    // Radware discovery (2026-09-24): Radware DefensePro imports carry the export passphrase credential (one for the selection)
    ...(exportPassphraseCredentialReferenceId ? { export_passphrase_credential_reference_id: exportPassphraseCredentialReferenceId } : {}),
  }));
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

export interface SshHostKeyObservation {
  observation_id: string; device_id: string | null; hostname: string;
  key_algorithm: string; presented_fingerprint: string; expected_fingerprint_prefix: string;
  first_seen: string; last_seen: string; seen_count: number; status: "OPEN" | "ACCEPTED" | "REJECTED";
  strict_refusal: boolean; ssh_identity_unverified: boolean; model: string | null; software_version: string | null;
  serial_number: string | null; management_source: string;
}

export interface SshHostKeyView { mode: "WARN" | "STRICT"; observations: SshHostKeyObservation[] }

export async function getSshHostKeyView(deviceId?: string): Promise<SshHostKeyView> {
  const view = await call<SshHostKeyView>(`/api/v2/ssh-trust${deviceId ? `?device_id=${encodeURIComponent(deviceId)}` : ""}`, "GET");
  if (!Array.isArray(view.observations) || !["WARN", "STRICT"].includes(view.mode)) throw new Error("INVALID_SSH_TRUST_RESPONSE");
  return view;
}

export const setSshTrustMode = (mode: "WARN" | "STRICT") => call("/api/v2/ssh-trust/mode", "PUT", { mode });

export const acceptSshHostKey = (id: string, confirmation: string) => invalidateDevicesAfter(call(
  `/api/v2/ssh-trust/observations/${encodeURIComponent(id)}/accept`, "POST", { confirmation }));

export const rejectSshHostKey = (id: string) => invalidateDevicesAfter(call(
  `/api/v2/ssh-trust/observations/${encodeURIComponent(id)}/reject`, "POST"));
