/**
 * Labels for firewalls and policies (PO decision 2026-12-23): the API of the Labels page, the label chips and the label
 * filter. A label is an operator's classification, never evidence.
 */
import { call } from "../../auth/apiClient";

/** What the filter and the chips read: the groups in use and the APPROVED assignments by opaque id. */
export interface ApprovedLabels {
  readonly groups: readonly { readonly id: string; readonly name: string; readonly labels: readonly { readonly id: string; readonly name: string }[] }[];
  readonly devices: Readonly<Record<string, readonly string[]>>;
  readonly policies: Readonly<Record<string, readonly string[]>>;
}

export interface CatalogLabel {
  readonly id: string;
  readonly name: string;
  readonly seeded: boolean;
  readonly retired: boolean;
  /** Absent in a masked (AIView) answer. */
  readonly nameParts?: readonly string[];
  readonly deviceCount: number;
  readonly policyCount: number;
  /** IPAM networks carrying it (approved). */
  readonly networkCount?: number;
}

export interface CatalogGroup {
  readonly id: string;
  readonly name: string;
  readonly retired: boolean;
  readonly labels: readonly CatalogLabel[];
}

export interface LabelCatalog {
  readonly groups: readonly CatalogGroup[];
  readonly canManage: boolean;
}

export type SuggestionReason = "DEVICE_NAME" | "CLUSTER_NAME" | "POLICY_NAME" | "INSTALLED_FIREWALL" | "CONNECTED_NETWORK";

/** What the connected IPAM networks say for one suggestion: counts and closed words, never an address. */
export interface NetworkReason {
  readonly interfaces: number;
  /** How many virtual systems those interfaces are in. */
  readonly virtualSystems: number;
  readonly values: readonly { readonly attribute: "ZONE" | "ROLE" | "ENVIRONMENT"; readonly value: string }[];
  readonly collectedAt: string;
  /** Only inventory older than the freshness limit says so. */
  readonly stale: boolean;
}

export interface NetworkCounts {
  readonly devicesFresh: number;
  readonly devicesStale: number;
  readonly devicesMissing: number;
  readonly addresses: number;
  readonly suggesting: number;
  readonly noNetwork: number;
  readonly linkNetwork: number;
  readonly management: number;
  readonly sync: number;
  readonly loopback: number;
  readonly linkLocal: number;
  readonly viewsDisagree: number;
  readonly noValue: number;
}

export interface TargetLabel {
  readonly labelId: string;
  readonly state: "APPROVED" | "SUGGESTED";
  readonly source: "NAME_SUGGESTION" | "NETWORK_SUGGESTION" | "OPERATOR";
  readonly reason: SuggestionReason | null;
  /** Firewalls, undecided suggestions only. */
  readonly network?: NetworkReason;
  /** A network suggestion that the name gives too. */
  readonly alsoFromName?: { readonly reason: SuggestionReason; readonly matchedPart?: string };
  /** Name and network suggestions of this group have no label in common. */
  readonly conflict?: boolean;
  /** The name part that led to the suggestion. Never in a masked answer. */
  readonly matchedPart?: string | null;
}

export interface LabelTargetRow {
  readonly id: string;
  readonly name: string | null;
  readonly vendor: string | null;
  readonly labels: readonly TargetLabel[];
  readonly ambiguous: boolean;
  readonly ambiguousParts?: readonly string[];
  /** Firewalls only. */
  readonly cluster?: string | null;
  readonly role?: string | null;
  /** Firewalls only: how old the inventory behind network suggestions is (the cluster's, for a member). */
  readonly networkInventory?: { readonly state: "FRESH" | "PARTIAL" | "STALE" | "MISSING"; readonly collectedAt: string | null };
  /** Groups in which name and network suggestions disagree. */
  readonly conflicts?: readonly string[];
  /** Policies only. */
  readonly containerName?: string;
  readonly firewalls?: readonly string[];
}

export interface LabelTargets {
  readonly devicesReadable: boolean;
  readonly policiesReadable: boolean;
  readonly devices?: readonly LabelTargetRow[];
  readonly policies?: readonly LabelTargetRow[];
  readonly networkEvidence?: NetworkCounts;
  /** False when part of the policy list could not be read. */
  readonly policiesComplete?: boolean;
}

export interface LabelDecision {
  readonly targetKind: "DEVICE" | "POLICY";
  readonly targetId: string;
  readonly labelId: string;
  /** REJECT also removes an approved label; a rejected suggestion does not come back. */
  readonly action: "APPROVE" | "REJECT";
}

const post = <T>(path: string, body?: unknown) => call<T>(path, "POST", body ?? {});
const id = encodeURIComponent;

export const getApprovedLabels = () => call<ApprovedLabels>("/api/v2/labels/assignments", "GET");
export const getLabelCatalog = () => call<LabelCatalog>("/api/v2/labels", "GET");
export const getLabelTargets = () => call<LabelTargets>("/api/v2/labels/targets", "GET");
export const suggestLabels = () => post<{ added: number; withdrawn: number; policiesComplete: boolean }>("/api/v2/labels/suggest");
export const suggestLabelsFromNetworks = () =>
  post<{ added: number; withdrawn: number; networkEvidence: NetworkCounts }>("/api/v2/labels/suggest?source=networks");
export const decideLabels = (decisions: readonly LabelDecision[]) => post<{ changed: number }>("/api/v2/labels/decisions", { decisions });

export const createLabelGroup = (name: string) => post("/api/v2/labels/groups", { name });
export const renameLabelGroup = (groupId: string, name: string) => call(`/api/v2/labels/groups/${id(groupId)}`, "PUT", { name });
export const retireLabelGroup = (groupId: string, confirm: boolean) => post(`/api/v2/labels/groups/${id(groupId)}/retire`, { confirm });
export const restoreLabelGroup = (groupId: string) => post(`/api/v2/labels/groups/${id(groupId)}/restore`);
export const reorderLabelGroups = (ids: readonly string[]) => post("/api/v2/labels/group-order", { ids });
export const createLabel = (groupId: string, name: string, parts: string) => post(`/api/v2/labels/groups/${id(groupId)}/items`, { name, parts });
export const updateLabel = (labelId: string, name: string, parts: string) => call(`/api/v2/labels/items/${id(labelId)}`, "PUT", { name, parts });
export const retireLabel = (labelId: string, confirm: boolean) => post(`/api/v2/labels/items/${id(labelId)}/retire`, { confirm });
export const restoreLabel = (labelId: string) => post(`/api/v2/labels/items/${id(labelId)}/restore`);
export const reorderLabels = (groupId: string, ids: readonly string[]) => post(`/api/v2/labels/groups/${id(groupId)}/item-order`, { ids });
