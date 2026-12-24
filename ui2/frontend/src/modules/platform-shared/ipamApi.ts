/**
 * The IPAM network list (PO 2026-12-23): the API of the Networks tab of the Labels page. The list is paged and filtered on
 * the server. A network's values are an operator's classification, never evidence. The CSV import has no screen.
 */
import { call } from "../../auth/apiClient";

export type NetworkField = "zone" | "role" | "environment";
export type NetworkState = "ACTIVE" | "DISABLED" | "MISSING";

/** The filter value for "no value". */
export const NETWORK_EMPTY = "~empty";

export interface NetworkLabel {
  readonly labelId: string;
  readonly state: "APPROVED" | "SUGGESTED";
  readonly reason: string | null;
}

export interface AssignedValue {
  /** Null: a person removed the value again. */
  readonly value: string | null;
  readonly by: string;
  readonly at: string | null;
}

export interface NetworkRow {
  readonly id: string;
  readonly zone: string | null;
  readonly role: string | null;
  readonly environment: string | null;
  readonly state: NetworkState;
  readonly conflict: boolean;
  readonly labels: readonly NetworkLabel[];
  /* Everything below is absent in a masked (AIView) answer. */
  readonly block?: string;
  readonly vlan?: string | null;
  readonly description?: string | null;
  readonly view?: string;
  readonly source?: string;
  readonly importedAt?: string;
  readonly missingSince?: string | null;
  readonly conflicts?: readonly string[];
  readonly ipam?: Readonly<Record<string, string | boolean | null>>;
  readonly assigned?: Readonly<Partial<Record<NetworkField, AssignedValue>>>;
}

export interface FacetValue {
  readonly value: string | null;
  readonly count: number;
}

export interface NetworkPage {
  /** How many networks match the filter. */
  readonly total: number;
  readonly page: number;
  readonly size: number;
  readonly rows: readonly NetworkRow[];
  readonly values: Readonly<Record<NetworkField | "state", readonly FacetValue[]>>;
  readonly counts: {
    readonly all: number;
    readonly needsDecision: Readonly<Record<NetworkField, number>>;
    readonly conflicts: number;
    readonly missing: number;
  };
  readonly lastImportAt: string | null;
  readonly canManage: boolean;
  readonly masked: boolean;
}

export type NetworkFilterKey = "block" | "vlan" | "description" | NetworkField | "state" | "conflict" | "suggested";
export type NetworkFilter = Readonly<Partial<Record<NetworkFilterKey, string>>>;
/** The chosen rows, or every row the filter matches (resolved on the server). */
export type NetworkSelection = { readonly ids: readonly string[] } | { readonly filter: NetworkFilter };

export function getNetworks(filter: NetworkFilter, page: number, size: number) {
  const query = new URLSearchParams({ page: String(page), size: String(size) });
  Object.entries(filter).forEach(([key, value]) => { if (value) query.set(key, value); });
  return call<NetworkPage>(`/api/v2/ipam/networks?${query.toString()}`, "GET");
}

/** `value` null removes the person's value, so the IPAM value shows again. */
export const assignNetworks = (selection: NetworkSelection, field: NetworkField, value: string | null, expectedCount: number) =>
  call<{ networks: number; warnings: readonly string[] }>("/api/v2/ipam/networks/assign", "POST",
    { selection, field, value, expectedCount });

export const decideNetworkLabels = (selection: NetworkSelection, labelId: string | null, action: "APPROVE" | "REJECT",
  expectedCount: number) =>
  call<{ networks: number; changed: number }>("/api/v2/ipam/networks/labels", "POST", { selection, labelId, action, expectedCount });
