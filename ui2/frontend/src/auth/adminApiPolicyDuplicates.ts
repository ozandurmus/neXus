import { call } from "./adminApi";

// ---- Policy object duplicate sets (POLICY_COLLECTION_COMPLETENESS_PLAN.md section 9.6) ---------------------------------

/** One member of a duplicate set; names arrive exactly as the server sends them (masked for the aiview role). */
export interface PolicyDuplicateMember { readonly id: string; readonly uid: string; readonly name: string; readonly type: string }
/**
 * A set of fully resolved objects with the same normalized value and at least two different names. `id` equals the
 * `duplicateId` of each object row of the objects route; `total` is the member count, `objects` is capped by the server.
 */
export interface PolicyDuplicateSet { readonly id: string; readonly objects: readonly PolicyDuplicateMember[]; readonly total: number }
/** `GET /api/v2/policy/domains/{id}/objects/duplicates`: one page of sets (the server caps a page at `pageSize` sets). */
export interface PolicyDuplicateSetPage { readonly duplicates: readonly PolicyDuplicateSet[]; readonly total: number; readonly page: number; readonly pageSize: number }

export const getPolicyObjectDuplicates = (source: string, domain: string, page = 0, q = "") =>
  call<PolicyDuplicateSetPage>(`/api/v2/policy/domains/${encodeURIComponent(domain)}/objects/duplicates?source=${encodeURIComponent(source)}`
    + `&page=${page}&q=${encodeURIComponent(q)}`, "GET");
