import type { PolicyDuplicateSet, PolicyDuplicateSetPage } from "../../auth/adminApiPolicyDuplicates";
import type { PolicyTypeState } from "../../auth/adminApi";

/** The server lists at most this many sets per page; the search reads at most this many pages. */
export const DUPLICATE_SET_PAGE_LIMIT = 5;

export type DuplicateSetSearch =
  | { readonly kind: "found"; readonly set: PolicyDuplicateSet; readonly pagesRead: number }
  /** Not on any page read: UNKNOWN, never an empty set. */
  | { readonly kind: "not-found"; readonly pagesRead: number };

/** A page whose shape is not the contract is unreadable (UNKNOWN), never an empty page. */
export function validDuplicatePage(page: unknown): page is PolicyDuplicateSetPage {
  const value = page as Partial<PolicyDuplicateSetPage> | null | undefined;
  return !!value && Array.isArray(value.duplicates) && typeof value.total === "number"
    && value.duplicates.every(set => !!set && typeof set.id === "string" && Array.isArray(set.objects) && typeof set.total === "number");
}

/** Reads set pages one at a time until the set with `duplicateId` is found, the pages end, or `limit` pages were read. */
export async function findDuplicateSet(read: (page: number) => Promise<PolicyDuplicateSetPage>, duplicateId: string,
    limit = DUPLICATE_SET_PAGE_LIMIT): Promise<DuplicateSetSearch> {
  let pagesRead = 0;
  for (let page = 0; page < limit; page++) {
    const result = await read(page);
    if (!validDuplicatePage(result)) throw new Error("Invalid duplicate set response");
    pagesRead++;
    const set = result.duplicates.find(candidate => candidate.id === duplicateId);
    if (set) return { kind: "found", set, pagesRead };
    const size = result.pageSize > 0 ? result.pageSize : result.duplicates.length;
    if (!result.duplicates.length || (page + 1) * size >= result.total) break;
  }
  return { kind: "not-found", pagesRead };
}

export interface EvidenceRange { readonly oldest: string; readonly newest: string; readonly withTime: number; readonly withoutTime: number }
/** The oldest and newest collection time of the object type states that carry one; null when none does. */
export function evidenceRange(types: readonly Pick<PolicyTypeState, "collectedAt">[] | undefined): EvidenceRange | null {
  const stamped = (types ?? []).map(t => ({ at: t.collectedAt, ms: Date.parse(t.collectedAt ?? "") })).filter(t => t.at && Number.isFinite(t.ms));
  if (!stamped.length) return null;
  const sorted = [...stamped].sort((a, b) => a.ms - b.ms);
  return { oldest: sorted[0].at, newest: sorted[sorted.length - 1].at, withTime: stamped.length, withoutTime: (types ?? []).length - stamped.length };
}
