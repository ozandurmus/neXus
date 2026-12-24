/**
 * The label filter's rules (PO decision 2026-12-23): any of the chosen labels within a group, all groups together, plus
 * "not labelled" per group. Only approved labels are in the input. The chosen values are the `labels` URL parameter.
 */
import type { ApprovedLabels } from "../modules/platform-shared/labelsApi";

export type LabelGroups = ApprovedLabels["groups"];

export const LABEL_PARAM = "labels";
export const NOT_LABELLED_WORDS = "not labelled";

/** The filter value for "nothing from this group". */
export const notLabelledValue = (groupId: string) => `none.${groupId}`;

export const parseLabelFilter = (raw: string | null): string[] => (raw ? [...new Set(raw.split(",").filter(Boolean))] : []);

export const formatLabelFilter = (values: readonly string[]): string | null => (values.length ? values.join(",") : null);

/** Values of an address that name no label or group in use (removed since the link was made). */
export function unknownFilterValues(values: readonly string[], groups: LabelGroups): string[] {
  const known = new Set(groups.flatMap((g) => [notLabelledValue(g.id), ...g.labels.map((l) => l.id)]));
  return values.filter((v) => !known.has(v));
}

export function matchesLabelFilter(assigned: readonly string[] | undefined, values: readonly string[], groups: LabelGroups): boolean {
  if (values.length === 0) return true;
  const mine = new Set(assigned ?? []);
  return groups.every((group) => {
    const none = values.includes(notLabelledValue(group.id));
    const chosen = group.labels.filter((l) => values.includes(l.id));
    if (!none && chosen.length === 0) return true;
    if (chosen.some((l) => mine.has(l.id))) return true;
    return none && !group.labels.some((l) => mine.has(l.id));
  });
}

/** The labels a target carries, in group and label order. */
export function labelsOf(assigned: readonly string[] | undefined, groups: LabelGroups): { id: string; name: string; group: string }[] {
  const mine = new Set(assigned ?? []);
  return groups.flatMap((g) => g.labels.filter((l) => mine.has(l.id)).map((l) => ({ id: l.id, name: l.name, group: g.name })));
}

/** The chosen values in words, by group, as an export names them; a value no group knows is written as it is. */
export function labelFilterWords(values: readonly string[], groups: readonly { readonly id: string; readonly name: string; readonly labels: readonly { readonly id: string; readonly name: string }[] }[]): string {
  const parts = groups.flatMap((g) => {
    const names = [
      ...g.labels.filter((l) => values.includes(l.id)).map((l) => l.name),
      ...(values.includes(notLabelledValue(g.id)) ? [NOT_LABELLED_WORDS] : []),
    ];
    return names.length ? [`${g.name}: ${names.join(" or ")}`] : [];
  });
  const known = new Set(groups.flatMap((g) => [notLabelledValue(g.id), ...g.labels.map((l) => l.id)]));
  return [...parts, ...values.filter((v) => !known.has(v))].join("; ");
}

export const isUnlabelled = (assigned: readonly string[] | undefined, groups: LabelGroups) => labelsOf(assigned, groups).length === 0;
