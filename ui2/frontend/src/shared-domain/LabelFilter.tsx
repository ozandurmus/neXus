import { useCallback, useEffect, useState } from "react";
import Box from "@mui/material/Box";
import Checkbox from "@mui/material/Checkbox";
import Chip from "@mui/material/Chip";
import Divider from "@mui/material/Divider";
import Menu from "@mui/material/Menu";
import MenuItem from "@mui/material/MenuItem";
import Typography from "@mui/material/Typography";
import { getApprovedLabels, type ApprovedLabels } from "../modules/platform-shared/labelsApi";
import { urlParam, useUrlParamSync, writeUrlParams } from "../ui-kit/locationStore";
import { m3 } from "../theme/m3Theme";
import {
  LABEL_PARAM, NOT_LABELLED_WORDS, formatLabelFilter, isUnlabelled, labelsOf, matchesLabelFilter, notLabelledValue,
  parseLabelFilter, unknownFilterValues,
} from "./labelModel";

export interface ApprovedLabelsRead {
  /** Null while loading and when the labels could not be read. */
  readonly labels: ApprovedLabels | null;
  readonly unreadable: boolean;
}

/** The groups and approved assignments, read once per mounted screen. An answer of another shape counts as unreadable. */
export function useApprovedLabels(): ApprovedLabelsRead {
  const [read, setRead] = useState<ApprovedLabelsRead>({ labels: null, unreadable: false });
  useEffect(() => {
    let live = true;
    Promise.resolve()
      .then(getApprovedLabels)
      .then((answer) => {
        const usable = Array.isArray(answer?.groups) && Boolean(answer.devices) && Boolean(answer.policies);
        if (live) setRead({ labels: usable ? answer : null, unreadable: !usable });
      })
      .catch(() => { if (live) setRead({ labels: null, unreadable: true }); });
    return () => { live = false; };
  }, []);
  return read;
}

/** The chosen filter values, kept in the address (`labels=`). */
export function useLabelFilter(): readonly [readonly string[], (next: readonly string[]) => void] {
  const [values, setValues] = useState<readonly string[]>(() => parseLabelFilter(urlParam(LABEL_PARAM)));
  useUrlParamSync(LABEL_PARAM, useCallback((raw: string | null) => setValues(parseLabelFilter(raw)), []));
  const change = useCallback((next: readonly string[]) => {
    setValues(next);
    writeUrlParams({ [LABEL_PARAM]: formatLabelFilter(next) }, "replace");
  }, []);
  return [values, change];
}

/**
 * Whether a target passes the filter. While the labels are loading or unreadable nothing is filtered out: the filter line
 * says so.
 */
export function passesLabelFilter(read: ApprovedLabelsRead, kind: "DEVICE" | "POLICY", id: string, values: readonly string[]): boolean {
  if (!read.labels || values.length === 0) return true;
  const map = kind === "DEVICE" ? read.labels.devices : read.labels.policies;
  return matchesLabelFilter(map[id], values, read.labels.groups);
}

/**
 * One menu per label group, any of the chosen within a group and every group together, plus "not labelled". {@code ids} are
 * the targets of the list before this filter, so that the counts are of that list and unlabelled ones are always counted.
 * A form that has no list of its targets (the report form) leaves {@code ids} out and shows no count.
 */
export function LabelFilter({ read, kind, ids, value, onChange }: {
  readonly read: ApprovedLabelsRead;
  readonly kind: "DEVICE" | "POLICY";
  readonly ids?: readonly string[];
  readonly value: readonly string[];
  readonly onChange: (next: readonly string[]) => void;
}) {
  const [open, setOpen] = useState<{ groupId: string; anchor: HTMLElement } | null>(null);
  if (read.unreadable) {
    return (
      <Typography variant="caption" data-testid="label-filter-unreadable" sx={{ color: m3.onSurfaceVar }}>
        Labels UNKNOWN: they could not be read{value.length ? ", so the list is not filtered by label." : "."}
      </Typography>
    );
  }
  const labels = read.labels;
  if (!labels || labels.groups.length === 0) return null;
  const map = kind === "DEVICE" ? labels.devices : labels.policies;
  const unlabelled = (ids ?? []).filter((id) => isUnlabelled(map[id], labels.groups));
  const hidden = unlabelled.filter((id) => !matchesLabelFilter(map[id], value, labels.groups)).length;
  const gone = unknownFilterValues(value, labels.groups).length;
  const toggle = (item: string) => onChange(value.includes(item) ? value.filter((v) => v !== item) : [...value, item]);
  const noun = kind === "DEVICE" ? "devices" : "policies";
  return (
    <Box data-testid="label-filter" role="group" aria-label="Label filter" sx={{ display: "flex", alignItems: "center", gap: 0.75, flexWrap: "wrap" }}>
      {labels.groups.map((group) => {
        const chosen = [
          ...group.labels.filter((l) => value.includes(l.id)).map((l) => l.name),
          ...(value.includes(notLabelledValue(group.id)) ? [NOT_LABELLED_WORDS] : []),
        ];
        return (
          <Chip key={group.id} size="small" clickable aria-haspopup="menu"
            onClick={(e) => setOpen({ groupId: group.id, anchor: e.currentTarget })}
            label={chosen.length ? `${group.name}: ${chosen.join(", ")}` : `${group.name} ▾`}
            sx={{ height: "auto", minHeight: 24, maxWidth: "100%", fontSize: 12, borderRadius: "8px", "& .MuiChip-label": { whiteSpace: "normal" },
              border: `1px solid ${chosen.length ? m3.primary : m3.outlineVar}`, bgcolor: chosen.length ? m3.secondaryContainer : m3.scLow }} />
        );
      })}
      {value.length > 0 && <Chip size="small" clickable label="Clear labels" onClick={() => onChange([])} sx={{ height: 24, fontSize: 12, borderRadius: "8px" }} />}
      {(ids || gone > 0) && <Typography variant="caption" data-testid="label-filter-counts" sx={{ color: m3.onSurfaceVar }}>
        {ids && <>{unlabelled.length} of {ids.length} {noun} {NOT_LABELLED_WORDS}{hidden > 0 ? `, ${hidden} of them hidden by this filter` : ""}</>}
        {gone > 0 ? `${ids ? " · " : ""}${gone} filter value${gone === 1 ? "" : "s"} of this address no longer exist` : ""}
      </Typography>}
      {labels.groups.map((group) => (
        <Menu key={group.id} anchorEl={open?.anchor} open={open?.groupId === group.id} onClose={() => setOpen(null)}>
          {group.labels.map((label) => (
            <MenuItem key={label.id} dense role="menuitemcheckbox" aria-checked={value.includes(label.id)} onClick={() => toggle(label.id)}>
              <Checkbox size="small" tabIndex={-1} checked={value.includes(label.id)} sx={{ py: 0 }} />
              {label.name}{ids && ` · ${ids.filter((id) => map[id]?.includes(label.id)).length}`}
            </MenuItem>
          ))}
          <Divider />
          <MenuItem dense role="menuitemcheckbox" aria-checked={value.includes(notLabelledValue(group.id))} onClick={() => toggle(notLabelledValue(group.id))}>
            <Checkbox size="small" tabIndex={-1} checked={value.includes(notLabelledValue(group.id))} sx={{ py: 0 }} />
            Not labelled{ids && ` · ${ids.filter((id) => !labelsOf(map[id], [group]).length).length}`}
          </MenuItem>
        </Menu>
      ))}
    </Box>
  );
}
