import type { ReactNode } from "react";
import Box from "@mui/material/Box";
import Checkbox from "@mui/material/Checkbox";
import Link from "@mui/material/Link";

import type { GenericDeviceRow } from "../../../auth/adminApi";
import { ProductIcon, type ProductShape } from "../../../shared-domain/ProductIcons";
import type { DataColumn } from "../../../ui-kit/DataTable";
import { StatusChip } from "../../../ui-kit/M3Widgets";
import { relativeAge } from "../../../ui-kit/time";
import type { Tone } from "../../../ui-kit/tone";
import { completeReadWords, keyCounts, plannedReadWords } from "../genericReadWords";
import { SORT_COLUMNS, connectionWord, kindLabel, lastCheckWords, readState } from "./model";

const SHAPES: Readonly<Record<string, ProductShape>> = {
  cisco_nxos: "switch", cisco_apic: "aci", citrix_adc: "load_balancer", f5_bigip: "load_balancer",
  cisco_iosxr: "router", cisco_ios: "router",
};

export interface RowSelection {
  readonly selected: ReadonlySet<string>;
  readonly toggle: (deviceId: string) => void;
  /** All rows the search and filters show, on every page. */
  readonly all: "none" | "some" | "every";
  readonly toggleAll: () => void;
}

const sorted = (key: string, words?: { readonly asc: string; readonly desc: string }) => {
  const column = SORT_COLUMNS.find((c) => c.key === key)!;
  return { value: column.value, kind: column.kind, firstDirection: column.firstDirection, words };
};
const BY_AGE = { asc: "oldest first", desc: "newest first" };
const BY_STATE = { asc: "worst first", desc: "best first" };

export function genericColumns(selection: RowSelection, open: (deviceId: string) => void): ReadonlyArray<DataColumn<GenericDeviceRow>> {
  return [
    {
      key: "select", width: 44,
      header: (
        <Checkbox size="small" sx={{ p: 0.25 }} inputProps={{ "aria-label": "Select all shown" }}
          checked={selection.all === "every"} indeterminate={selection.all === "some"} onChange={selection.toggleAll} />
      ),
      render: (d) => (
        <Box component="span" onClick={(event) => event.stopPropagation()}>
          <Checkbox size="small" sx={{ p: 0.25 }} inputProps={{ "aria-label": `Select ${d.name ?? "UNKNOWN name"}` }}
            checked={selection.selected.has(d.device_id)} onChange={() => selection.toggle(d.device_id)} />
        </Box>
      ),
    },
    {
      key: "name", header: "Name", sort: sorted("name"), title: (d) => d.name ?? "UNKNOWN name",
      render: (d) => (
        <Box component="span" sx={{ display: "inline-flex", alignItems: "center", gap: 0.75, maxWidth: "100%" }}>
          <ProductIcon shape={SHAPES[d.vendor] ?? "other"} vendor={d.vendor} size={20} />
          <Link component="button" type="button" onClick={(event) => { event.stopPropagation(); open(d.device_id); }}>
            {d.name ?? "UNKNOWN name"}
          </Link>
          {d.identity_warning && <StatusChip tone="warn" dense label="identity changed" />}
        </Box>
      ),
    },
    { key: "kind", header: "Kind", width: 110, sort: sorted("kind"), render: (d) => kindLabel(d.vendor) },
    {
      key: "connection", header: "Connection", width: 150, sort: sorted("connection", BY_STATE),
      render: (d) => <Chip {...connectionWord(d)} />,
    },
    {
      key: "checked", header: "Last check", width: 190, sort: sorted("checked", BY_AGE),
      render: (d) => (d.check_requested ? `${lastCheckWords(d)} (check requested)` : lastCheckWords(d)),
    },
    {
      key: "read-at", header: "Last successful read", width: 150, sort: sorted("read-at", BY_AGE),
      render: (d) => (d.last_successful_read_at ? relativeAge(d.last_successful_read_at) : d.read_supported ? "never read" : "—"),
    },
    {
      key: "complete-at", header: "Last complete read", width: 170,
      render: (d) => (
        <Box component="span" sx={{ display: "inline-flex", alignItems: "center", gap: 0.75 }}>
          {completeReadWords(d)}
          {d.read_stale && <StatusChip tone="warn" dense label="stale" />}
        </Box>
      ),
    },
    { key: "next-read", header: "Next planned read", width: 200, render: (d) => plannedReadWords(d) },
    {
      key: "read", header: "Read result", width: 210, sort: sorted("read", BY_STATE), title: (d) => readState(d).detail ?? undefined,
      render: (d) => {
        const state = readState(d);
        return <Chip tone={state.tone} word={state.at ? `${state.word} · ${relativeAge(state.at)}` : state.word} />;
      },
    },
    {
      key: "counts", header: "Read from the device", width: 300,
      title: (d) => (d.read ? keyCounts(d.read, d.vendor).all.join("; ") || undefined : undefined),
      render: (d): ReactNode => {
        if (!d.read_supported || !d.read) return "—";
        const counts = keyCounts(d.read, d.vendor);
        const more = counts.more > 0 ? ` · +${counts.more} more` : "";
        return counts.shown.length > 0 ? `${counts.shown.join(" · ")}${more}` : counts.more > 0 ? `+${counts.more} more` : "—";
      },
    },
  ];
}

function Chip({ tone, word }: { readonly tone: Tone; readonly word: string }) {
  return <StatusChip tone={tone} dense label={word} />;
}
