import { useEffect, useState } from "react";
import Box from "@mui/material/Box";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import {
  readGenericDevice, type GenericCell, type GenericDeviceDetail, type GenericDeviceTable, type GenericTableRow,
} from "../auth/adminApi";
import { m3 } from "../theme/m3Theme";
import { TYPE } from "../theme/tokens";
import { describeApiError } from "../ui-kit/apiErrorText";
import { downloadText, toCsv } from "../ui-kit/csv";
import { DataTable, type DataColumn } from "../ui-kit/DataTable";
import { M3Button, StatusChip } from "../ui-kit/M3Widgets";
import { StatePanel } from "../ui-kit/States";
import { formatStamp, relativeAge } from "../ui-kit/time";
import { useFetchOnMount } from "../ui-kit/useFetchOnMount";

/** The most rows one CSV download asks the service for. */
export const GENERIC_CSV_LIMIT = 100_000;
const FILTER_DEBOUNCE_MS = 250;

/** A null cell is "not applicable"; an unreadable value arrives as the word UNKNOWN. */
const cell = (value: GenericCell | undefined) => (value === null || value === undefined || value === "" ? "—" : String(value));

/** The CSV of one table as shown: one line per row, or per opened row where rows open. */
export function genericTableCsv(table: GenericDeviceTable): string {
  const header = [...table.columns.map((c) => c.label), ...table.child_columns.map((c) => c.label)];
  const lines = table.rows.flatMap((row) => {
    const own = table.columns.map((c) => row[c.key] as GenericCell);
    if (table.child_columns.length === 0) return [own];
    const children = row.children?.length ? row.children : [{}];
    return children.map((child: Readonly<Record<string, GenericCell>>) => [...own, ...table.child_columns.map((c) => child[c.key])]);
  });
  return toCsv([header, ...lines]);
}

/**
 * The tables of one Generic Device (PO 2026-12-24), used by the device page and meant for the network map's side panel.
 * Each table has its own text filter and pages; the service does both, so a table of tens of thousands of routes stays
 * usable. A part that was not read says so and draws no table: it is never shown as empty.
 */
export function GenericDeviceTableList({ deviceId, tables, limit }: {
  readonly deviceId: string;
  readonly tables: GenericDeviceDetail["tables"];
  readonly limit: number;
}) {
  return (
    <Stack spacing={2.5}>
      {tables.map((table) => <TableSection key={table.key} deviceId={deviceId} first={table} limit={limit} />)}
    </Stack>
  );
}

/** The same tables for a caller that only has the device id (a side panel). */
export function GenericDeviceTables({ deviceId }: { readonly deviceId: string }) {
  const { data, error, refresh } = useFetchOnMount<GenericDeviceDetail>(() => readGenericDevice(deviceId), describeApiError);
  if (error && !data) {
    return <StatePanel variant="error" title="The device could not be read" body={error}
      action={<M3Button emphasis="outlined" onClick={refresh}>Retry</M3Button>} />;
  }
  if (!data) return <Typography role="status" sx={{ p: 2 }}>Loading…</Typography>;
  return <GenericDeviceTableList deviceId={deviceId} tables={data.tables} limit={data.limit} />;
}

function TableSection({ deviceId, first, limit }: { readonly deviceId: string; readonly first: GenericDeviceTable; readonly limit: number }) {
  const [draft, setDraft] = useState("");
  const [query, setQuery] = useState({ filter: "", offset: 0 });
  const [fetched, setFetched] = useState<GenericDeviceTable | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const [open, setOpen] = useState<ReadonlySet<number>>(new Set());
  const paged = query.filter !== "" || query.offset > 0;

  useEffect(() => {
    if (draft === query.filter) return undefined;
    const timer = setTimeout(() => setQuery({ filter: draft, offset: 0 }), FILTER_DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [draft, query.filter]);

  useEffect(() => {
    setOpen(new Set());
    setFailure(null);
    if (!paged) {
      setFetched(null);
      return undefined;
    }
    let stale = false;
    readGenericDevice(deviceId, { table: first.key, filter: query.filter, offset: query.offset, limit })
      .then((answer) => { if (!stale) setFetched(answer.tables[0] ?? null); })
      .catch((err: unknown) => { if (!stale) setFailure(describeApiError(err)); });
    return () => { stale = true; };
  }, [deviceId, first, limit, paged, query.filter, query.offset]);

  const table = paged && fetched ? fetched : first;
  const download = async () => {
    try {
      const answer = await readGenericDevice(deviceId, { table: first.key, filter: query.filter, limit: GENERIC_CSV_LIMIT });
      downloadText(`generic-device-${first.key}.csv`, genericTableCsv(answer.tables[0]));
    } catch (err) {
      setFailure(describeApiError(err));
    }
  };

  const columns: DataColumn<{ readonly row: GenericTableRow; readonly at: number }>[] = table.columns.map((column) => ({
    key: column.key,
    header: column.label,
    wrap: true,
    render: ({ row }) => cell(row[column.key] as GenericCell),
  }));
  if (table.child_columns.length > 0) {
    columns.push({
      key: "children",
      header: "Real servers",
      render: ({ row, at }) => (
        <M3Button emphasis="text"
          onClick={() => setOpen((current) => { const next = new Set(current); if (!next.delete(at)) next.add(at); return next; })}>
          {`${open.has(at) ? "Hide" : "Show"} ${row.children_note && !row.children?.length ? "(not read)" : row.children?.length ?? 0}`}
        </M3Button>
      ),
    });
  }
  const rows = table.rows.map((row, i) => ({ row, at: table.offset + i }));

  return (
    <Box component="section" aria-label={table.title} data-testid={`generic-table-${table.key}`}>
      <Typography component="h3" sx={{ ...TYPE.section, m: 0 }}>{table.title}</Typography>
      {table.state === "NOT_APPLICABLE" ? (
        <Typography variant="body2" sx={{ mt: 0.5 }}>
          {`${table.note} (read ${formatStamp(table.read_at)}, ${relativeAge(table.read_at ?? "")})`}
        </Typography>
      ) : table.state === "NOT_READ" ? (
        <Stack direction="row" spacing={1} alignItems="center" sx={{ mt: 0.5 }}>
          <StatusChip tone="unknown" dense label="not read" />
          {table.note && <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>{table.note}</Typography>}
        </Stack>
      ) : (
        <Stack spacing={1} sx={{ mt: 0.5 }}>
          <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>
            {[
              `read ${formatStamp(table.read_at)} (${relativeAge(table.read_at ?? "")})`,
              `${table.total} row${table.total === 1 ? "" : "s"}`,
              query.filter && `${table.matched} match the filter`,
              table.skipped > 0 && `${table.skipped} entries not readable`,
            ].filter(Boolean).join(" · ")}
          </Typography>
          {table.note && <Typography variant="body2">{table.note}</Typography>}
          <Stack direction="row" spacing={1.5} alignItems="center" flexWrap="wrap" useFlexGap>
            <TextField size="small" label={`Filter ${table.title}`} value={draft} onChange={(e) => setDraft(e.target.value)} sx={{ minWidth: 260 }} />
            <M3Button emphasis="outlined" onClick={() => void download()}>Download CSV</M3Button>
          </Stack>
          {failure && <Typography role="alert" variant="body2">{failure}</Typography>}
          <DataTable
            ariaLabel={table.title}
            columns={columns}
            rows={rows}
            rowKey={({ at }) => String(at)}
            emptyText={table.total === 0 ? "Read: the device reported none." : "No row matches the filter."}
            page={{ offset: table.offset, size: limit, total: table.matched ?? 0, onPage: (offset) => setQuery({ filter: query.filter, offset }), noun: "rows" }}
            renderExpanded={table.child_columns.length === 0 ? undefined : ({ row, at }) => (open.has(at) ? <Children table={table} row={row} /> : null)}
          />
        </Stack>
      )}
    </Box>
  );
}

/** What opens under a row: the real servers of a virtual server. */
function Children({ table, row }: { readonly table: GenericDeviceTable; readonly row: GenericTableRow }) {
  const children = row.children ?? [];
  return (
    <Stack spacing={0.5}>
      {row.children_note && <Typography variant="body2">{row.children_note}</Typography>}
      {children.length === 0 ? (
        !row.children_note && <Typography variant="body2">No real server is bound.</Typography>
      ) : (
        <DataTable
          ariaLabel={`Real servers of ${cell(row.name as GenericCell)}`}
          columns={table.child_columns.map((c) => ({
            key: c.key, header: c.label, wrap: true, render: (child: Readonly<Record<string, GenericCell>>) => cell(child[c.key]),
          }))}
          rows={children}
          rowKey={(_child, index) => String(index)}
        />
      )}
    </Stack>
  );
}
