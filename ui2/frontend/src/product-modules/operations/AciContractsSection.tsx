import { useEffect, useState } from "react";
import Box from "@mui/material/Box";
import Checkbox from "@mui/material/Checkbox";
import FormControlLabel from "@mui/material/FormControlLabel";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import { readAciContracts, type AciContractsAnswer, type GenericCell, type GenericTableRow } from "../../auth/adminApi";
import { m3 } from "../../theme/m3Theme";
import { TYPE } from "../../theme/tokens";
import { describeApiError } from "../../ui-kit/apiErrorText";
import { DataTable, type DataColumn } from "../../ui-kit/DataTable";
import { StatusChip } from "../../ui-kit/M3Widgets";
import { formatStamp, relativeAge } from "../../ui-kit/time";

const SEARCH_DEBOUNCE_MS = 250;
export const CONTRACTS_SENTENCE = "This is what the contracts say; Overwatch does not yet decide from them whether traffic passes.";

/**
 * Who may talk to whom on an ACI fabric, as its contracts say it: one row per consumer, provider and contract. The service
 * searches by address and pages; "no contract" lists the groups without any relation, which is not the same as blocked.
 */
export function AciContractsSection({ deviceId }: { readonly deviceId: string }) {
  const [draft, setDraft] = useState("");
  const [query, setQuery] = useState({ address: "", noContract: false, offset: 0 });
  const [answer, setAnswer] = useState<AciContractsAnswer | null>(null);
  const [failure, setFailure] = useState<string | null>(null);

  useEffect(() => {
    if (draft === query.address) return undefined;
    const timer = setTimeout(() => setQuery((q) => ({ ...q, address: draft, offset: 0 })), SEARCH_DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [draft, query.address]);

  useEffect(() => {
    let stale = false;
    setFailure(null);
    readAciContracts(deviceId, { address: query.address, no_contract: query.noContract, offset: query.offset })
      .then((next) => { if (!stale) setAnswer(next); })
      .catch((err: unknown) => { if (!stale) { setAnswer(null); setFailure(describeApiError(err)); } });
    return () => { stale = true; };
  }, [deviceId, query.address, query.noContract, query.offset]);

  const table = answer?.table;
  const columns: DataColumn<{ readonly row: GenericTableRow; readonly at: number }>[] = (table?.columns ?? []).map((column) => ({
    key: column.key,
    header: column.label,
    wrap: true,
    render: ({ row }) => String((row[column.key] as GenericCell) ?? "—"),
  }));
  const found = answer?.found_groups ?? [];

  return (
    <Box component="section" aria-label="Contracts" data-testid="aci-contracts">
      <Typography component="h3" sx={{ ...TYPE.section, m: 0 }}>Contracts</Typography>
      <Stack spacing={1} sx={{ mt: 0.5 }}>
        <Typography variant="body2">{CONTRACTS_SENTENCE}</Typography>
        <Stack direction="row" spacing={1.5} alignItems="center" flexWrap="wrap" useFlexGap>
          <TextField size="small" label="Search by address" value={draft} onChange={(e) => setDraft(e.target.value)} sx={{ minWidth: 260 }} />
          <FormControlLabel
            label="No contract"
            control={<Checkbox size="small" checked={query.noContract}
              onChange={(e) => { setAnswer(null); setQuery((q) => ({ ...q, noContract: e.target.checked, offset: 0 })); }} />}
          />
        </Stack>
        {failure && <Typography role="alert" variant="body2">{`The contracts could not be read: ${failure}`}</Typography>}
        {!answer && !failure && <Typography role="status" variant="body2">Loading the contracts…</Typography>}
        {answer?.address_note && <Typography variant="body2">{answer.address_note}</Typography>}
        {found.length > 0 && (
          <Typography variant="body2">
            {`Address found in: ${found.join(", ")}${answer && answer.found_more > 0 ? ` +${answer.found_more} more` : ""}`}
          </Typography>
        )}
        {table && table.state === "NOT_READ" && (
          <Stack direction="row" spacing={1} alignItems="center">
            <StatusChip tone="unknown" dense label="not read" />
            {table.note && <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>{table.note}</Typography>}
          </Stack>
        )}
        {table && table.state === "READ" && (
          <>
            <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>
              {[
                `read ${formatStamp(table.read_at)} (${relativeAge(table.read_at ?? "")})`,
                query.noContract
                  ? `${table.total} group${table.total === 1 ? "" : "s"} with no contract read`
                  : `${table.total} consumer–provider–contract row${table.total === 1 ? "" : "s"}`,
                table.matched !== table.total && `${table.matched} for this address`,
              ].filter(Boolean).join(" · ")}
            </Typography>
            {table.note && <Typography variant="body2">{table.note}</Typography>}
            <DataTable
              ariaLabel={table.title}
              columns={columns}
              rows={table.rows.map((row, i) => ({ row, at: table.offset + i }))}
              rowKey={({ at }) => String(at)}
              emptyText={table.total !== 0 ? "No row for this address."
                : query.noContract ? "Every read group has a contract relation." : "Read: no contract was returned."}
              page={{ offset: table.offset, size: answer.limit, total: table.matched ?? 0, noun: "rows",
                onPage: (offset) => setQuery((q) => ({ ...q, offset })) }}
            />
          </>
        )}
      </Stack>
    </Box>
  );
}
