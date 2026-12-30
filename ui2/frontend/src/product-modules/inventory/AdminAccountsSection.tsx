import Box from "@mui/material/Box";
import Stack from "@mui/material/Stack";
import Table from "@mui/material/Table";
import TableBody from "@mui/material/TableBody";
import TableCell from "@mui/material/TableCell";
import TableHead from "@mui/material/TableHead";
import TableRow from "@mui/material/TableRow";
import Typography from "@mui/material/Typography";

import {
  getDeviceAdminAccounts,
  getDeviceConfiguration,
  type AdminAccountRow,
  type DeviceAdminAccounts,
  type DeviceConfiguration,
} from "../../auth/adminApi";
import { describeApiError } from "../../ui-kit/apiErrorText";
import { M3Button, StatusChip } from "../../ui-kit/M3Widgets";
import { formatUtc } from "../../ui-kit/time";
import { useFetchOnMount } from "../../ui-kit/useFetchOnMount";
import { MONO } from "../../theme/m3Theme";

/** The one word for a YES / NO / UNKNOWN flag; UNKNOWN stays its own state (the configuration does not say), never "no". */
function flagTone(value: string, goodWhenYes: boolean): "ok" | "warn" | "neutral" {
  if (value === "YES") return goodWhenYes ? "ok" : "neutral";
  if (value === "NO") return goodWhenYes ? "warn" : "neutral";
  return "neutral";
}

/** Why the account list is empty: the configuration says so, or it does not know. Never "none stored" (ADM-01). */
type EmptyReason = "NOT_COLLECTED" | "NOT_READABLE" | "NO_ROW";

function emptyReason(configuration: DeviceConfiguration): EmptyReason {
  if (configuration.collected_at === null) return "NOT_COLLECTED";
  if (!configuration.text_readable) return "NOT_READABLE";
  return "NO_ROW";
}

const EMPTY_TEXT: Record<EmptyReason, string> = {
  NOT_COLLECTED: "Administrator accounts UNKNOWN: no configuration has been collected for this device yet.",
  NOT_READABLE: "Administrator accounts UNKNOWN: the stored configuration is not readable in this session.",
  NO_ROW: "Administrator accounts UNKNOWN: the stored configuration yielded no account row this build reads for its vendor.",
};

function sourceLabel(auth: string): string {
  return auth === "TACACS_PLUS" ? "TACACS+" : auth === "REMOTE" ? "Remote" : auth === "LOCAL" ? "Local" : auth === "UNKNOWN" ? "UNKNOWN" : auth;
}

/**
 * ADM-01: the administrator accounts this device's stored configuration states, under the configuration view (read
 * permission as the configuration itself). Names, roles and flags only: no password, hash, key or real name is stored or
 * shown. A flag the configuration does not state reads UNKNOWN. In the AIView session the names are keyed pseudonyms.
 */
export function AdminAccountsSection({ deviceId }: { readonly deviceId: string }) {
  // The account list and the configuration load independently: the list alone decides the table, the empty state and
  // its error line; a failed configuration read only changes the UNKNOWN wording (never hides loaded rows).
  const fetched = useFetchOnMount<DeviceAdminAccounts>(() => getDeviceAdminAccounts(deviceId), describeApiError);
  const config = useFetchOnMount<DeviceConfiguration>(() => getDeviceConfiguration(deviceId), describeApiError);
  const refreshBoth = () => {
    fetched.refresh();
    config.refresh();
  };
  const accounts: readonly AdminAccountRow[] = fetched.data?.accounts ?? [];
  const collected = fetched.data?.collected_at ?? null;
  const reason = config.data ? emptyReason(config.data) : null;
  return (
    <Box component="section" aria-label="Administrator accounts" data-admin-accounts>
      <Stack direction="row" alignItems="center" justifyContent="space-between" sx={{ mb: 0.5 }}>
        <Typography variant="subtitle1">Administrator accounts</Typography>
        {fetched.error && <M3Button emphasis="outlined" onClick={refreshBoth}>Retry</M3Button>}
      </Stack>
      {fetched.error ? (
        <Typography variant="body2" color="text.secondary">Administrator accounts unavailable: {fetched.error}</Typography>
      ) : !fetched.data ? (
        <Typography variant="body2" color="text.secondary">Loading administrator accounts…</Typography>
      ) : accounts.length === 0 ? (
        config.error ? (
          <Stack direction="row" alignItems="center" spacing={1}>
            <StatusChip tone="neutral" label="UNKNOWN" dense />
            <Typography variant="body2" color="text.secondary">
              Administrator accounts UNKNOWN: the stored configuration could not be read just now ({config.error}).
            </Typography>
          </Stack>
        ) : !config.data ? (
          <Typography variant="body2" color="text.secondary">Loading administrator accounts…</Typography>
        ) : (
          <Stack direction="row" alignItems="center" spacing={1}>
            <StatusChip tone="neutral" label="UNKNOWN" dense />
            <Typography variant="body2" color="text.secondary">{EMPTY_TEXT[reason ?? "NOT_COLLECTED"]}</Typography>
          </Stack>
        )
      ) : (
        <>
          <Typography variant="body2" color="text.secondary" sx={{ mb: 0.5 }}>
            {accounts.length} account{accounts.length === 1 ? "" : "s"} · from the stored configuration{collected ? ` collected ${formatUtc(collected)}` : ""} ·
            never a password, hash, key or real name
          </Typography>
          <Table size="small" aria-label="Administrator accounts table">
            <TableHead>
              <TableRow>
                <TableCell>Account</TableCell>
                <TableCell>Role or profile</TableCell>
                <TableCell>Authentication</TableCell>
                <TableCell>Second factor</TableCell>
                <TableCell>Public key</TableCell>
                <TableCell>Password</TableCell>
                <TableCell>Detail</TableCell>
                <TableCell>Enabled</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {accounts.map((a) => (
                <TableRow key={`${a.source}:${a.account_name}`}>
                  <TableCell sx={{ fontFamily: MONO }}>{a.account_name}</TableCell>
                  <TableCell>{a.role}</TableCell>
                  <TableCell>{sourceLabel(a.auth_source)}</TableCell>
                  <TableCell><StatusChip tone={flagTone(a.two_factor, true)} label={a.two_factor} dense /></TableCell>
                  <TableCell><StatusChip tone={flagTone(a.public_key, false)} label={a.public_key} dense /></TableCell>
                  <TableCell><StatusChip tone={flagTone(a.password_set, false)} label={a.password_set} dense /></TableCell>
                  <TableCell>{a.detail || "-"}</TableCell>
                  <TableCell><StatusChip tone="neutral" label={a.enabled ?? "UNKNOWN"} dense /></TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          {config.error && (
            <Typography variant="body2" color="text.secondary" sx={{ mt: 0.5 }}>
              Stored configuration state UNKNOWN: it could not be read just now ({config.error}).
            </Typography>
          )}
        </>
      )}
    </Box>
  );
}
