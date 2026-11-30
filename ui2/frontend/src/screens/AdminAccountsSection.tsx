import Box from "@mui/material/Box";
import Stack from "@mui/material/Stack";
import Table from "@mui/material/Table";
import TableBody from "@mui/material/TableBody";
import TableCell from "@mui/material/TableCell";
import TableHead from "@mui/material/TableHead";
import TableRow from "@mui/material/TableRow";
import Typography from "@mui/material/Typography";

import { getDeviceAdminAccounts, type AdminAccountRow, type DeviceAdminAccounts } from "../auth/adminApi";
import { describeApiError } from "../shell/apiErrorText";
import { M3Button, StatusChip } from "../shell/M3Widgets";
import { formatUtc } from "../shell/time";
import { useFetchOnMount } from "../shell/useFetchOnMount";
import { MONO } from "../theme/m3Theme";

/** The one word for a YES / NO / UNKNOWN flag; UNKNOWN stays its own state (the configuration does not say), never "no". */
function flagTone(value: string, goodWhenYes: boolean): "ok" | "warn" | "neutral" {
  if (value === "YES") return goodWhenYes ? "ok" : "neutral";
  if (value === "NO") return goodWhenYes ? "warn" : "neutral";
  return "neutral";
}

function sourceLabel(auth: string): string {
  return auth === "TACACS_PLUS" ? "TACACS+" : auth === "REMOTE" ? "Remote" : auth === "LOCAL" ? "Local" : auth === "UNKNOWN" ? "UNKNOWN" : auth;
}

/**
 * ADM-01: the administrator accounts this device's stored configuration states, under the configuration view (read
 * permission as the configuration itself). Names, roles and flags only: no password, hash, key or real name is stored or
 * shown. A flag the configuration does not state reads UNKNOWN. In the AIView session the names are keyed pseudonyms.
 */
export function AdminAccountsSection({ deviceId }: { readonly deviceId: string }) {
  const fetched = useFetchOnMount<DeviceAdminAccounts>(() => getDeviceAdminAccounts(deviceId), describeApiError);
  const accounts: readonly AdminAccountRow[] = fetched.data?.accounts ?? [];
  const collected = fetched.data?.collected_at ?? null;
  return (
    <Box component="section" aria-label="Administrator accounts" data-admin-accounts>
      <Stack direction="row" alignItems="center" justifyContent="space-between" sx={{ mb: 0.5 }}>
        <Typography variant="subtitle1">Administrator accounts</Typography>
        {fetched.error && <M3Button emphasis="outlined" onClick={fetched.refresh}>Retry</M3Button>}
      </Stack>
      {fetched.error ? (
        <Typography variant="body2" color="text.secondary">Administrator accounts unavailable: {fetched.error}</Typography>
      ) : !fetched.data ? (
        <Typography variant="body2" color="text.secondary">Loading administrator accounts…</Typography>
      ) : accounts.length === 0 ? (
        <Typography variant="body2" color="text.secondary">
          No administrator account is stored for this device yet. They are read from the stored configuration at its next collection.
        </Typography>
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
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </>
      )}
    </Box>
  );
}
