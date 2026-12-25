import { useState, type MouseEvent } from "react";
import Link from "@mui/material/Link";
import Stack from "@mui/material/Stack";
import Table from "@mui/material/Table";
import TableBody from "@mui/material/TableBody";
import TableCell from "@mui/material/TableCell";
import TableHead from "@mui/material/TableHead";
import TableRow from "@mui/material/TableRow";
import Typography from "@mui/material/Typography";

import {
  listGenericDevices, requestGenericDeviceCheck, requestGenericDeviceRead, type GenericConnectionResult, type GenericDeviceRow,
  type GenericDevicesAnswer,
} from "../../auth/adminApi";
import { writeUrlParams } from "../../app-shell/urlParams";
import { describeApiError } from "../../ui-kit/apiErrorText";
import { PLANE_OPERATIONS } from "../../ui-kit/gateContext";
import { M3Button, StatusChip } from "../../ui-kit/M3Widgets";
import { vendorLabel } from "../../ui-kit/presenters";
import { RestrictedPanel, StatePanel, isRestricted } from "../../ui-kit/States";
import { relativeAge } from "../../ui-kit/time";
import type { Tone } from "../../ui-kit/tone";
import { useFetchOnMount } from "../../ui-kit/useFetchOnMount";
import { m3 } from "../../theme/m3Theme";
import { jobRunning, jobWords, readFacts } from "./genericReadWords";

const RESULT_WORDS: Readonly<Record<GenericConnectionResult, string>> = {
  REACHABLE: "reachable",
  NO_ROUTE_OR_REFUSED: "no route or connection refused",
  NO_TLS_ANSWER: "connection accepted but no TLS answer",
  CERTIFICATE_CHANGED: "certificate changed",
  NO_SSH_BANNER: "no SSH banner",
  TIMEOUT: "timeout",
};

/** The connection word of a row. UNKNOWN is never shown as reachable, and neither is a failure that is not yet confirmed. */
export function connectionWord(d: GenericDeviceRow): { readonly tone: Tone; readonly word: string } {
  if (d.disabled) return { tone: "neutral", word: "disabled, not checked" };
  if (d.connection_state === "NOT_REACHABLE") return { tone: "bad", word: "not reachable" };
  if (d.connection_state !== "REACHABLE") return { tone: "unknown", word: "UNKNOWN" };
  return d.last_check_result === "REACHABLE" ? { tone: "ok", word: "reachable" } : { tone: "warn", word: "last check failed" };
}

export function lastCheckWords(d: GenericDeviceRow): string {
  if (!d.last_check_result || !d.last_checked_at) return "never checked";
  return `${RESULT_WORDS[d.last_check_result] ?? "UNKNOWN"} · ${relativeAge(d.last_checked_at)}`;
}

/**
 * Operations > Device health > Generic Devices (PO 2026-12-24): switches, routers, ACI, NetScaler and F5, kept out of Inventory, with
 * whether Overwatch can reach each one. The check opens a connection and closes it: no login and no command. "Check now" only
 * queues a check for the worker. A Cisco Nexus switch, a Cisco APIC and a NetScaler can also be confirmed and read, by hand only; the list
 * shows counts, never the names or addresses read.
 */
export function GenericDevicesPanel() {
  const { data, error, rawError, refresh } = useFetchOnMount<GenericDevicesAnswer>(listGenericDevices, describeApiError);
  const [notice, setNotice] = useState<string | null>(null);

  const check = async (deviceId: string) => {
    try {
      const answer = await requestGenericDeviceCheck(deviceId);
      setNotice(answer.outcome === "ALREADY_REQUESTED"
        ? "A check of this device is already waiting. Refresh in a moment."
        : "Check requested. Refresh in a moment to see the result.");
      refresh();
    } catch (err) {
      setNotice(`The check was not requested: ${describeApiError(err)}`);
    }
  };

  const read = async (deviceId: string) => {
    try {
      const answer = await requestGenericDeviceRead(deviceId);
      setNotice(answer.outcome === "CONFIRM_REQUESTED"
        ? "Identity confirmation started. Refresh in a moment to see the result."
        : "Read started. Refresh in a moment to see the result.");
      refresh();
    } catch (err) {
      setNotice(`The read was not started: ${describeApiError(err)}`);
    }
  };

  if (rawError && isRestricted(rawError)) return <RestrictedPanel area="Generic Devices" />;
  if (error && !data) {
    return <StatePanel variant="error" title="Generic Devices could not be read" body={error}
      action={<M3Button emphasis="outlined" onClick={refresh}>Retry</M3Button>} />;
  }
  if (!data) return <Typography role="status" sx={{ p: 2 }}>Loading Generic Devices…</Typography>;
  const devices = data.devices ?? [];
  return (
    <Stack spacing={1.5} data-testid="generic-devices-panel">
      <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>
        {`Switches, routers, ACI, NetScaler and F5. Each enabled device gets one connection check every ${data.check_interval_minutes} minutes: a connection is opened and closed, with no login and no command. Two failed checks in a row turn a device to "not reachable". A Cisco Nexus switch, a Cisco APIC or a NetScaler is read only when someone starts it here.`}
      </Typography>
      <Stack direction="row" spacing={1.5} alignItems="center" flexWrap="wrap" useFlexGap>
        <Typography variant="body2" data-testid="generic-count">{`${data.total} generic device${data.total === 1 ? "" : "s"}`}</Typography>
        <M3Button emphasis="outlined" onClick={refresh}>Refresh</M3Button>
      </Stack>
      {notice && <Typography role="status" variant="body2">{notice}</Typography>}
      {devices.length === 0 ? (
        <StatePanel variant="empty" title="No generic device" body="No switch, router, ACI, NetScaler or F5 device is registered." />
      ) : (
        <Table size="small" aria-label="Generic devices">
          <TableHead>
            <TableRow>
              <TableCell>Name</TableCell>
              <TableCell>Vendor</TableCell>
              <TableCell>Connection</TableCell>
              <TableCell>Last connection check</TableCell>
              <TableCell>Last successful read</TableCell>
              <TableCell>Read from the device</TableCell>
              <TableCell>Action</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {devices.map((d) => {
              const state = connectionWord(d);
              const name = d.name ?? "UNKNOWN name";
              return (
                <TableRow key={d.device_id} data-testid={`generic-row-${d.device_id}`} hover sx={{ cursor: "pointer" }}
                  onClick={(event) => openFromRow(event, d.device_id)}>
                  <TableCell><Link component="button" type="button" onClick={() => openDevice(d.device_id)}>{name}</Link></TableCell>
                  <TableCell>{vendorLabel(d.vendor)}</TableCell>
                  <TableCell><StatusChip tone={state.tone} dense label={state.word} /></TableCell>
                  <TableCell>{d.check_requested ? `${lastCheckWords(d)} (check requested)` : lastCheckWords(d)}</TableCell>
                  <TableCell>
                    {d.last_successful_read_at ? relativeAge(d.last_successful_read_at) : "never read"}
                    {d.read?.state === "PARTIAL" && " (partial)"}
                  </TableCell>
                  <TableCell>
                    <ReadCell device={d} />
                  </TableCell>
                  <TableCell>
                    <M3Button emphasis="text" plane={PLANE_OPERATIONS} disabled={d.disabled || d.check_requested}
                      onClick={() => void check(d.device_id)}>Check now</M3Button>
                    {d.read_supported && (
                      <M3Button emphasis="text" plane={PLANE_OPERATIONS} disabled={d.disabled || jobRunning(d)}
                        onClick={() => void read(d.device_id)}>
                        {d.enrollment_state === "DRAFT" ? "Confirm identity" : "Read now"}
                      </M3Button>
                    )}
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      )}
    </Stack>
  );
}

/** The page of one device, at its own address. */
function openDevice(deviceId: string): void {
  writeUrlParams({ generic_device: deviceId }, "push");
}

/** A click anywhere on the row opens the device; its buttons and links keep their own meaning. */
function openFromRow(event: MouseEvent, deviceId: string): void {
  if (!(event.target as HTMLElement).closest("button, a")) openDevice(deviceId);
}

/** Identity and counts of one switch, APIC or NetScaler; other kinds have no regular read. */
function ReadCell({ device }: { readonly device: GenericDeviceRow }) {
  if (!device.read_supported) return <>no regular read</>;
  const job = jobWords(device);
  const facts = device.read ? readFacts(device.read, device.vendor) : [];
  return (
    <Stack spacing={0.25}>
      {device.identity_warning && <span><StatusChip tone="warn" dense label="identity changed" /></span>}
      {device.enrollment_state === "DRAFT" && <Typography variant="caption">identity not confirmed</Typography>}
      {device.vendor === "cisco_apic" && device.enrollment_state !== "DRAFT"
        && <Typography variant="caption">confirmed, fabric identity UNKNOWN</Typography>}
      {device.vendor === "citrix_adc" && device.enrollment_state !== "DRAFT"
        && <Typography variant="caption">confirmed, unit identity UNKNOWN</Typography>}
      {job && <Typography variant="caption">{job}</Typography>}
      {facts.map((fact) => <Typography key={fact} variant="caption">{fact}</Typography>)}
    </Stack>
  );
}
