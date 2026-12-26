import { useState } from "react";
import Stack from "@mui/material/Stack";
import Typography from "@mui/material/Typography";

import {
  readGenericDevice, requestGenericDeviceRead, type GenericDeviceDetail,
} from "../../auth/adminApi";
import { writeUrlParams } from "../../app-shell/urlParams";
import { GenericDeviceTableList } from "../../shared-domain/GenericDeviceTables";
import { m3 } from "../../theme/m3Theme";
import { TYPE } from "../../theme/tokens";
import { describeApiError } from "../../ui-kit/apiErrorText";
import { PLANE_OPERATIONS } from "../../ui-kit/gateContext";
import { M3Button, M3Tabs, StatusChip } from "../../ui-kit/M3Widgets";
import { vendorLabel } from "../../ui-kit/presenters";
import { RestrictedPanel, StatePanel, isRestricted } from "../../ui-kit/States";
import { formatStamp, relativeAge } from "../../ui-kit/time";
import { useFetchOnMount } from "../../ui-kit/useFetchOnMount";
import { AciContractsSection } from "./AciContractsSection";
import { GenericDeviceConfigurationTab } from "./GenericDeviceConfigurationTab";
import { connectionWord, lastCheckWords } from "./generic/model";
import { completeReadWords, jobRunning, jobWords, plannedReadWords, reasonWords } from "./genericReadWords";

const READ_STATE_WORDS = { RUNNING: "running", COMPLETE: "complete", PARTIAL: "partial", FAILED: "failed",
  COMPLETE_EXCEPT_COUNTS: "read; pools not evaluated yet" } as const;

/**
 * One Generic Device (PO 2026-12-24): what it is, whether Overwatch can reach it, how the last read went and the tables of
 * what was read. Its address is `?tab=generic-devices&generic_device=<opaque id>`. Stored data only; "Read now" starts the
 * vendor's existing read job, where there is one, and the business-hours question is the usual one.
 */
export function GenericDevicePage({ deviceId }: { readonly deviceId: string }) {
  const { data, error, rawError, refresh } = useFetchOnMount<GenericDeviceDetail>(
    () => readGenericDevice(deviceId), describeApiError);
  const [notice, setNotice] = useState<string | null>(null);
  const back = <M3Button emphasis="text" onClick={() => writeUrlParams({ generic_device: null }, "push")}>All generic devices</M3Button>;

  if (rawError && isRestricted(rawError)) return <RestrictedPanel area="Generic Devices" />;
  if (error && !data) {
    return (
      <Stack spacing={1} alignItems="flex-start">
        {back}
        <StatePanel variant="error" title="The device could not be read" body={error}
          action={<M3Button emphasis="outlined" onClick={refresh}>Retry</M3Button>} />
      </Stack>
    );
  }
  if (!data) return <Typography role="status" sx={{ p: 2 }}>Loading the device…</Typography>;

  const d = data.device;
  const state = connectionWord(d);
  const job = jobWords(d);
  const read = async () => {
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

  return (
    <Stack spacing={1.5} data-testid="generic-device-page">
      <Stack direction="row">{back}</Stack>
      <Typography component="h2" sx={{ ...TYPE.section, m: 0 }}>{d.name ?? "UNKNOWN name"}</Typography>
      <Typography variant="body2" data-testid="generic-device-facts">
        {[vendorLabel(d.vendor), d.model ? `model ${d.model}` : "model not read",
          d.software_version ? `version ${d.software_version}` : "version not read"].join(" · ")}
      </Typography>
      <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
        <StatusChip tone={state.tone} dense label={state.word} />
        <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>{`Last connection check: ${lastCheckWords(d)}`}</Typography>
        {d.identity_warning && <StatusChip tone="warn" dense label="identity changed" />}
        {d.read_supported && d.enrollment_state === "DRAFT" && <Typography variant="body2">identity not confirmed</Typography>}
        {d.vendor === "cisco_apic" && d.enrollment_state !== "DRAFT"
          && <Typography variant="body2">confirmed, fabric identity UNKNOWN</Typography>}
        {(d.vendor === "citrix_adc" || d.vendor === "f5_bigip") && d.enrollment_state !== "DRAFT"
          && <Typography variant="body2">confirmed, unit identity UNKNOWN</Typography>}
      </Stack>
      <LastRead detail={data} />
      {data.hold && (
        <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap data-testid="generic-hold">
          <StatusChip tone="warn" dense label="login held" />
          <Typography variant="body2">{`${data.hold.code}: ${data.hold.reason} ${data.hold.how_cleared}`}</Typography>
        </Stack>
      )}
      {d.read_supported && d.vendor !== "f5_bigip" && (
        <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap data-testid="generic-schedule">
          <Typography variant="body2">
            {`Last complete read: ${completeReadWords(d)} · Next planned read: ${plannedReadWords(d)}`}
          </Typography>
          {d.read_stale && <StatusChip tone="warn" dense label="stale" />}
        </Stack>
      )}
      {job && <Typography variant="body2">{job}</Typography>}
      <Stack direction="row" spacing={1.5} alignItems="center" flexWrap="wrap" useFlexGap>
        {d.read_supported ? (
          <M3Button emphasis="outlined" plane={PLANE_OPERATIONS} disabled={d.disabled || jobRunning(d)} onClick={() => void read()}>
            {d.enrollment_state === "DRAFT" ? "Confirm identity" : "Read now"}
          </M3Button>
        ) : (
          <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>No read is available for this kind yet</Typography>
        )}
        <M3Button emphasis="text" onClick={refresh}>Refresh</M3Button>
      </Stack>
      {notice && <Typography role="status" variant="body2">{notice}</Typography>}
      {d.vendor === "cisco_apic" && <AciContractsSection deviceId={deviceId} />}
      {d.vendor === "cisco_nxos" ? (
        <M3Tabs ariaLabel="Device data" tabs={[
          { label: "Read data", panel: <GenericDeviceTableList deviceId={deviceId} tables={data.tables} limit={data.limit} /> },
          { label: "Configuration", panel: <GenericDeviceConfigurationTab deviceId={deviceId} /> },
        ]} />
      ) : (
        <GenericDeviceTableList deviceId={deviceId} tables={data.tables} limit={data.limit} />
      )}
    </Stack>
  );
}

/** How the newest read went and what it could not read. A device never read says so. */
function LastRead({ detail }: { readonly detail: GenericDeviceDetail }) {
  const last = detail.last_read;
  if (!last) return <Typography variant="body2">Last read: never read.</Typography>;
  const successful = detail.device.last_successful_read_at;
  return (
    <Stack spacing={0.25} data-testid="generic-last-read">
      <Typography variant="body2">
        {`Last read: ${READ_STATE_WORDS[last.state] ?? "UNKNOWN"}`}
        {last.finished_at ? ` · ${formatStamp(last.finished_at)} (${relativeAge(last.finished_at)})` : ""}
        {successful && successful !== last.finished_at ? ` · last successful read ${relativeAge(successful)}` : ""}
      </Typography>
      {last.failure_code && (
        <Typography variant="body2">{`Reason: ${last.failure_code} (${reasonWords(last.failure_code)}).`}</Typography>
      )}
      {last.could_not_read.length > 0 && (
        <Typography variant="body2">
          {`Could not read: ${last.could_not_read.map((c) => `${c.part} (${c.reason})`).join("; ")}.`}
        </Typography>
      )}
    </Stack>
  );
}
