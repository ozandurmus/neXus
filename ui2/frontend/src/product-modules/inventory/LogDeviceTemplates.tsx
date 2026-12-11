import { useState } from "react";
import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import Stack from "@mui/material/Stack";
import Table from "@mui/material/Table";
import TableBody from "@mui/material/TableBody";
import TableCell from "@mui/material/TableCell";
import TableHead from "@mui/material/TableHead";
import TableRow from "@mui/material/TableRow";
import Typography from "@mui/material/Typography";

import { getLogDeviceTemplates } from "../../auth/adminApi";
import { StatusChip } from "../../ui-kit/M3Widgets";
import { describeApiError } from "../../ui-kit/apiErrorText";
import { StatePanel } from "../../ui-kit/States";
import { useFetchOnMount } from "../../ui-kit/useFetchOnMount";
import { MONO, m3 } from "../../theme/m3Theme";
import { sourceLabel } from "./DeviceLogsPanel";
import {
  NOT_MEASURED_SENTENCE, ageLine, countsLine, evidenceWord, moreWord, notMeasured, rareWord, seenLine, stateTone,
} from "./logDeviceTemplatesModel";

/**
 * Device > Logs > Findings > "Templates seen": the templates this device produced in the last days (`GET /api/v2/log-templates?device_id=`,
 * CLI `log-templates device=<id>`; LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 3.3). Evidence that did not become a finding stays
 * countable and visible here. Read-only, collapsed by default and read only when opened.
 *
 *  - Every figure says what it counts; counts and vocabulary forms only, never a log line.
 *  - A list that could not be read is UNKNOWN, never "no templates"; an empty window says so only after a successful read.
 *  - The age of the evidence is the catalog version, the newest indexed day and each row's last-seen stamp.
 */
const WINDOW_DAYS = 7;

function Body({ deviceId }: { readonly deviceId: string }) {
  const { data, error, refresh } = useFetchOnMount(() => getLogDeviceTemplates(deviceId, WINDOW_DAYS), describeApiError);
  if (error) {
    return <StatePanel variant="unknown" title="Templates seen: UNKNOWN" body={`The templates of this device could not be read (${error}); this is not an empty list.`} />;
  }
  if (!data) return <Typography role="status" variant="body2" sx={{ color: m3.onSurfaceVar }}>Reading the templates of this device…</Typography>;
  if (notMeasured(data)) {
    return <Typography data-testid="device-templates-unknown" variant="body2" role="alert">{NOT_MEASURED_SENTENCE}</Typography>;
  }
  const more = moreWord(data);
  return (
    <Stack spacing={1} data-testid="device-templates-body">
      <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
        <StatusChip tone={stateTone(data)} dense label={data.device_state} />
        <Typography variant="body2" data-testid="device-templates-summary">{data.summary}</Typography>
        <Button size="small" onClick={refresh} sx={{ textTransform: "none" }}>Refresh</Button>
      </Stack>
      <Typography variant="caption" sx={{ color: m3.onSurfaceVar }} data-testid="device-templates-age">{ageLine(data)}</Typography>
      {data.counts && <Typography variant="caption" sx={{ color: m3.onSurfaceVar }} data-testid="device-templates-counts">{data.counts}</Typography>}
      {data.templates.length > 0 && (
        <Table size="small" data-testid="device-templates-table">
          <TableHead>
            <TableRow>
              <TableCell>Template (vocabulary form)</TableCell>
              <TableCell>Source</TableCell>
              <TableCell>Lines of this device, days seen</TableCell>
              <TableCell>First and last seen</TableCell>
              <TableCell>Fleet rarity</TableCell>
              <TableCell>Evidence</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {data.templates.map((t) => (
              <TableRow key={`${t.source_key}|${t.template_id}`} data-testid={`device-template-${t.template_id}`}>
                <TableCell sx={{ maxWidth: 360 }}>
                  <Typography sx={{ fontFamily: MONO, fontSize: 12.5, overflowWrap: "anywhere" }} data-testid="device-template-text">
                    {t.template_text ?? "UNKNOWN (not in the frozen catalog or the provisional forms)"}
                  </Typography>
                  <Typography variant="caption" sx={{ color: m3.onSurfaceVar, fontFamily: MONO }}>{t.template_id}</Typography>
                </TableCell>
                <TableCell>{sourceLabel(t.source_key)}</TableCell>
                <TableCell data-testid="device-template-counts">{countsLine(t, data.window.days)}</TableCell>
                <TableCell data-testid="device-template-seen">{seenLine(t)}</TableCell>
                <TableCell data-testid="device-template-rare">{rareWord(t)}</TableCell>
                <TableCell data-testid="device-template-evidence">{evidenceWord(t)}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      {more && <Typography variant="body2" data-testid="device-templates-more">{`${more} (${data.shown} of ${data.total} shown)`}</Typography>}
    </Stack>
  );
}

export function LogDeviceTemplates({ deviceId }: { readonly deviceId: string }) {
  const [open, setOpen] = useState(false);
  return (
    <Box data-testid="device-templates">
      <Button size="small" onClick={() => setOpen((v) => !v)} aria-expanded={open} aria-controls="device-templates-region"
        sx={{ textTransform: "none", px: 0.5, fontWeight: 650 }}>
        {`${open ? "Hide" : "Show"} templates seen (last ${WINDOW_DAYS} days)`}
      </Button>
      {open && (
        <Box id="device-templates-region" sx={{ mt: 0.5 }}>
          <Typography component="h4" sx={{ fontSize: 14, fontWeight: 650, mb: 0.5 }}>Templates seen</Typography>
          <Body deviceId={deviceId} />
        </Box>
      )}
    </Box>
  );
}
