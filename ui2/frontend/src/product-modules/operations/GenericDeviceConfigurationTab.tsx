import { useEffect, useState } from "react";
import Box from "@mui/material/Box";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import ToggleButton from "@mui/material/ToggleButton";
import ToggleButtonGroup from "@mui/material/ToggleButtonGroup";
import Typography from "@mui/material/Typography";

import {
  compareSwitchConfiguration, readSwitchConfiguration, readSwitchConfigurationText, requestSwitchConfigurationRead,
  type SwitchConfigComparison, type SwitchConfigOverview, type SwitchConfigSectionKey, type SwitchConfigText,
  type SwitchConfigVersion,
} from "../../auth/adminApi";
import { MONO, m3 } from "../../theme/m3Theme";
import { TYPE } from "../../theme/tokens";
import { describeApiError } from "../../ui-kit/apiErrorText";
import { PLANE_OPERATIONS } from "../../ui-kit/gateContext";
import { M3Button } from "../../ui-kit/M3Widgets";
import { RestrictedPanel, StatePanel, isRestricted } from "../../ui-kit/States";
import { formatStamp, relativeAge } from "../../ui-kit/time";
import { useFetchOnMount } from "../../ui-kit/useFetchOnMount";
import { reasonWords } from "./genericReadWords";

const PAGE_LINES = 500;
const SEARCH_DEBOUNCE_MS = 250;
const TERMINAL = new Set(["COMPLETED", "FAILED", "REJECTED", "CANCELLED", "OUTCOME_UNKNOWN", "RECONCILED"]);
const SECTION_WORDS: Readonly<Record<SwitchConfigSectionKey, string>> = {
  interfaces: "Interfaces", vrfs: "VRFs", routes: "Routes", access_lists: "Access lists", other: "Other",
};

const versionWords = (v: SwitchConfigVersion) => `${formatStamp(v.first_read_at)} · ${v.line_count} lines`;

/** The newest configuration read in one line. A read that did not complete is never worded as one that did. */
function jobLine(job: NonNullable<SwitchConfigOverview["last_read_job"]>): string {
  if (!TERMINAL.has(job.state)) return "Configuration read in progress. Refresh in a moment.";
  if (job.state === "COMPLETED") return "Last configuration read: completed.";
  if (job.state === "OUTCOME_UNKNOWN") return `Last configuration read: outcome UNKNOWN (${reasonWords(job.reason)}).`;
  return `Last configuration read failed: ${reasonWords(job.reason)}. The stored text was not changed.`;
}

/**
 * The "Configuration" tab of a switch's page (PO 2026-12-24): the stored text in sections with a search, the read time, a
 * version choice and a line comparison of two versions. The service withholds every secret value before the text leaves it;
 * this screen says how many were withheld. The access lists are text to read here and feed no verdict.
 */
export function GenericDeviceConfigurationTab({ deviceId }: { readonly deviceId: string }) {
  const [version, setVersion] = useState("");
  return <Stored key={version} deviceId={deviceId} version={version} onVersion={setVersion} />;
}

function Stored({ deviceId, version, onVersion }: {
  readonly deviceId: string;
  readonly version: string;
  readonly onVersion: (next: string) => void;
}) {
  const { data, error, rawError, refresh } = useFetchOnMount<SwitchConfigOverview>(
    () => readSwitchConfiguration(deviceId, version || undefined), describeApiError);
  const [notice, setNotice] = useState<string | null>(null);

  if (rawError && isRestricted(rawError)) return <RestrictedPanel area="Switch configuration" />;
  if (error && !data) {
    return <StatePanel variant="error" title="The configuration could not be read" body={error}
      action={<M3Button emphasis="outlined" onClick={refresh}>Retry</M3Button>} />;
  }
  if (!data) return <Typography role="status" sx={{ p: 2 }}>Loading the configuration…</Typography>;

  // A view without the version list (aiview) gets section names and line counts and nothing else.
  if (data.versions === undefined) {
    return (
      <Stack spacing={1} data-testid="switch-configuration">
        <Typography variant="body2">This view shows section names and line counts only, not the configuration text.</Typography>
        {data.sections.length === 0
          ? <Typography variant="body2">No configuration text is stored.</Typography>
          : data.sections.map((s) => (
            <Typography key={s.section} variant="body2">{`${SECTION_WORDS[s.section] ?? s.section}: ${s.line_count} lines`}</Typography>
          ))}
      </Stack>
    );
  }

  const versions = data.versions;
  const shown = data.version ?? null;
  const running = !!data.last_read_job && !TERMINAL.has(data.last_read_job.state);
  const read = async () => {
    try {
      await requestSwitchConfigurationRead(deviceId);
      setNotice("Configuration read started. Refresh in a moment to see the result.");
      refresh();
    } catch (err) {
      setNotice(`The read was not started: ${describeApiError(err)}`);
    }
  };

  return (
    <Stack spacing={1.5} data-testid="switch-configuration">
      {shown ? (
        <Typography variant="body2" data-testid="switch-configuration-read-time">
          {`Read ${formatStamp(shown.last_read_at)} (${relativeAge(shown.last_read_at)})`}
          {shown.first_read_at !== shown.last_read_at ? ` · same text since ${formatStamp(shown.first_read_at)}` : ""}
          {` · ${shown.line_count} lines`}
        </Typography>
      ) : (
        <Typography variant="body2">The configuration text has never been read.</Typography>
      )}
      {shown && (
        <Typography variant="body2" data-testid="switch-configuration-withheld">
          {`Withheld from this text: ${data.withheld_values ?? "UNKNOWN"} secret values and ${data.withheld_lines ?? "UNKNOWN"} whole lines.`}
        </Typography>
      )}
      {data.last_read_job && <Typography variant="body2">{jobLine(data.last_read_job)}</Typography>}
      {data.read_blocked && (
        <Typography variant="body2">
          The approval to read this text covers one switch, and it does not name this one. Nothing is read from this switch.
        </Typography>
      )}
      <Stack direction="row" spacing={1.5} alignItems="center" flexWrap="wrap" useFlexGap>
        {!data.read_blocked && (
          <M3Button emphasis="outlined" plane={PLANE_OPERATIONS} disabled={running} onClick={() => void read()}>
            Read configuration now
          </M3Button>
        )}
        <M3Button emphasis="text" onClick={refresh}>Refresh</M3Button>
        {versions.length > 1 && (
          <TextField select size="small" SelectProps={{ native: true }} label="Version" value={shown?.version_id ?? ""}
            onChange={(e) => onVersion(e.target.value === versions[0].version_id ? "" : e.target.value)}>
            {versions.map((v) => <option key={v.version_id} value={v.version_id}>{versionWords(v)}</option>)}
          </TextField>
        )}
      </Stack>
      {notice && <Typography role="status" variant="body2">{notice}</Typography>}
      {shown && <TextView key={shown.version_id} deviceId={deviceId} version={shown.version_id} sections={data.sections} />}
      {versions.length > 1 && <Comparison deviceId={deviceId} versions={versions} />}
      {versions.length === 1 && <Typography variant="body2">One version is stored; there is nothing to compare yet.</Typography>}
    </Stack>
  );
}

const linesSx = {
  fontFamily: MONO, fontSize: 12.5, overflow: "auto", maxHeight: 520, m: 0, p: 1.5, bgcolor: m3.scLow,
  border: `1px solid ${m3.outlineVar}`,
} as const;

/** The sections, the search and one page of lines. The service searches the text it shows, so nothing withheld can be found. */
function TextView({ deviceId, version, sections }: {
  readonly deviceId: string;
  readonly version: string;
  readonly sections: SwitchConfigOverview["sections"];
}) {
  const [draft, setDraft] = useState("");
  const [query, setQuery] = useState({ section: "", filter: "", offset: 0 });
  const [page, setPage] = useState<SwitchConfigText | null>(null);
  const [failure, setFailure] = useState<unknown>(null);

  useEffect(() => {
    if (draft === query.filter) return undefined;
    const timer = setTimeout(() => setQuery((q) => ({ ...q, filter: draft, offset: 0 })), SEARCH_DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [draft, query.filter]);

  useEffect(() => {
    let stale = false;
    setFailure(null);
    readSwitchConfigurationText(deviceId, {
      version, section: query.section, filter: query.filter, offset: query.offset, limit: PAGE_LINES,
    })
      .then((answer) => { if (!stale) setPage(answer); })
      .catch((err: unknown) => { if (!stale) { setPage(null); setFailure(err); } });
    return () => { stale = true; };
  }, [deviceId, version, query.section, query.filter, query.offset]);

  if (failure && isRestricted(failure)) return <RestrictedPanel area="Configuration text" />;
  const more = page ? page.total - page.offset - page.lines.length : 0;
  return (
    <Box component="section" aria-label="Configuration text">
      <Typography component="h3" sx={{ ...TYPE.section, m: 0 }}>Text</Typography>
      <Stack spacing={1} sx={{ mt: 0.5 }}>
        <ToggleButtonGroup exclusive size="small" aria-label="Section" value={query.section}
          onChange={(_e, next: string | null) => { if (next !== null) setQuery((q) => ({ ...q, section: next, offset: 0 })); }}
          sx={{ flexWrap: "wrap" }}>
          <ToggleButton value="" sx={{ textTransform: "none" }}>All</ToggleButton>
          {sections.map((s) => (
            <ToggleButton key={s.section} value={s.section} sx={{ textTransform: "none" }}>
              {`${SECTION_WORDS[s.section] ?? s.section} (${s.line_count})`}
            </ToggleButton>
          ))}
        </ToggleButtonGroup>
        <TextField size="small" label="Search the text" value={draft} onChange={(e) => setDraft(e.target.value)} sx={{ maxWidth: 360 }} />
        {failure ? <Typography role="alert" variant="body2">{`The text could not be read: ${describeApiError(failure)}`}</Typography> : null}
        {!failure && !page && <Typography role="status" variant="body2">Loading the text…</Typography>}
        {page && (page.total === 0 ? (
          <Typography variant="body2">No line matches.</Typography>
        ) : (
          <>
            <Box component="pre" tabIndex={0} aria-label="Configuration lines" sx={linesSx}>
              {page.lines.map((l) => `${String(l.n).padStart(6)}  ${l.text}`).join("\n")}
            </Box>
            <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
              <Typography variant="body2">
                {`${page.offset + 1}–${page.offset + page.lines.length} of ${page.total} lines${more > 0 ? ` · +${more} more` : ""}`}
              </Typography>
              {page.offset > 0 && (
                <M3Button emphasis="text" onClick={() => setQuery((q) => ({ ...q, offset: Math.max(0, q.offset - PAGE_LINES) }))}>Previous lines</M3Button>
              )}
              {more > 0 && (
                <M3Button emphasis="text" onClick={() => setQuery((q) => ({ ...q, offset: q.offset + PAGE_LINES }))}>Next lines</M3Button>
              )}
            </Stack>
          </>
        ))}
      </Stack>
    </Box>
  );
}

/** Removed and added lines from one version to another. */
function Comparison({ deviceId, versions }: { readonly deviceId: string; readonly versions: readonly SwitchConfigVersion[] }) {
  const [from, setFrom] = useState(versions[1].version_id);
  const [to, setTo] = useState(versions[0].version_id);
  const [result, setResult] = useState<SwitchConfigComparison | null>(null);
  const [failure, setFailure] = useState<unknown>(null);

  const compare = async () => {
    setFailure(null);
    setResult(null);
    try {
      setResult(await compareSwitchConfiguration(deviceId, from, to));
    } catch (err) {
      setFailure(err);
    }
  };
  const choice = (label: string, value: string, onChange: (next: string) => void) => (
    <TextField select size="small" SelectProps={{ native: true }} label={label} value={value}
      onChange={(e) => { onChange(e.target.value); setResult(null); }}>
      {versions.map((v) => <option key={v.version_id} value={v.version_id}>{versionWords(v)}</option>)}
    </TextField>
  );
  const unseen = !!result && result.changes.some((a) => a.change === "added"
    && result.changes.some((r) => r.change === "removed" && r.text === a.text));

  return (
    <Box component="section" aria-label="Compare versions">
      <Typography component="h3" sx={{ ...TYPE.section, m: 0 }}>Compare two versions</Typography>
      <Stack spacing={1} sx={{ mt: 1 }}>
        <Stack direction="row" spacing={1.5} alignItems="center" flexWrap="wrap" useFlexGap>
          {choice("Compare from", from, setFrom)}
          {choice("Compare to", to, setTo)}
          <M3Button emphasis="outlined" disabled={from === to} onClick={() => void compare()}>Compare</M3Button>
        </Stack>
        {failure ? (isRestricted(failure)
          ? <RestrictedPanel area="Configuration text" />
          : <Typography role="alert" variant="body2">{`The comparison could not be made: ${describeApiError(failure)}`}</Typography>) : null}
        {result && (
          <>
            <Typography variant="body2" data-testid="switch-configuration-compared">
              {result.added + result.removed === 0
                ? "No line differs."
                : `${result.removed} lines removed, ${result.added} lines added.`}
              {result.more > 0 ? ` +${result.more} more not shown.` : ""}
            </Typography>
            {!result.ordered && (
              <Typography variant="body2">Too many differences to show in order: the lines are listed without their position.</Typography>
            )}
            {unseen && (
              <Typography variant="body2">A line that reads the same on both sides differs only in a withheld value.</Typography>
            )}
            {result.changes.length > 0 && (
              <Box component="pre" tabIndex={0} aria-label="Changed lines" sx={linesSx}>
                {result.changes.map((c) => `${c.change === "added" ? "+" : "-"} ${String(c.n).padStart(6)}  ${c.text}`).join("\n")}
              </Box>
            )}
          </>
        )}
      </Stack>
    </Box>
  );
}
