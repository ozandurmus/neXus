/** Switches, write permissions and accepted manager certificates (contract sections 3 and 8). */
import { useCallback, useEffect, useState } from "react";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import CircularProgress from "@mui/material/CircularProgress";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import { navigateTo } from "../../app-shell/urlParams";
import {
  acceptRuleCertificate, getRuleSettings, listRuleAccounts, setRuleAccount, setRuleDailyLimit, setRuleJobLimit, setRuleSwitch, setRuleTarget,
  type RuleAccount,
  type RuleChangeSettings, type RuleManagerSettings,
} from "../../modules/platform-shared/api";
import { m3, MONO } from "../../theme/m3Theme";
import { TYPE } from "../../theme/tokens";
import { M3Button } from "../../ui-kit/M3Widgets";
import { ScreenHeader, ScreenRoot } from "../../ui-kit/ScreenLayout";
import { StatePanel } from "../../ui-kit/States";
import { formatStamp } from "../../ui-kit/time";
import { ProtectedSitesCard } from "./ProtectedSitesCard";
import { cardSx } from "./RuleJobParts";
import { RULE_JOBS_PATH, errorText, isRefused } from "./ruleChangeModel";
import { useSecurityAdmin } from "./runWords";

const VENDORS: Readonly<Record<string, string>> = { PAN: "Palo Alto", CP: "Check Point", palo_alto: "Palo Alto", check_point: "Check Point" };
const vendorName = (vendor: string) => VENDORS[vendor] ?? vendor;
// Built here, not in the JSX: the disabled-click lint would otherwise read a template as "any two words".
const toggleLabel = (allowed: boolean, name: string) => `${allowed ? "Remove" : "Permit"} ${name}`;
const switchLabel = (vendor: string, to: "on" | "off") => `Turn ${vendorName(vendor)} ${to}`;
const notListed = (count: number) => count === 1
  ? "1 manager without a stored policy is not listed."
  : `${count} managers without a stored policy are not listed.`;
// The numbers only warn; the one ceiling is what the database integer holds.
const MAX_STORED_NUMBER = 2_147_483_647;
const row = { display: "flex", gap: 1.5, alignItems: "center", flexWrap: "wrap" } as const;

type Save = (work: () => Promise<unknown>) => void;

function Switches({ settings, admin, busy, save }: {
  readonly settings: RuleChangeSettings; readonly admin: boolean; readonly busy: boolean; readonly save: Save;
}) {
  const [reasons, setReasons] = useState<Record<string, string>>({});
  return (
    <Card sx={cardSx}>
      <Typography component="h3" sx={{ ...TYPE.section }}>Switches</Typography>
      <Typography sx={{ ...TYPE.body }}>
        Server lock: {settings.lock_enabled ? "open" : "closed (NEXUS_RULE_CHANGE_ENABLED is off; only the server administrator opens it)"}.
        A switch turned off during a run stops it before its next request.
      </Typography>
      {settings.vendors.map((v) => (
        <Box key={v.vendor} sx={row} data-testid={`switch-${v.vendor}`}>
          <Typography sx={{ ...TYPE.body, minWidth: 260 }}>
            {vendorName(v.vendor)}: {v.enabled ? "on" : "off"}{v.changed_at ? ` since ${formatStamp(v.changed_at)}` : ""}{v.reason ? ` (${v.reason})` : ""}
          </Typography>
          {v.enabled ? (
            <M3Button emphasis="outlined" disabled={busy} onClick={() => save(() => setRuleSwitch(v.vendor, false, ""))}>{switchLabel(v.vendor, "off")}</M3Button>
          ) : admin ? (
            <>
              <TextField size="small" label={`Reason to turn ${vendorName(v.vendor)} on`} value={reasons[v.vendor] ?? ""} inputProps={{ maxLength: 500 }}
                onChange={(e) => setReasons({ ...reasons, [v.vendor]: e.target.value })} />
              <M3Button emphasis="outlined" disabled={busy || !(reasons[v.vendor] ?? "").trim()}
                onClick={() => save(() => setRuleSwitch(v.vendor, true, reasons[v.vendor].trim()))}>{switchLabel(v.vendor, "on")}</M3Button>
            </>
          ) : <Typography sx={{ ...TYPE.label }}>Only a security administrator turns it on.</Typography>}
        </Box>
      ))}
    </Card>
  );
}

function Manager({ manager, admin, busy, save, version }: {
  readonly manager: RuleManagerSettings; readonly admin: boolean; readonly busy: boolean; readonly save: Save; readonly version: number;
}) {
  const [accounts, setAccounts] = useState<readonly RuleAccount[] | null>(null);
  const [open, setOpen] = useState(false);
  const [target, setTarget] = useState("");
  const [failure, setFailure] = useState<string | null>(null);
  const [limit, setLimit] = useState<string | null>(null);
  const typedLimit = Number(limit ?? manager.daily_rule_limit);
  const limitUsable = Number.isInteger(typedLimit) && typedLimit >= 1 && typedLimit <= MAX_STORED_NUMBER;
  const [jobLimit, setJobLimit] = useState<string | null>(null);
  const typedJobLimit = Number(jobLimit ?? manager.job_rule_limit);
  const jobLimitUsable = Number.isInteger(typedJobLimit) && typedJobLimit >= 1 && typedJobLimit <= MAX_STORED_NUMBER;
  useEffect(() => {
    if (open) listRuleAccounts(manager.device_id).then((l) => setAccounts(l.accounts ?? []), (e) => setFailure(errorText(e)));
  }, [open, manager.device_id, version]);
  const accepted = manager.certificates.some((c) => c.status === "ACTIVE");
  const allowedAccounts = manager.accounts.filter((a) => a.allowed).length;

  return (
    <Card sx={cardSx} data-testid="manager">
      <Typography component="h3" sx={{ ...TYPE.section }}>{manager.name} ({vendorName(manager.vendor)})</Typography>
      {manager.reads_paused ? <Typography sx={{ ...TYPE.body }}>Reads of this manager are paused, so no rule change runs on it.</Typography> : null}

      <Typography sx={{ ...TYPE.label }}>Certificate</Typography>
      {manager.certificates.length === 0 ? <Typography sx={{ ...TYPE.body }}>
        No certificate has been seen. It appears here after a run has tried to reach the manager; that run sends no password first.
      </Typography> : manager.certificates.map((c) => (
        <Box key={c.entry_id}>
          <Typography sx={{ ...TYPE.body }}>
            {c.status === "ACTIVE" ? "Accepted" : accepted ? "Different certificate, waiting" : "Waiting to be accepted"}: {c.subject_cn},
            issued by {c.issuer_cn}, valid until {formatStamp(c.not_after)}
          </Typography>
          <Typography sx={{ ...TYPE.label, fontFamily: MONO, overflowWrap: "anywhere" }}>SHA-256 {c.fingerprint_sha256}</Typography>
          {c.status === "PENDING" && admin ? (
            <M3Button emphasis="outlined" disabled={busy}
              onClick={() => save(() => acceptRuleCertificate(manager.device_id, c.entry_id, c.fingerprint_sha256))}>Accept this certificate</M3Button>
          ) : null}
        </Box>
      ))}

      <Typography sx={{ ...TYPE.label }}>Device groups or domains that may be written</Typography>
      {manager.targets.length === 0 ? <Typography sx={{ ...TYPE.body }}>None.</Typography> : manager.targets.map((t) => (
        <Box key={t.target_name} sx={row}>
          <Typography sx={{ ...TYPE.body, minWidth: 260 }}>{t.target_name}: {t.allowed ? "permitted" : "not permitted"}</Typography>
          {admin ? <M3Button emphasis="text" disabled={busy} onClick={() => save(() => setRuleTarget(manager.device_id, t.target_name, !t.allowed))}>
            {toggleLabel(t.allowed, t.target_name)}</M3Button> : null}
        </Box>
      ))}
      {admin ? (
        <Box sx={row}>
          <TextField size="small" label="Device group or domain, exactly as on the manager" value={target} sx={{ minWidth: 320 }}
            inputProps={{ maxLength: 255 }} onChange={(e) => setTarget(e.target.value)} />
          <M3Button emphasis="outlined" disabled={busy || !target.trim()}
            onClick={() => save(() => setRuleTarget(manager.device_id, target, true))}>Permit writing</M3Button>
        </Box>
      ) : null}

      {manager.daily_rule_limit !== undefined ? (
        <Box sx={row}>
          <Typography sx={{ ...TYPE.body, minWidth: 260 }}>New rules a day: {manager.daily_rule_limit}</Typography>
          {admin ? (
            <>
              <TextField size="small" type="number" label="New rules a day" value={limit ?? String(manager.daily_rule_limit)}
                inputProps={{ min: 1, max: MAX_STORED_NUMBER }} onChange={(e) => setLimit(e.target.value)} />
              <M3Button emphasis="outlined" disabled={busy || !limitUsable || typedLimit === manager.daily_rule_limit}
                onClick={() => save(() => setRuleDailyLimit(manager.device_id, typedLimit))}>Save the limit</M3Button>
            </>
          ) : null}
        </Box>
      ) : null}
      {manager.job_rule_limit !== undefined ? (
        <Box sx={row}>
          <Typography sx={{ ...TYPE.body, minWidth: 260 }}>Most new rules in one job: {manager.job_rule_limit}</Typography>
          {admin ? (
            <>
              <TextField size="small" type="number" label="Most new rules in one job" value={jobLimit ?? String(manager.job_rule_limit)}
                inputProps={{ min: 1, max: MAX_STORED_NUMBER }} onChange={(e) => setJobLimit(e.target.value)} />
              <M3Button emphasis="outlined" disabled={busy || !jobLimitUsable || typedJobLimit === manager.job_rule_limit}
                onClick={() => save(() => setRuleJobLimit(manager.device_id, typedJobLimit))}>Save the job limit</M3Button>
            </>
          ) : null}
        </Box>
      ) : null}

      <Typography sx={{ ...TYPE.label }}>Accounts that may write: {allowedAccounts}</Typography>
      <Box><M3Button emphasis="text" onClick={() => setOpen((v) => !v)}>{open ? "Hide the accounts" : "Show the accounts"}</M3Button></Box>
      {failure ? <StatePanel variant="error" title="The accounts could not be read" body={failure} /> : null}
      {open && !accounts && !failure ? <CircularProgress size={20} aria-label="Loading the accounts" /> : null}
      {open && accounts ? accounts.length === 0 ? <Typography sx={{ ...TYPE.body }}>The credential store is empty.</Typography> : accounts.map((a) => (
        <Box key={a.credential_reference_id} sx={row}>
          <Typography sx={{ ...TYPE.body, minWidth: 260 }}>{a.name}: {a.allowed ? "permitted" : "not permitted"}</Typography>
          {admin ? <M3Button emphasis="text" disabled={busy} onClick={() => save(() => setRuleAccount(manager.device_id, a.credential_reference_id, !a.allowed))}>
            {toggleLabel(a.allowed, a.name)}</M3Button> : null}
        </Box>
      )) : null}
    </Card>
  );
}

export function RuleChangeSettingsPage({ canPrepare }: { readonly canPrepare: boolean }) {
  const admin = useSecurityAdmin();
  const [settings, setSettings] = useState<RuleChangeSettings | null>(null);
  const [failure, setFailure] = useState<unknown>(null);
  const [saveFailure, setSaveFailure] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [version, setVersion] = useState(0);
  const load = useCallback(() => {
    setFailure(null);
    getRuleSettings().then(setSettings, setFailure);
  }, []);
  useEffect(() => { if (canPrepare) load(); }, [canPrepare, load]);

  const save: Save = (work) => {
    setBusy(true);
    setSaveFailure(null);
    work().then(
      () => { setVersion((v) => v + 1); load(); },
      (error) => setSaveFailure(errorText(error)),
    ).finally(() => setBusy(false));
  };

  return (
    <ScreenRoot screenType="list">
      <ScreenHeader title="Rule change settings" subtitle="What must be on before a job may start: switch, target, account and certificate."
        actions={<>
          <M3Button emphasis="text" onClick={() => navigateTo(`${RULE_JOBS_PATH}/formats`)}>Policy editing formats</M3Button>
          <M3Button emphasis="text" onClick={() => navigateTo(RULE_JOBS_PATH)}>Back to jobs</M3Button>
        </>} />
      {!canPrepare || isRefused(failure) ? <StatePanel variant="restricted" title="These settings are not open to this account" />
        : failure ? <StatePanel variant="error" title="The settings could not be read" body={errorText(failure)} action={<M3Button emphasis="outlined" onClick={load}>Retry</M3Button>} />
        : !settings?.managers ? <CircularProgress aria-label="Loading the settings" />
        : <>
          {saveFailure ? <StatePanel variant="error" title="The change was not saved" body={saveFailure} /> : null}
          {!admin ? <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }}>Only a security administrator changes these, except turning a switch off.</Typography> : null}
          <Switches settings={settings} admin={admin} busy={busy} save={save} />
          <ProtectedSitesCard admin={admin} />
          {settings.managers.length === 0 ? <StatePanel variant="empty" titleAs="h3"
              title={settings.managers_without_policy ? "No management server with a stored policy" : "No management server is registered"} />
            : settings.managers.map((m) => <Manager key={m.device_id} manager={m} admin={admin} busy={busy} save={save} version={version} />)}
          {settings.managers_without_policy ? <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }}>{notListed(settings.managers_without_policy)}</Typography> : null}
        </>}
    </ScreenRoot>
  );
}
