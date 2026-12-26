import { useEffect, useState } from "react";
import Alert from "@mui/material/Alert";
import Card from "@mui/material/Card";
import CardContent from "@mui/material/CardContent";
import FormControlLabel from "@mui/material/FormControlLabel";
import MenuItem from "@mui/material/MenuItem";
import Radio from "@mui/material/Radio";
import RadioGroup from "@mui/material/RadioGroup";
import Stack from "@mui/material/Stack";
import Switch from "@mui/material/Switch";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import { M3Button } from "../../../ui-kit/M3Widgets";
import { RestrictedPanel } from "../../../ui-kit/States";
import {
  getNotificationSettings,
  listCredentials,
  saveNotificationSettings,
  testNotification,
  type ApiError,
  type CredentialView,
  type NotificationSettingsView,
  type NotificationRouteView,
} from "../../../auth/adminApi";

type Message = { text: string; type: "success" | "error" | "info" };
const TYPES: { type: NotificationRouteView["type"]; title: string; description: string }[] = [
  { type: "admin_event", title: "Administration changes", description: "Identity, roles, credentials, devices, backup target and notification settings" },
  { type: "login_security", title: "Sign-in and access", description: "Rejected sign-ins and sessions, and session takeover" },
  { type: "backup_failure", title: "Backup failures", description: "Failed or partial backup jobs" },
  { type: "job_failure", title: "Other job failures", description: "Failed jobs other than backups" },
  { type: "config_change", title: "Configuration changes", description: "New configuration notifications" },
  { type: "compliance_regression", title: "Compliance regressions", description: "Controls changing from PASS to FAIL" },
  { type: "device_health", title: "Device reachability", description: "Unreachable, reachable again, SSH host key changed (connection allowed or refused) and HTTPS certificate changed" },
  { type: "security_scan", title: "Security scans", description: "Daily and weekly security findings: new, fixed and accepted counts" },
  { type: "device_crash_file", title: "Device crash and dump files", description: "New crash or process-dump files on a managed gateway: process, count and time" },
  { type: "backup_size_anomaly", title: "Backup size deviation", description: "A backup far above its device's own history or its vendor's fleet, or carrying firewall log files: sizes and ratio only" },
  { type: "log_finding_critical", title: "Critical log findings", description: "A CRITICAL memory, disk or unexpected-reboot card on a device: counts and times only. Nothing is sent until log detection's \"Notify on CRITICAL cards\" switch is on" },
  { type: "generic_device_connection", title: "Generic device connection", description: "A switch, router, ACI, NetScaler or F5 unit not reachable after two failed checks in a row, and reachable again" },
  { type: "rule_change", title: "Rule changes", description: "A rule change job started, a batch committed, waiting for a person, stopped or unclear, finished: counts and a link only" },
];

/** Kinds with a user name and a password: the only ones the relay login (AUTH PLAIN / LOGIN) can use. */
const LOGIN_KINDS: readonly CredentialView["kind"][] = ["ssh_password", "api_password"];

/**
 * One optional credential-store reference for the relay login (contract 3.5). Only the reference id and its display name
 * are shown; the secret never reaches this screen. Empty means no login.
 */
function RelayCredentialField({ value, credentials, credentialsError, starttls, problem, onChange }: {
  readonly value: string;
  readonly credentials: readonly CredentialView[] | null;
  readonly credentialsError: string | null;
  readonly starttls: boolean;
  readonly problem?: string;
  readonly onChange: (ref: string) => void;
}) {
  const options = (credentials ?? []).filter((c) => LOGIN_KINDS.includes(c.kind));
  const known = options.some((c) => c.credential_reference_id === value);
  const helper = problem
    ?? (credentialsError ? `The credential list could not be read: ${credentialsError}`
      : credentials === null ? "Loading credential references…"
        : "Optional. Pick a stored user name and password credential (manage them under Administration › Device registry › Credentials). Empty sends no login.");
  return (
    <Stack spacing={1} data-testid="relay-credential">
      <TextField
        select
        label="Relay credential"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        error={!!problem}
        helperText={helper}
        fullWidth
        SelectProps={{ displayEmpty: true }}
        InputLabelProps={{ shrink: true }}
      >
        <MenuItem value="">None (no login)</MenuItem>
        {value !== "" && !known && credentials !== null && (
          <MenuItem value={value}>{`${value} (not in the credential list)`}</MenuItem>
        )}
        {options.map((c) => (
          <MenuItem key={c.credential_reference_id} value={c.credential_reference_id}>
            {`${c.display_name} (${c.credential_reference_id}${c.username ? ` · ${c.username}` : ""})`}
          </MenuItem>
        ))}
      </TextField>
      {value !== "" && !starttls && (
        <Alert severity="warning" data-testid="relay-credential-starttls-warning">
          Relay credential needs STARTTLS: with STARTTLS off no mail is sent, because the login is never sent in clear text.
        </Alert>
      )}
    </Stack>
  );
}

function problemsOf(err: unknown): string {
  const body = (err as ApiError)?.body as { problems?: string[]; error?: string } | undefined;
  if (body?.problems?.length) return body.problems.join("; ");
  if (typeof body?.error === "string") return body.error;
  return `request failed${(err as ApiError)?.status ? ` (status ${(err as ApiError).status})` : ""}`;
}

/**
 * Administration › Notifications: remote logging (syslog, RFC 5424 over UDP/TCP) and an internal SMTP relay,
 * per-type routes, and a test send using the current form values.
 */
export function NotificationSettingsPanel({ canChangeIdentity = true }: { readonly canChangeIdentity?: boolean } = {}) {
  const [s, setS] = useState<NotificationSettingsView | null>(null);
  const [message, setMessage] = useState<Message | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [problems, setProblems] = useState<string[]>([]);

  const [restricted, setRestricted] = useState(false);
  // The same reference list the script editor offers; null while loading, [] when it could not be read.
  const [credentials, setCredentials] = useState<readonly CredentialView[] | null>(null);
  const [credentialsError, setCredentialsError] = useState<string | null>(null);
  useEffect(() => {
    let cancelled = false;
    listCredentials()
      .then((res) => { if (!cancelled) setCredentials(res.credentials ?? []); })
      .catch((e: unknown) => {
        if (cancelled) return;
        setCredentials([]);
        setCredentialsError(problemsOf(e));
      });
    return () => { cancelled = true; };
  }, []);
  useEffect(() => {
    getNotificationSettings().then(setS).catch((e) => {
      if ((e as ApiError)?.status === 403) {
        setRestricted(true);
        return;
      }
      setMessage({ text: `Settings could not be read: ${problemsOf(e)}`, type: "error" });
    });
  }, []);

  if (restricted) {
    return <RestrictedPanel area="Notifications" role="Security Admin" />;
  }
  if (!s) return message ? <Alert severity={message.type} sx={{ maxWidth: 900 }}>{message.text}</Alert> : <Typography sx={{ p: 3 }}>Loading notification settings…</Typography>;
  const change = <K extends keyof NotificationSettingsView>(k: K, v: NotificationSettingsView[K]) => setS({ ...s, [k]: v });
  const routeChange = (type: NotificationRouteView["type"], patch: Partial<NotificationRouteView>) =>
    change("routes", s.routes.map((route) => route.type === type ? { ...route, ...patch } : route));
  const fieldProblem = (name: string) => problems.find((problem) => problem.includes(name));

  const save = async () => {
    setBusy("save");
    setMessage(null);
    setProblems([]);
    try {
      setS(await saveNotificationSettings(s));
      setMessage({ text: "Notification settings saved.", type: "success" });
    } catch (e) {
      setProblems(((e as ApiError)?.body as { problems?: string[] } | undefined)?.problems ?? []);
      setMessage({ text: `Not saved: ${problemsOf(e)}`, type: "error" });
    } finally {
      setBusy(null);
    }
  };
  const test = async (kind: "syslog" | "mail", type?: NotificationRouteView["type"]) => {
    setBusy(type ?? kind);
    setMessage(null);
    try {
      const r = await testNotification(kind, type, s);
      setMessage({ text: `${kind === "syslog" ? "Syslog" : "Mail"} test: ${r.sent ? "sent" : "failed"} -- ${r.detail}`, type: r.sent ? "success" : "error" });
    } catch (e) {
      setMessage({ text: `Test refused: ${problemsOf(e)}`, type: "error" });
    } finally {
      setBusy(null);
    }
  };

  return (
    <Stack spacing={2} sx={{ maxWidth: 900 }}>
      {message && <Alert severity={message.type}>{message.text}</Alert>}
      <Card variant="outlined" data-testid="notification-identity"><CardContent><Stack spacing={1}>
        <Typography variant="h6">Device names in messages</Typography>
        <Typography variant="body2" color="text.secondary">
          Applies to mail digests and syslog lines. Masked messages carry the same pseudonyms the masked views show, and
          names, addresses and device identifiers in free text are replaced. Raw messages carry real device names.
        </Typography>
        <RadioGroup
          aria-label="Device names in messages"
          value={s.notification_identity ?? "masked"}
          onChange={(e) => change("notification_identity", e.target.value === "raw" ? "raw" : "masked")}
        >
          <FormControlLabel value="masked" disabled={!canChangeIdentity} control={<Radio />} label="Masked (recommended)" />
          <FormControlLabel value="raw" disabled={!canChangeIdentity} control={<Radio />} label="Raw" />
        </RadioGroup>
        {!canChangeIdentity && <Typography variant="caption" color="text.secondary">Only a Security Admin can change this setting.</Typography>}
        {s.notification_identity === "raw" && <Alert severity="warning">Raw: real hostnames leave this appliance in mail and syslog. Saving this choice is recorded in the audit log.</Alert>}
      </Stack></CardContent></Card>

      <Card variant="outlined" data-testid="notification-mail-mode"><CardContent><Stack spacing={1}>
        <Typography variant="h6">Alert mail grouping</Typography>
        <Typography variant="body2" color="text.secondary">
          Combined sends one alert mail per cycle to each recipient set, with one section per notification type. Per type
          sends a separate mail for every notification type, as before.
        </Typography>
        <RadioGroup
          aria-label="Alert mail grouping"
          value={s.mail_mode ?? "combined"}
          onChange={(e) => change("mail_mode", e.target.value === "per_type" ? "per_type" : "combined")}
        >
          <FormControlLabel value="combined" control={<Radio />} label="One combined mail per cycle (recommended)" />
          <FormControlLabel value="per_type" control={<Radio />} label="One mail per notification type" />
        </RadioGroup>
      </Stack></CardContent></Card>

      <Card variant="outlined"><CardContent><Stack spacing={2}>
        <Typography variant="h6">Remote logging (syslog)</Typography>
        <FormControlLabel control={<Switch checked={s.syslog_enabled} onChange={(e) => change("syslog_enabled", e.target.checked)} />} label="Send to a syslog server" />
        <Stack direction={{ xs: "column", sm: "row" }} spacing={2}>
          <TextField label="Syslog host" value={s.syslog_host ?? ""} onChange={(e) => change("syslog_host", e.target.value)} fullWidth autoComplete="off" />
          <TextField label="Port" type="number" value={s.syslog_port} onChange={(e) => change("syslog_port", Number(e.target.value))} sx={{ width: { sm: 130 } }} />
          <TextField select label="Protocol" value={s.syslog_protocol} onChange={(e) => change("syslog_protocol", e.target.value as "udp" | "tcp")} sx={{ width: { sm: 130 } }}>
            <MenuItem value="udp">UDP</MenuItem><MenuItem value="tcp">TCP</MenuItem>
          </TextField>
          <TextField label="Facility" type="number" value={s.syslog_facility} onChange={(e) => change("syslog_facility", Number(e.target.value))} helperText="16 = local0" sx={{ width: { sm: 130 } }} />
        </Stack>
        <FormControlLabel control={<Switch checked={s.forward_audit_to_syslog} onChange={(e) => change("forward_audit_to_syslog", e.target.checked)} />} label="Forward audit events (table, operation, action, actor, time -- never the changed values)" />
        <FormControlLabel control={<Switch checked={s.notify_job_failure} onChange={(e) => change("notify_job_failure", e.target.checked)} />} label="Forward failed jobs to syslog" />
      </Stack></CardContent></Card>

      <Card variant="outlined"><CardContent><Stack spacing={2}>
        <Typography variant="h6">Mail relay</Typography>
        <Typography variant="body2" color="text.secondary">Standard SMTP relay. Without a relay credential no login is sent and the relay must accept mail from this server's address.</Typography>
        <FormControlLabel control={<Switch checked={s.smtp_enabled} onChange={(e) => change("smtp_enabled", e.target.checked)} />} label="Send mail through an internal relay" />
        <Stack direction={{ xs: "column", sm: "row" }} spacing={2}>
          <TextField label="Relay host" value={s.smtp_host ?? ""} onChange={(e) => change("smtp_host", e.target.value)} fullWidth autoComplete="off" />
          <TextField label="Port" type="number" value={s.smtp_port} onChange={(e) => change("smtp_port", Number(e.target.value))} sx={{ width: { sm: 130 } }} />
        </Stack>
        <FormControlLabel control={<Switch checked={s.smtp_starttls} onChange={(e) => change("smtp_starttls", e.target.checked)} />} label="STARTTLS (certificate verified against the corporate CA)" />
        <RelayCredentialField
          value={s.smtp_credential_ref ?? ""}
          credentials={credentials}
          credentialsError={credentialsError}
          starttls={s.smtp_starttls}
          problem={fieldProblem("relay credential")}
          onChange={(ref) => change("smtp_credential_ref", ref === "" ? null : ref)}
        />
        <TextField label="From address" value={s.smtp_from ?? ""} onChange={(e) => change("smtp_from", e.target.value)} error={!!fieldProblem("from address")} helperText={fieldProblem("from address")} fullWidth />
        <TextField label="Default recipients" value={s.smtp_to ?? ""} onChange={(e) => change("smtp_to", e.target.value)} error={problems.some((p) => p.startsWith("not an e-mail address:"))} helperText={problems.find((p) => p.startsWith("not an e-mail address:")) ?? "Comma separated; used by types without their own list."} fullWidth />
      </Stack></CardContent></Card>

      <Card variant="outlined"><CardContent><Stack spacing={2}>
        <Typography variant="h6">Notification types</Typography>
        {TYPES.map(({ type, title, description }) => {
          const route = s.routes.find((item) => item.type === type);
          if (!route) return null;
          return <Stack key={type} data-testid={`route-${type}`} spacing={1} sx={{ py: 1, borderTop: 1, borderColor: "divider" }}>
            <FormControlLabel control={<Switch checked={route.enabled} onChange={(e) => routeChange(type, { enabled: e.target.checked })} />} label={title} />
            <Typography variant="body2" color="text.secondary">{description}</Typography>
            <Stack direction={{ xs: "column", sm: "row" }} spacing={1}>
              <TextField label={`${title} recipients`} value={route.recipients ?? ""} onChange={(e) => routeChange(type, { recipients: e.target.value })}
                placeholder="default recipients" error={!!fieldProblem(`${type} recipients`)} helperText={fieldProblem(`${type} recipients`) ?? "Comma separated"} fullWidth />
              <M3Button emphasis="outlined" disabled={busy !== null} onClick={() => void test("mail", type)}>{busy === type ? "Sending…" : "Send test"}</M3Button>
            </Stack>
            <Typography variant="caption" color="text.secondary">Last sent: {route.last_sent_at ?? "Never"}{route.last_error ? ` · Last error: ${route.last_error}` : ""}</Typography>
          </Stack>;
        })}
      </Stack></CardContent></Card>

      <Stack direction="row" spacing={1.5}>
        <M3Button emphasis="filled" disabled={busy !== null} onClick={() => void save()}>{busy === "save" ? "Saving…" : "Save"}</M3Button>
        <M3Button emphasis="outlined" disabled={busy !== null} onClick={() => void test("syslog")}>{busy === "syslog" ? "Sending…" : "Send test syslog"}</M3Button>
      </Stack>
    </Stack>
  );
}
