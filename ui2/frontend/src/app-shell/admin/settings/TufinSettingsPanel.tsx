import { useCallback, useEffect, useState } from "react";
import Alert from "@mui/material/Alert";
import Card from "@mui/material/Card";
import CardContent from "@mui/material/CardContent";
import FormControlLabel from "@mui/material/FormControlLabel";
import Stack from "@mui/material/Stack";
import Switch from "@mui/material/Switch";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import type { ApiError } from "../../../auth/apiClient";
import {
  acceptTufinCertificate, getTufinSettings, saveTufinSettings, testTufinConnection,
  type TufinCertificate, type TufinSettings, type TufinState, type TufinTestResult,
} from "../../../auth/tufinSettingsApi";
import { PRODUCT_NAME } from "../../../brand/product";
import { M3Button } from "../../../ui-kit/M3Widgets";
import { RestrictedPanel, StatePanel, isRestricted } from "../../../ui-kit/States";
import { Timestamp } from "../../../ui-kit/Timestamp";

const STATE_WORDS: Record<TufinState, string> = {
  NOT_SET_UP: "Not set up",
  OFF: "Off",
  NOT_TESTED: "Not tested",
  WORKING: "Working",
  FAILING: "Failing",
};

const RESULT_WORDS: Record<TufinTestResult, string> = {
  WORKING: "Working.",
  LOGIN_REFUSED: "Login refused: Tufin did not accept the user name or password.",
  NO_PERMISSION: "No read permission: Tufin accepted the login but refused to list devices.",
  UNREACHABLE: "Not reachable: no answer from that address and port.",
  TLS_REFUSED: "A secure connection could not be set up with that address.",
  UNEXPECTED_ANSWER: "The address answered, but not as SecureTrack does. Check the URL.",
  CERTIFICATE_NOT_ACCEPTED: "Certificate not accepted yet. No login was sent.",
  CERTIFICATE_CHANGED: "Certificate changed. No login was sent.",
};

function testWords(test: NonNullable<TufinSettings["test"]>): string {
  if (test.result === "WORKING") {
    return test.devices === null
      ? "Working. The answer did not say how many devices this account can read."
      : `Working. Devices this account can read: ${test.devices}.`;
  }
  if (test.result === "LOGIN_REFUSED") {
    return test.sent
      ? `${RESULT_WORDS.LOGIN_REFUSED} It was sent once and is not sent again until you save the password.`
      : "Not sent again: Tufin refused this login before, and repeating it can lock the account. Save the password to try again.";
  }
  if (test.result === "CERTIFICATE_NOT_ACCEPTED" || test.result === "CERTIFICATE_CHANGED") {
    return `${RESULT_WORDS[test.result]} Check the certificate below, accept it, then test again.`;
  }
  return RESULT_WORDS[test.result];
}

function messageOf(err: unknown): string {
  const e = err as ApiError | undefined;
  const message = (e?.body as { message?: unknown } | undefined)?.message;
  return typeof message === "string" && message ? message : `The request failed${e?.status ? ` (status ${e.status})` : ""}.`;
}

function CertificateDetails({ certificate }: { readonly certificate: TufinCertificate }) {
  return (
    <Stack spacing={0.25}>
      <Typography variant="body2">Subject: {certificate.subject || "not named"}</Typography>
      <Typography variant="body2">Issuer: {certificate.issuer || "not named"}</Typography>
      <Typography variant="body2" component="div">Expires: <Timestamp at={certificate.notAfter} /></Typography>
      <Typography variant="body2" sx={{ wordBreak: "break-all" }}>SHA-256 fingerprint: {certificate.fingerprintSha256}</Typography>
    </Stack>
  );
}

/**
 * Administration > Notifications and logging > Tufin integration (security_admin): the SecureTrack URL, its read-only
 * login and the on/off switch, a connection test, and the certificate that is accepted before the login is ever sent.
 */
export function TufinSettingsPanel() {
  const [saved, setSaved] = useState<TufinSettings | null>(null);
  const [url, setUrl] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [enabled, setEnabled] = useState(false);
  const [restricted, setRestricted] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState<"save" | "test" | "accept" | null>(null);

  const adopt = (view: TufinSettings) => {
    setSaved(view);
    setUrl(view.url);
    setEnabled(view.enabled);
    setUsername("");
    setPassword("");
  };

  const load = useCallback(() => {
    setLoadError(null);
    getTufinSettings().then(adopt).catch((e) => {
      if (isRestricted(e)) { setRestricted(true); return; }
      setLoadError(messageOf(e));
    });
  }, []);
  useEffect(() => { load(); }, [load]);

  if (restricted) return <RestrictedPanel area="Tufin integration" role="Security Admin" />;
  if (loadError) {
    return <StatePanel variant="error" title="The Tufin integration settings could not be read" body={loadError}
      action={<M3Button emphasis="outlined" onClick={load}>Retry</M3Button>} />;
  }
  if (!saved) return <Typography sx={{ p: 3 }} role="status">Loading Tufin integration…</Typography>;

  const hasLogin = saved.passwordSetAt !== null;
  const dirty = url.trim() !== saved.url || enabled !== saved.enabled || username.trim() !== "" || password !== "";

  const run = async (kind: "save" | "test" | "accept", work: () => Promise<TufinSettings>, done: string | null) => {
    setBusy(kind);
    setProblem(null);
    setNotice(null);
    try {
      const view = await work();
      // A test or an acceptance keeps what is typed but not yet saved.
      if (kind === "save") adopt(view); else setSaved(view);
      setNotice(done);
    } catch (e) {
      setProblem(messageOf(e));
    } finally {
      setBusy(null);
    }
  };

  const change = (set: (value: string) => void) => (e: { target: { value: string } }) => {
    setNotice(null);
    set(e.target.value);
  };

  const pending = saved.pendingCertificate;
  const accepted = saved.acceptedCertificate;
  const test = saved.test;

  return (
    <Card variant="outlined" data-testid="tufin-settings">
      <CardContent>
        <Stack spacing={2}>
          <Typography variant="h6" component="h2">Tufin integration</Typography>
          <Typography variant="body2" color="text.secondary">
            {PRODUCT_NAME} asks Tufin SecureTrack with this address and a read-only login. It only reads.
          </Typography>
          <Stack spacing={0.25}>
            <Typography variant="body1" data-testid="tufin-state">State: {STATE_WORDS[saved.state]}</Typography>
            <Typography variant="body2" color="text.secondary" component="div" data-testid="tufin-last-test">
              {saved.lastTest
                ? <>Last test <Timestamp at={saved.lastTest.at} />: {RESULT_WORDS[saved.lastTest.result]}</>
                : "No test since the address, login or certificate last changed."}
            </Typography>
            <Typography variant="body2" color="text.secondary" component="div" data-testid="tufin-login">
              {hasLogin ? <>Login: set, last changed <Timestamp at={saved.passwordSetAt} /></> : "Login: not set"}
            </Typography>
          </Stack>

          <TextField label="Tufin URL" size="small" value={url} onChange={change(setUrl)} autoComplete="off"
            helperText="https://server or https://server:port. A pasted path is cut." sx={{ maxWidth: 480 }} />
          <TextField label="User name" size="small" value={username} onChange={change(setUsername)} autoComplete="off"
            helperText={hasLogin ? "Leave empty to keep the stored login." : "A SecureTrack account that may only read."}
            sx={{ maxWidth: 480 }} />
          <TextField label="Password" size="small" type="password" value={password} onChange={change(setPassword)}
            autoComplete="new-password"
            helperText={hasLogin ? "Leave empty to keep the stored password." : "Stored encrypted and never shown again."}
            sx={{ maxWidth: 480 }} />
          <FormControlLabel label="Use Tufin"
            control={<Switch checked={enabled} onChange={(e) => { setNotice(null); setEnabled(e.target.checked); }} />} />

          {problem ? <Alert severity="error" data-testid="tufin-problem">{problem}</Alert> : null}
          {notice ? <Alert severity="success" data-testid="tufin-notice">{notice}</Alert> : null}
          {test ? (
            <Alert severity={test.result === "WORKING" ? "success" : "warning"} data-testid="tufin-test-result">
              {testWords(test)}
            </Alert>
          ) : null}

          <Stack direction="row" spacing={1}>
            <M3Button emphasis="filled" disabled={busy !== null || !dirty || url.trim() === ""}
              onClick={() => void run("save", () => saveTufinSettings({ url: url.trim(), username: username.trim(), password, enabled }), "Saved.")}>
              Save
            </M3Button>
            <M3Button emphasis="outlined" disabled={busy !== null || dirty || !hasLogin}
              onClick={() => void run("test", testTufinConnection, null)}>
              {busy === "test" ? "Testing…" : "Test connection"}
            </M3Button>
          </Stack>
          {dirty && hasLogin ? (
            <Typography variant="caption" color="text.secondary">The test uses the saved values: save first.</Typography>
          ) : null}

          {pending ? (
            <Alert severity="warning" data-testid="tufin-pending-certificate">
              <Stack spacing={1} alignItems="flex-start">
                <Typography variant="subtitle2">{accepted ? "Certificate changed" : "Certificate not accepted yet"}</Typography>
                <Typography variant="body2">
                  {accepted
                    ? "A certificate that differs from the accepted one was seen at this address. Accept it only if you expect the change."
                    : "Check that this is your Tufin server's certificate. The login is sent only after you accept it."}
                </Typography>
                <CertificateDetails certificate={pending} />
                <M3Button emphasis="outlined" disabled={busy !== null}
                  onClick={() => void run("accept", () => acceptTufinCertificate(pending.certificateId), "Certificate accepted. Test the connection.")}>
                  Accept this certificate
                </M3Button>
              </Stack>
            </Alert>
          ) : null}
          {accepted ? (
            <Stack spacing={0.5} data-testid="tufin-accepted-certificate">
              <Typography variant="subtitle2">Accepted certificate</Typography>
              <CertificateDetails certificate={accepted} />
            </Stack>
          ) : null}
        </Stack>
      </CardContent>
    </Card>
  );
}
