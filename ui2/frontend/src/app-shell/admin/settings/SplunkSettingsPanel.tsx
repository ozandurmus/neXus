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
  acceptSplunkCertificate, getSplunkSettings, saveSplunkSettings, testSplunkConnection,
  type SplunkCertificate, type SplunkOutcome, type SplunkSettings, type SplunkState, type SplunkTestResult,
} from "../../../auth/splunkSettingsApi";
import { PRODUCT_NAME } from "../../../brand/product";
import { M3Button } from "../../../ui-kit/M3Widgets";
import { RestrictedPanel, StatePanel, isRestricted } from "../../../ui-kit/States";
import { Timestamp } from "../../../ui-kit/Timestamp";

const STATE_WORDS: Record<SplunkState, string> = {
  NOT_SET_UP: "Not set up",
  OFF: "Off",
  NOT_TESTED: "Not tested",
  WORKING: "Working",
  FAILING: "Failing",
};

const RESULT_WORDS: Record<SplunkTestResult, string> = {
  WORKING: "Working.",
  LOGIN_REFUSED: "Login refused: Splunk did not accept the token.",
  NO_PERMISSION: "No permission: Splunk accepted the token but refused the request.",
  UNREACHABLE: "Not reachable: no answer from that address and port.",
  TLS_REFUSED: "A secure connection could not be set up with that address.",
  UNEXPECTED_ANSWER: "The address answered, but not as expected of a Splunk management port. Check the address.",
  CERTIFICATE_NOT_ACCEPTED: "Certificate not accepted yet. No token was sent.",
  CERTIFICATE_CHANGED: "The address showed a certificate that is not accepted. No token was sent.",
};

const TOKEN_HELP = "An authentication token for searching. A token of the HTTP Event Collector only sends data in and does not work here.";

function outcomeWords(outcome: SplunkOutcome): string {
  if (outcome.result !== "WORKING") return RESULT_WORDS[outcome.result];
  return outcome.userMatches === false
    ? "Working. The token belongs to another user than the user name entered."
    : "Working. The token belongs to the user name entered.";
}

function testWords(test: NonNullable<SplunkSettings["test"]>): string {
  if (test.result === "LOGIN_REFUSED") {
    return test.sent
      ? `${RESULT_WORDS.LOGIN_REFUSED} It was sent once and is not sent again until you save the token.`
      : "Not sent again: Splunk refused this token before. Save the token again to try again.";
  }
  if (test.result === "CERTIFICATE_NOT_ACCEPTED" || test.result === "CERTIFICATE_CHANGED") {
    return `${RESULT_WORDS[test.result]} Check the certificate below, accept it, then test again.`;
  }
  return outcomeWords(test);
}

function messageOf(err: unknown): string {
  const e = err as ApiError | undefined;
  const message = (e?.body as { message?: unknown } | undefined)?.message;
  return typeof message === "string" && message ? message : `The request failed${e?.status ? ` (status ${e.status})` : ""}.`;
}

function CertificateDetails({ certificate }: { readonly certificate: SplunkCertificate }) {
  return (
    <Stack spacing={0.25}>
      <Typography variant="body2">Subject: {certificate.subject || "not named"}</Typography>
      <Typography variant="body2">Issuer: {certificate.issuer || "not named"}</Typography>
      <Typography variant="body2" component="div">Expires: <Timestamp at={certificate.notAfter} /></Typography>
      <Typography variant="body2" sx={{ wordBreak: "break-all" }}>SHA-256 fingerprint: {certificate.fingerprintSha256}</Typography>
    </Stack>
  );
}

interface Form {
  readonly url: string;
  readonly userName: string;
  readonly token: string;
  readonly index: string;
  readonly sourceType: string;
  readonly enabled: boolean;
}

const formOf = (view: SplunkSettings): Form =>
  ({ url: view.url, userName: view.userName, token: "", index: view.index, sourceType: view.sourceType, enabled: view.enabled });

/**
 * Administration > Notifications and logging > Splunk integration (security_admin): the Splunk management address, a search
 * token, the Check Point index and source type and the on/off switch, a connection test, and the certificates that are
 * accepted before the token is ever sent.
 */
export function SplunkSettingsPanel() {
  const [saved, setSaved] = useState<SplunkSettings | null>(null);
  const [form, setForm] = useState<Form>({ url: "", userName: "", token: "", index: "", sourceType: "", enabled: false });
  const [restricted, setRestricted] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState<"save" | "test" | "accept" | null>(null);

  const adopt = (view: SplunkSettings) => {
    setSaved(view);
    setForm(formOf(view));
  };

  const load = useCallback(() => {
    setLoadError(null);
    getSplunkSettings().then(adopt).catch((e) => {
      if (isRestricted(e)) { setRestricted(true); return; }
      setLoadError(messageOf(e));
    });
  }, []);
  useEffect(() => { load(); }, [load]);

  if (restricted) return <RestrictedPanel area="Splunk integration" role="Security Admin" />;
  if (loadError) {
    return <StatePanel variant="error" title="The Splunk integration settings could not be read" body={loadError}
      action={<M3Button emphasis="outlined" onClick={load}>Retry</M3Button>} />;
  }
  if (!saved) return <Typography sx={{ p: 3 }} role="status">Loading Splunk integration…</Typography>;

  const hasToken = saved.tokenSetAt !== null;
  const dirty = form.url.trim() !== saved.url || form.userName.trim() !== saved.userName || form.token !== ""
    || form.index.trim() !== saved.index || form.sourceType.trim() !== saved.sourceType || form.enabled !== saved.enabled;

  const run = async (kind: "save" | "test" | "accept", work: () => Promise<SplunkSettings>, done: string | null) => {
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

  const change = (field: "url" | "userName" | "token" | "index" | "sourceType") => (e: { target: { value: string } }) => {
    setNotice(null);
    const value = e.target.value;
    setForm((current) => ({ ...current, [field]: value }));
  };

  const save = () => saveSplunkSettings({
    url: form.url.trim(), userName: form.userName.trim(), token: form.token, index: form.index.trim(),
    sourceType: form.sourceType.trim(), enabled: form.enabled,
  });

  const accepted = saved.acceptedCertificates;
  const test = saved.test;

  return (
    <Card variant="outlined" data-testid="splunk-settings">
      <CardContent>
        <Stack spacing={2}>
          <Typography variant="h6" component="h2">Splunk integration</Typography>
          <Typography variant="body2" color="text.secondary">
            {PRODUCT_NAME} asks Splunk with this address and token. It only reads.
          </Typography>
          <Stack spacing={0.25}>
            <Typography variant="body1" data-testid="splunk-state">State: {STATE_WORDS[saved.state]}</Typography>
            <Typography variant="body2" color="text.secondary" component="div" data-testid="splunk-last-test">
              {saved.lastTest
                ? <>Last test <Timestamp at={saved.lastTest.at} />: {outcomeWords(saved.lastTest)}</>
                : "No test since the address, user name, token or certificate last changed."}
            </Typography>
            <Typography variant="body2" color="text.secondary" component="div" data-testid="splunk-token">
              {hasToken ? <>Token: set, last changed <Timestamp at={saved.tokenSetAt} /></> : "Token: not set"}
            </Typography>
          </Stack>

          <TextField label="Splunk address" size="small" value={form.url} onChange={change("url")} autoComplete="off"
            helperText="https://server or https://server:port. Without a port, 8089 (the management port). A pasted path is cut."
            sx={{ maxWidth: 480 }} />
          <TextField label="User name" size="small" value={form.userName} onChange={change("userName")} autoComplete="off"
            helperText="Whose token it is." sx={{ maxWidth: 480 }} />
          <TextField label="Token" size="small" type="password" value={form.token} onChange={change("token")}
            autoComplete="new-password"
            helperText={hasToken ? `${TOKEN_HELP} Leave empty to keep the stored token.` : TOKEN_HELP}
            sx={{ maxWidth: 480 }} />
          <TextField label="Check Point index" size="small" value={form.index} onChange={change("index")} autoComplete="off"
            helperText="A plain index name, no wildcard. Empty means checkpoint." sx={{ maxWidth: 480 }} />
          <TextField label="Check Point source type" size="small" value={form.sourceType} onChange={change("sourceType")}
            autoComplete="off" helperText="A plain source type name, no wildcard. Empty means cp_log." sx={{ maxWidth: 480 }} />
          <FormControlLabel label="Use Splunk"
            control={<Switch checked={form.enabled} onChange={(e) => {
              setNotice(null);
              const enabled = e.target.checked;
              setForm((current) => ({ ...current, enabled }));
            }} />} />

          {problem ? <Alert severity="error" data-testid="splunk-problem">{problem}</Alert> : null}
          {notice ? <Alert severity="success" data-testid="splunk-notice">{notice}</Alert> : null}
          {test ? (
            <Alert severity={test.result === "WORKING" && test.userMatches !== false ? "success" : "warning"}
              data-testid="splunk-test-result">
              {testWords(test)}
            </Alert>
          ) : null}

          <Stack direction="row" spacing={1}>
            <M3Button emphasis="filled"
              disabled={busy !== null || !dirty || form.url.trim() === "" || form.userName.trim() === ""}
              onClick={() => void run("save", save, "Saved.")}>
              Save
            </M3Button>
            <M3Button emphasis="outlined" disabled={busy !== null || dirty || !hasToken}
              onClick={() => void run("test", testSplunkConnection, null)}>
              {busy === "test" ? "Testing…" : "Test connection"}
            </M3Button>
          </Stack>
          {dirty && hasToken ? (
            <Typography variant="caption" color="text.secondary">The test uses the saved values: save first.</Typography>
          ) : null}

          {saved.pendingCertificates.map((pending) => (
            <Alert key={pending.certificateId} severity="warning" data-testid="splunk-pending-certificate">
              <Stack spacing={1} alignItems="flex-start">
                <Typography variant="subtitle2">{accepted.length > 0 ? "Another certificate" : "Certificate not accepted yet"}</Typography>
                <Typography variant="body2">
                  {accepted.length > 0
                    ? "This address also showed a certificate that is not accepted. It can be another server behind the same address, or a changed certificate. Accept it only if you expect it; the accepted ones stay accepted."
                    : "Check that this is your Splunk server's certificate. The token is sent only after you accept it."}
                </Typography>
                <CertificateDetails certificate={pending} />
                <M3Button emphasis="outlined" disabled={busy !== null}
                  onClick={() => void run("accept", () => acceptSplunkCertificate(pending.certificateId), "Certificate accepted. Test the connection.")}>
                  Accept this certificate
                </M3Button>
              </Stack>
            </Alert>
          ))}
          {accepted.length > 0 ? (
            <Stack spacing={1} data-testid="splunk-accepted-certificate">
              <Typography variant="subtitle2">{accepted.length > 1 ? `Accepted certificates (${accepted.length})` : "Accepted certificate"}</Typography>
              {accepted.map((certificate) => <CertificateDetails key={certificate.certificateId} certificate={certificate} />)}
            </Stack>
          ) : null}
        </Stack>
      </CardContent>
    </Card>
  );
}
