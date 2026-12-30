import { useState } from "react";
import type { ReactNode } from "react";
import Alert from "@mui/material/Alert";
import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import Checkbox from "@mui/material/Checkbox";
import Dialog from "@mui/material/Dialog";
import DialogActions from "@mui/material/DialogActions";
import DialogContent from "@mui/material/DialogContent";
import DialogTitle from "@mui/material/DialogTitle";
import FormControlLabel from "@mui/material/FormControlLabel";
import Radio from "@mui/material/Radio";
import RadioGroup from "@mui/material/RadioGroup";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import {
  changeApiAccount, createApiAccount, getApiAccounts, revokeAllApiKeys, revokeApiAccount, revokeApiKey, rotateApiAccountKey,
  saveApiAccess, switchApiAccount,
  type ApiAccountEntry, type ApiAccountKeyAnswer, type ApiAccountView, type ApiAccountsView, type ApiFeature, type ApiKeyView,
  type ApiNames,
} from "../../auth/apiAccountsApi";
import type { ApiError } from "../../auth/apiClient";
import { M3Button, StatusChip } from "../../ui-kit/M3Widgets";
import { RestrictedPanel, StatePanel, Ts, isRestricted } from "../../ui-kit/States";
import { useFetchOnMount } from "../../ui-kit/useFetchOnMount";

const REAL_NAMES_SENTENCE =
  "Real names: the other system receives real host names, addresses, serial numbers and rules, so it must be protected like this product.";
const ONCE_SENTENCE = "This key is shown only now. It cannot be shown again, so copy it and store it safely before you close this window.";
/** What a security admin can choose, in the order of the screen; `returns` says in one line what the other system gets. */
const FEATURES: readonly { readonly id: ApiFeature; readonly label: string; readonly returns: string }[] = [
  { id: "IPAM", label: "IPAM", returns: "Networks with VLAN, zone, role and environment, and the data center networks." },
  { id: "FIREWALLS", label: "Firewalls", returns: "Firewalls and managers: name, model, version, addresses, interfaces and routes." },
  { id: "OTHER_DEVICES", label: "Other devices", returns: "Switches, routers, ACI and load balancers with their stored tables, routes among them." },
  { id: "NETWORK_MAP", label: "Network map", returns: "Units, networks and links of the map, the routes of a unit and where paths leave." },
  { id: "POLICY", label: "Policy", returns: "Policies with their rules, the objects and the firewalls of a domain." },
];
const featureLabel = (id: ApiFeature) => FEATURES.find((f) => f.id === id)?.label ?? id;
const ADDRESS_CAP = 5;
const ENDED_KEY_CAP = 3;

function failure(error: unknown): string {
  const e = error as ApiError;
  if (typeof e?.body?.message === "string") return e.body.message;
  if (typeof e?.body?.error === "string") return e.body.error;
  return typeof e?.status === "number" ? `The request failed (status ${e.status}).` : "The request failed.";
}

/** A new key, held only while its window is open. Never written to the address, browser storage or a log. */
interface ShownKey { readonly account: string; readonly key: string }

type Pending =
  | { readonly kind: "create" }
  | { readonly kind: "edit"; readonly account: ApiAccountView }
  | { readonly kind: "switch"; readonly account: ApiAccountView }
  | { readonly kind: "rotate"; readonly account: ApiAccountView }
  | { readonly kind: "revoke-account"; readonly account: ApiAccountView }
  | { readonly kind: "revoke-key"; readonly account: ApiAccountView; readonly keyId: string }
  | { readonly kind: "access" }
  | { readonly kind: "revoke-all" };

/**
 * Administration > Access and identity > API accounts (READ_ONLY_API_ACCOUNT_CONTRACT_2026_12_30.md, lane 2). Every check is
 * the server's; the screen warns and never refuses an entry on policy grounds. CLI: `nexus-cli api-accounts` and the
 * `api-account-*`, `api-key-revoke`, `api-access*` commands.
 */
export function ApiAccountsPanel() {
  const { data, error, rawError, refresh } = useFetchOnMount(getApiAccounts, failure);
  /** The answer of the last change; it replaces the first read until Refresh. Never holds a key. */
  const [changed, setChanged] = useState<ApiAccountsView | null>(null);
  const [pending, setPending] = useState<Pending | null>(null);
  const [shownKey, setShownKey] = useState<ShownKey | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  if (error && data === null) {
    return isRestricted(rawError)
      ? <RestrictedPanel area="API accounts" role="Security Admin" />
      : <StatePanel variant="error" title="API accounts unavailable" body="The API accounts could not be read." code={error}
          action={<M3Button emphasis="outlined" onClick={refresh}>Retry</M3Button>} />;
  }
  const view = changed ?? data;
  if (view === null) return <StatePanel variant="empty" title="API accounts" body="Loading…" />;

  const open = (next: Pending) => { setNotice(null); setPending(next); };
  const done = (next: ApiAccountsView, message?: string) => {
    setChanged({ access: next.access, accounts: next.accounts });
    setPending(null);
    if (message) setNotice(message);
  };
  const doneWithKey = (answer: ApiAccountKeyAnswer) => {
    const name = answer.accounts.find((a) => a.account_id === answer.account_id)?.display_name ?? "";
    done(answer);
    setShownKey({ account: name, key: answer.key });
  };

  return (
    <Box data-testid="api-accounts" sx={{ display: "flex", flexDirection: "column", gap: 2, minHeight: 0 }}>
      <Typography variant="body2" color="text.secondary">
        An API account lets another system read stored data with a key, without a password or a role.
        No key opens anything yet: the API address is not built.
      </Typography>
      <Box sx={{ border: "1px solid", borderColor: "divider", borderRadius: 2, p: 1.5 }}>
        <Stack direction="row" spacing={1.5} alignItems="center" flexWrap="wrap" useFlexGap>
          <Typography variant="body1" component="h2">API access for all accounts</Typography>
          <StatusChip tone={view.access.enabled ? "ok" : "neutral"} label={view.access.enabled ? "On" : "Off"} dense />
          <Typography variant="body2" color="text.secondary">
            New keys are valid for {view.access.key_validity_days} days.
          </Typography>
          <Box sx={{ flex: 1 }} />
          <Button size="small" onClick={() => open({ kind: "access" })}>Change access</Button>
          <Button size="small" color="error" onClick={() => open({ kind: "revoke-all" })}>Revoke all keys</Button>
        </Stack>
      </Box>
      {notice && <Alert severity="success" data-testid="api-accounts-notice">{notice}</Alert>}
      <Stack direction="row" justifyContent="space-between" alignItems="center">
        <Typography variant="body2">{view.accounts.length} API accounts</Typography>
        <M3Button emphasis="filled" onClick={() => open({ kind: "create" })}>Create account</M3Button>
      </Stack>
      {view.accounts.length === 0 && <StatePanel variant="empty" title="No API account yet" body="Create one for a system that needs to read stored data." />}
      {view.accounts.map((account) => <AccountCard key={account.account_id} account={account} open={open} />)}

      {pending?.kind === "create" && <AccountDialog onClose={() => setPending(null)} onSaved={doneWithKey} />}
      {pending?.kind === "edit" && (
        <AccountDialog account={pending.account} onClose={() => setPending(null)} onSaved={(next) => done(next, "Saved.")} />
      )}
      {pending?.kind === "switch" && (
        <ReasonDialog title={`Turn ${pending.account.enabled ? "off" : "on"} ${pending.account.display_name}`}
          action={pending.account.enabled ? "Turn off" : "Turn on"} onClose={() => setPending(null)}
          submit={(reason) => switchApiAccount(pending.account.account_id, !pending.account.enabled, reason).then((next) => done(next, "Saved."))} />
      )}
      {pending?.kind === "rotate" && (
        <ReasonDialog title={`New key for ${pending.account.display_name}`} action="Create new key" onClose={() => setPending(null)}
          explain="The old key keeps working until you revoke it or it ends. An account has at most two valid keys."
          submit={(reason) => rotateApiAccountKey(pending.account.account_id, reason).then(doneWithKey)} />
      )}
      {pending?.kind === "revoke-account" && (
        <ReasonDialog title={`Revoke ${pending.account.display_name}`} action="Revoke account" destructive onClose={() => setPending(null)}
          explain="All keys of this account end for good and the account is turned off."
          submit={(reason) => revokeApiAccount(pending.account.account_id, reason).then((next) => done(next, "The account is revoked."))} />
      )}
      {pending?.kind === "revoke-key" && (
        <ReasonDialog title={`Revoke key ${pending.keyId}`} action="Revoke key" destructive onClose={() => setPending(null)}
          explain={`This key of ${pending.account.display_name} ends for good.`}
          submit={(reason) => revokeApiKey(pending.keyId, reason).then((next) => done(next, "The key is revoked."))} />
      )}
      {pending?.kind === "access" && (
        <AccessDialog access={view.access} onClose={() => setPending(null)} onSaved={(next) => done(next, "Saved.")} />
      )}
      {pending?.kind === "revoke-all" && (
        <RevokeAllDialog onClose={() => setPending(null)}
          onDone={(next) => done(next, `${next.revoked_keys} keys revoked. API access is off.`)} />
      )}
      {shownKey && <KeyDialog shown={shownKey} onClose={() => setShownKey(null)} />}
    </Box>
  );
}

function liveKeys(account: ApiAccountView): ApiKeyView[] {
  return account.keys.filter((k) => k.state === "LIVE");
}

function AccountCard({ account, open }: { readonly account: ApiAccountView; readonly open: (next: Pending) => void }) {
  const live = liveKeys(account);
  const ended = account.keys.filter((k) => k.state !== "LIVE");
  const addresses = account.allowed_addresses;
  return (
    <Box component="article" aria-label={account.display_name}
      sx={{ border: "1px solid", borderColor: "divider", borderRadius: 2, p: 1.5, display: "flex", flexDirection: "column", gap: 0.5 }}>
      <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
        <Typography variant="body1" component="h3">{account.display_name}</Typography>
        <StatusChip tone={account.enabled ? "ok" : "neutral"} label={account.enabled ? "On" : "Off"} dense />
        <StatusChip tone={account.names === "REAL" ? "warn" : "neutral"} label={account.names === "REAL" ? "Real names" : "Masked names"} dense />
        <Box sx={{ flex: 1 }} />
        <Button size="small" onClick={() => open({ kind: "edit", account })}>Edit</Button>
        <Button size="small" onClick={() => open({ kind: "switch", account })}>{account.enabled ? "Turn off" : "Turn on"}</Button>
        <Button size="small" onClick={() => open({ kind: "rotate", account })}>New key</Button>
        <Button size="small" color="error" onClick={() => open({ kind: "revoke-account", account })}>Revoke account</Button>
      </Stack>
      <Typography variant="body2">{account.purpose} · Responsible: {account.responsible_person}</Typography>
      <Typography variant="body2">
        Allowed addresses: {addresses.length === 0 ? "none" : addresses.slice(0, ADDRESS_CAP).join(", ")}
        {addresses.length > ADDRESS_CAP ? ` +${addresses.length - ADDRESS_CAP} more` : ""}
      </Typography>
      <Typography variant="body2">
        May read: {account.features.length === 0 ? "nothing chosen" : account.features.map(featureLabel).join(", ")}
      </Typography>
      <Typography variant="body2">
        Last use: {account.last_used_at ? <Ts at={account.last_used_at} /> : "UNKNOWN (use is not recorded yet)"}
      </Typography>
      <Typography variant="body2" color="text.secondary">
        Limits: {account.limits.requests_per_minute} requests a minute · {account.limits.device_lists_per_minute} whole device lists a
        minute · {account.limits.parallel_requests} at the same time
      </Typography>
      {account.warnings.map((w) => (
        <Alert key={`${w.code}-${w.network ?? ""}`} severity="warning">{w.network ? `${w.message} (${w.network})` : w.message}</Alert>
      ))}
      <Box component="ul" aria-label="Keys" sx={{ m: 0, p: 0, listStyle: "none" }}>
        {live.map((key) => (
          <Stack component="li" key={key.key_id} direction="row" spacing={1} alignItems="center">
            <Typography variant="body2">Key {key.key_id}: valid, ends <Ts at={key.expires_at} /></Typography>
            <Button size="small" color="error" onClick={() => open({ kind: "revoke-key", account, keyId: key.key_id })}>Revoke key</Button>
          </Stack>
        ))}
        {ended.slice(0, ENDED_KEY_CAP).map((key) => (
          <li key={key.key_id}>
            <Typography variant="body2" color="text.secondary">
              Key {key.key_id}: {key.state === "REVOKED"
                ? <>revoked <Ts at={key.revoked_at} /></>
                : <>expired <Ts at={key.expires_at} /></>}
            </Typography>
          </li>
        ))}
        {ended.length > ENDED_KEY_CAP && <li><Typography variant="body2" color="text.secondary">+{ended.length - ENDED_KEY_CAP} more ended keys</Typography></li>}
      </Box>
      {live.length === 0 && <Typography variant="body2">No valid key.</Typography>}
    </Box>
  );
}

/** One reason, one button. The server refuses what it must; its words are shown. */
function FormDialog({ title, action, destructive = false, ready, submit, onClose, children }: {
  readonly title: string;
  readonly action: string;
  readonly destructive?: boolean;
  readonly ready: boolean;
  readonly submit: () => Promise<unknown>;
  readonly onClose: () => void;
  readonly children: ReactNode;
}) {
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const run = () => {
    setBusy(true);
    setError(null);
    submit().catch((e: unknown) => { setError(failure(e)); setBusy(false); });
  };
  return (
    <Dialog open onClose={busy ? undefined : onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{title}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ pt: 1 }}>
          {children}
          {error && <Alert severity="error">{error}</Alert>}
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose} disabled={busy}>Cancel</Button>
        <Button variant="contained" color={destructive ? "error" : "primary"} disabled={busy || !ready} onClick={run}>{action}</Button>
      </DialogActions>
    </Dialog>
  );
}

function ReasonField({ value, onChange, label = "Reason" }: { readonly value: string; readonly onChange: (v: string) => void; readonly label?: string }) {
  return <TextField label={label} value={value} onChange={(e) => onChange(e.target.value)} required helperText="Recorded in the audit log." />;
}

function ReasonDialog({ title, action, explain, destructive, submit, onClose }: {
  readonly title: string;
  readonly action: string;
  readonly explain?: string;
  readonly destructive?: boolean;
  readonly submit: (reason: string) => Promise<unknown>;
  readonly onClose: () => void;
}) {
  const [reason, setReason] = useState("");
  return (
    <FormDialog title={title} action={action} destructive={destructive} ready={reason.trim() !== ""} submit={() => submit(reason)} onClose={onClose}>
      {explain && <Typography variant="body2">{explain}</Typography>}
      <ReasonField value={reason} onChange={setReason} />
    </FormDialog>
  );
}

const isWhole = (text: string) => /^[0-9]{1,6}$/.test(text.trim());

type AccountDialogProps = { readonly onClose: () => void } & (
  | { readonly account?: undefined; readonly onSaved: (answer: ApiAccountKeyAnswer) => void }
  | { readonly account: ApiAccountView; readonly onSaved: (next: ApiAccountsView) => void });

function AccountDialog(props: AccountDialogProps) {
  const current = props.account;
  const [name, setName] = useState(current?.display_name ?? "");
  const [purpose, setPurpose] = useState(current?.purpose ?? "");
  const [person, setPerson] = useState(current?.responsible_person ?? "");
  const [names, setNames] = useState<ApiNames>(current?.names ?? "MASKED");
  const [addresses, setAddresses] = useState((current?.allowed_addresses ?? []).join("\n"));
  const [features, setFeatures] = useState<readonly ApiFeature[]>(current?.features ?? []);
  const [requests, setRequests] = useState(String(current?.limits.requests_per_minute ?? 600));
  const [lists, setLists] = useState(String(current?.limits.device_lists_per_minute ?? 30));
  const [parallel, setParallel] = useState(String(current?.limits.parallel_requests ?? 4));
  const [reason, setReason] = useState("");

  const networks = addresses.split(/[\n,]/).map((a) => a.trim()).filter(Boolean);
  const numbers = [requests, lists, parallel];
  const ready = [name, purpose, person, reason].every((v) => v.trim() !== "") && numbers.every(isWhole);
  const entry = (): ApiAccountEntry => ({
    display_name: name, purpose, responsible_person: person, names, allowed_addresses: networks, features,
    requests_per_minute: Number(requests), device_lists_per_minute: Number(lists), parallel_requests: Number(parallel), reason,
  });
  const submit = () => props.account
    ? changeApiAccount(props.account.account_id, entry(), props.account.revision).then(props.onSaved)
    : createApiAccount(entry()).then(props.onSaved);
  const number = (label: string, value: string, set: (v: string) => void, range: string) => (
    <TextField label={label} value={value} onChange={(e) => set(e.target.value)} error={!isWhole(value)}
      helperText={isWhole(value) ? range : "Enter a whole number."} inputProps={{ inputMode: "numeric" }} />
  );

  return (
    <FormDialog title={current ? `Edit ${current.display_name}` : "Create API account"} action={current ? "Save" : "Create"}
      ready={ready} submit={submit} onClose={props.onClose}>
      <TextField label="Name" value={name} onChange={(e) => setName(e.target.value)} required autoFocus />
      <TextField label="Purpose" value={purpose} onChange={(e) => setPurpose(e.target.value)} required />
      <TextField label="Responsible person" value={person} onChange={(e) => setPerson(e.target.value)} required />
      <Box>
        <Typography variant="body2">Names in the answers</Typography>
        <RadioGroup row aria-label="Names in the answers" value={names} onChange={(e) => setNames(e.target.value as ApiNames)}>
          <FormControlLabel value="MASKED" control={<Radio />} label="Masked" />
          <FormControlLabel value="REAL" control={<Radio />} label="Real" />
        </RadioGroup>
        {names === "REAL" && <Alert severity="warning">{REAL_NAMES_SENTENCE}</Alert>}
        {names === "REAL" && current?.names === "MASKED" && (
          <Alert severity="warning">Changing to real names ends the keys of this account. Create a new key afterwards.</Alert>
        )}
      </Box>
      <TextField label="Allowed addresses" value={addresses} onChange={(e) => setAddresses(e.target.value)} multiline minRows={3}
        helperText="One address or network on each line, for example 192.0.2.10 or 198.51.100.0/24." />
      {networks.length === 0 && <Alert severity="warning">No address is entered, so nobody can use this account.</Alert>}
      <Box role="group" aria-label="What this account may read">
        <Typography variant="body2">What this account may read</Typography>
        {FEATURES.map(({ id, label, returns }) => (
          <Box key={id}>
            <FormControlLabel label={label} control={<Checkbox size="small" checked={features.includes(id)}
              inputProps={{ "aria-describedby": `api-feature-${id}` }}
              onChange={(e) => setFeatures(e.target.checked ? [...features, id] : features.filter((f) => f !== id))} />} />
            <Typography id={`api-feature-${id}`} variant="body2" color="text.secondary" sx={{ pl: 4 }}>{returns}</Typography>
          </Box>
        ))}
      </Box>
      {features.length === 0 && <Alert severity="warning">Nothing is chosen, so this account may read nothing.</Alert>}
      {number("Requests a minute", requests, setRequests, "1 to 6000.")}
      {number("Whole device lists a minute", lists, setLists, "1 to 600.")}
      {number("Requests at the same time", parallel, setParallel, "1 to 8.")}
      <ReasonField value={reason} onChange={setReason} label={names === "REAL" ? "Reason (say why real names are needed)" : "Reason"} />
    </FormDialog>
  );
}

function AccessDialog({ access, onClose, onSaved }: {
  readonly access: ApiAccountsView["access"];
  readonly onClose: () => void;
  readonly onSaved: (next: ApiAccountsView) => void;
}) {
  const [enabled, setEnabled] = useState(access.enabled);
  const [days, setDays] = useState(String(access.key_validity_days));
  const [reason, setReason] = useState("");
  return (
    <FormDialog title="API access for all accounts" action="Save" ready={reason.trim() !== "" && isWhole(days)} onClose={onClose}
      submit={() => saveApiAccess(enabled, Number(days), reason).then(onSaved)}>
      <Typography variant="body2">Off refuses every key from the next request. Accounts and keys stay.</Typography>
      <RadioGroup row aria-label="API access" value={enabled ? "on" : "off"} onChange={(e) => setEnabled(e.target.value === "on")}>
        <FormControlLabel value="on" control={<Radio />} label="On" />
        <FormControlLabel value="off" control={<Radio />} label="Off" />
      </RadioGroup>
      <TextField label="Days a new key is valid" value={days} onChange={(e) => setDays(e.target.value)} error={!isWhole(days)}
        helperText={isWhole(days) ? "1 to 3650. Keys that exist keep their end." : "Enter a whole number."} inputProps={{ inputMode: "numeric" }} />
      <ReasonField value={reason} onChange={setReason} />
    </FormDialog>
  );
}

/** For a suspected leak. Asks twice: the reason, then a second confirmation. */
function RevokeAllDialog({ onClose, onDone }: {
  readonly onClose: () => void;
  readonly onDone: (next: ApiAccountsView & { readonly revoked_keys: number }) => void;
}) {
  const [reason, setReason] = useState("");
  const [confirming, setConfirming] = useState(false);
  if (!confirming) {
    return (
      <FormDialog title="Revoke all keys" action="Continue" destructive ready={reason.trim() !== ""} onClose={onClose}
        submit={async () => setConfirming(true)}>
        <Typography variant="body2">Use this when a key may have leaked.</Typography>
        <ReasonField value={reason} onChange={setReason} />
      </FormDialog>
    );
  }
  return (
    <FormDialog key="confirm" title="Really revoke all keys?" action="Yes, revoke all keys" destructive ready onClose={onClose}
      submit={() => revokeAllApiKeys(reason).then(onDone)}>
      <Typography variant="body2">
        Every key of every account ends for good and API access is turned off. This cannot be undone: each system needs a new key.
      </Typography>
    </FormDialog>
  );
}

/** The one time a key is on the screen. A click outside does not close it, so it is not lost by accident. */
function KeyDialog({ shown, onClose }: { readonly shown: ShownKey; readonly onClose: () => void }) {
  const [copied, setCopied] = useState<"yes" | "failed" | null>(null);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(shown.key);
      setCopied("yes");
    } catch {
      setCopied("failed");
    }
  };
  return (
    <Dialog open onClose={(_event, why) => { if (why !== "backdropClick") onClose(); }} maxWidth="sm" fullWidth>
      <DialogTitle>Key for {shown.account}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ pt: 1 }}>
          <Alert severity="warning">{ONCE_SENTENCE}</Alert>
          <Typography data-testid="api-key-value" sx={{ fontFamily: "monospace", wordBreak: "break-all", userSelect: "all" }}>{shown.key}</Typography>
          {copied === "yes" && <Typography role="status" variant="body2">Copied.</Typography>}
          {copied === "failed" && <Typography role="alert" variant="body2">Copying failed. Select the key and copy it by hand.</Typography>}
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={copy}>Copy</Button>
        <Button variant="contained" onClick={onClose}>Close</Button>
      </DialogActions>
    </Dialog>
  );
}
