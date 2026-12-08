import { useState } from "react";
import Button from "@mui/material/Button";
import Dialog from "@mui/material/Dialog";
import DialogActions from "@mui/material/DialogActions";
import DialogContent from "@mui/material/DialogContent";
import DialogTitle from "@mui/material/DialogTitle";
import MenuItem from "@mui/material/MenuItem";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";
import {
  createCredential,
  replaceCredentialSecret,
  type ApiError,
  type CredentialView,
  type SnmpSettings,
} from "../auth/adminApi";

export function describeCredentialError(err: ApiError): string {
  const serverError = typeof err.body?.error === "string" ? (err.body.error as string) : undefined;
  // CS-4: shown plainly, exactly as the server states it -- never re-interpreted or softened.
  if (serverError === "CREDENTIAL_IN_USE") {
    return "This credential is in use by a device and cannot be deleted.";
  }
  if (serverError === "ACTION_REFUSED") {
    return "You do not have permission to create credentials.";
  }
  return serverError ?? `request failed (status ${err.status})`;
}

export function CreateCredentialDialog({ onClose, onCreated, onActionRefused, credential }: {
  readonly credential?: CredentialView;
  readonly onClose: () => void;
  readonly onCreated: (credential: CredentialView) => void;
  readonly onActionRefused?: () => void;
  /** Kept for callers; a credential is no longer tied to a vendor (PO, 2026-09-24). */
  readonly initialVendor?: string;
}) {
  const [displayName, setDisplayName] = useState(credential?.display_name ?? "");
  const [kind, setKind] = useState<CredentialView["kind"]>(credential?.kind ?? "ssh_password");
  const [username, setUsername] = useState(credential?.username ?? "");
  const [secret, setSecret] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [error, setError] = useState<string | null>(null);

  const [level, setLevel] = useState<SnmpSettings["securityLevel"]>(credential?.snmp?.securityLevel ?? "authPriv");
  const [authProtocol, setAuthProtocol] = useState(credential?.snmp?.authProtocol ?? "SHA-256");
  const [privProtocol, setPrivProtocol] = useState(credential?.snmp?.privProtocol ?? "AES-128");
  const v3 = kind === "snmp_v3";
  const community = kind === "snmp_v1_v2c";
  const needsAuth = v3 && level !== "noAuthNoPriv";
  const needsPrivacy = v3 && level === "authPriv";
  const snmp: SnmpSettings | undefined = v3 ? {
    securityLevel: level, authProtocol: needsAuth ? authProtocol : null, privProtocol: needsPrivacy ? privProtocol : null,
  } : undefined;
  const submit = () => {
    const primary = v3 && !needsAuth ? "" : secret;
    const secondary = needsPrivacy || kind === "ssh_private_key" ? passphrase : "";
    return credential
      ? replaceCredentialSecret(credential.credential_id, primary, secondary, snmp, v3 ? username : undefined)
      : createCredential(displayName, kind, community ? "" : username, false, false, primary, secondary, snmp);
  };

  return (
    <Dialog open onClose={onClose}>
      <DialogTitle>{credential ? "Edit SNMP credential" : "Add credential"}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ pt: 1, minWidth: 360 }}>
          <TextField label="Display name" disabled={!!credential} value={displayName} onChange={(e) => setDisplayName(e.target.value)} autoFocus />
          <TextField label="Kind" select disabled={!!credential} value={kind} onChange={(e) => { setKind(e.target.value as CredentialView["kind"]); setSecret(""); setPassphrase(""); }}>
            <MenuItem value="ssh_password">SSH password</MenuItem>
            <MenuItem value="ssh_private_key">SSH private key</MenuItem>
            <MenuItem value="api_password">API password</MenuItem>
            <MenuItem value="snmp_v1_v2c">SNMP v1/v2c</MenuItem>
            <MenuItem value="snmp_v3">SNMP v3</MenuItem>
          </TextField>
          {!community && <TextField label="Username" value={username} onChange={(e) => setUsername(e.target.value)} />}
          {community && <Typography color="warning.main">Community sent in clear text.</Typography>}
          {v3 && <>
            <TextField select label="Security level" value={level} onChange={(e) => {
              setLevel(e.target.value as SnmpSettings["securityLevel"]); setSecret(""); setPassphrase("");
            }}>
              {["noAuthNoPriv", "authNoPriv", "authPriv"].map((value) => <MenuItem key={value} value={value}>{value}</MenuItem>)}
            </TextField>
            {level !== "authPriv" && <Typography color="warning.main">No privacy, data exposed.</Typography>}
            {needsAuth && <TextField select label="Authentication protocol" value={authProtocol} onChange={(e) => setAuthProtocol(e.target.value)}>
              {["SHA-256", "SHA-384", "SHA-512", "SHA-224", "SHA1", "MD5"].map((value) => <MenuItem key={value} value={value}>{value}</MenuItem>)}
            </TextField>}
            {needsPrivacy && <TextField select label="Privacy protocol" value={privProtocol} onChange={(e) => setPrivProtocol(e.target.value)}>
              {["AES-128", "AES-192", "AES-256", "DES"].map((value) => <MenuItem key={value} value={value}>{value}</MenuItem>)}
            </TextField>}
            {((needsAuth && authProtocol === "MD5") || (needsPrivacy && privProtocol === "DES")) &&
              <Typography color="warning.main">MD5/DES are weak.</Typography>}
            {credential && <Typography variant="caption">Enter new secrets for the selected security level. Stored values are never displayed.</Typography>}
          </>}
          {(!v3 || needsAuth) &&
          <TextField
            label={community ? "Community" : v3 ? "Authentication secret" : kind === "ssh_private_key" ? "Private key (PEM)" : "Secret"}
            type={kind === "ssh_private_key" ? "text" : "password"}
            multiline={kind === "ssh_private_key"}
            minRows={kind === "ssh_private_key" ? 4 : undefined}
            value={secret}
            onChange={(e) => setSecret(e.target.value)}
          />}
          {(kind === "ssh_private_key" || needsPrivacy) && (
            <TextField
              label={v3 ? "Privacy secret" : "Passphrase (optional)"}
              type="password"
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
            />
          )}
          {error && <Typography color="error">{error}</Typography>}
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>Cancel</Button>
        <Button
          variant="contained"
          disabled={!displayName.trim() || (!community && !username.trim()) || ((!v3 || needsAuth) && !secret) || (needsPrivacy && !passphrase)}
          onClick={() =>
            submit()
              .then((created) => {
                onCreated(created);
                onClose();
              })
              .catch((err: ApiError) => {
                setError(describeCredentialError(err));
                if (err.body?.error === "ACTION_REFUSED") onActionRefused?.();
              })
          }
        >
          {credential ? "Save" : "Add"}
        </Button>
      </DialogActions>
    </Dialog>
  );
}
