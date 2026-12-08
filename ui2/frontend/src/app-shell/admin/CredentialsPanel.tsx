import { useState } from "react";
import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import Dialog from "@mui/material/Dialog";
import DialogActions from "@mui/material/DialogActions";
import DialogContent from "@mui/material/DialogContent";
import DialogTitle from "@mui/material/DialogTitle";
import MenuItem from "@mui/material/MenuItem";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import { EmptyPanel } from "../../ui-kit/ScreenLayout";
import { M3Button, StatusChip } from "../../ui-kit/M3Widgets";
import { RestrictedPanel, StatePanel, Ts, isRestricted } from "../../ui-kit/States";
import { useFetchOnMount } from "../../ui-kit/useFetchOnMount";
import { CreateCredentialDialog, describeCredentialError as describeError } from "../../shared-domain/CreateCredentialDialog";
export { CreateCredentialDialog };
import {
  deleteCredential,
  listCredentials,
  replaceCredentialSecret,
  type ApiError,
  type CredentialView,
} from "../../auth/adminApi";

const KIND_LABEL: Record<CredentialView["kind"], string> = {
  ssh_password: "SSH password",
  ssh_private_key: "SSH private key",
  api_password: "API password",
  snmp_v1_v2c: "SNMP v1/v2c",
  snmp_v3: "SNMP v3",
};

/**
 * 2026-09-14 PO decision record section 3 (CS-1..CS-5): the operator's own
 * view of the credential store. Lists exactly the fields the server returns
 * and nothing it forbids -- the secret field is write-only, and nothing on
 * this screen ever displays it back. Mirrors {@code LocalIdentitiesPanel}
 * exactly: this component never decides what to render based on a role
 * token (AG-J3, {@code NoRoleConditionalRenderingInFrontendTest}).
 */
export function CredentialsPanel() {
  const [createOpen, setCreateOpen] = useState(false);
  const [replaceSecretFor, setReplaceSecretFor] = useState<CredentialView | null>(null);
  const [deleteError, setDeleteError] = useState<Record<string, string>>({});

  const {
    data,
    error: fetchError,
    rawError,
    refresh,
  } = useFetchOnMount(
    () => listCredentials().then((result) => result.credentials ?? []),
    (err) => describeError(err as ApiError),
  );
  const credentials = data;
  const error = fetchError;

  if (error && credentials === null) {
    return isRestricted(rawError)
      ? <RestrictedPanel area="Credentials" role="Security Admin" />
      : <StatePanel variant="error" title="Credentials unavailable" body="The credential store could not be read." code={error}
          action={<M3Button emphasis="outlined" onClick={refresh}>Retry</M3Button>} />;
  }

  if (credentials === null) {
    return <StatePanel variant="empty" title="Credentials" body="Loading…" />;
  }

  const handleDelete = (credentialId: string) => {
    setDeleteError((prev) => ({ ...prev, [credentialId]: "" }));
    deleteCredential(credentialId)
      .then(refresh)
      .catch((err: ApiError) => setDeleteError((prev) => ({ ...prev, [credentialId]: describeError(err) })));
  };

  if (credentials.length === 0) {
    return (
      <EmptyPanel
        title="No credential stored"
        body="Credentials are stored outside the repository, encrypted at rest, and never written into a report or a support bundle."
      >
        <Box sx={{ display: "flex", justifyContent: "flex-end" }}>
          <M3Button emphasis="filled" onClick={() => setCreateOpen(true)}>
            Add credential
          </M3Button>
        </Box>
        {createOpen && <CreateCredentialDialog onClose={() => setCreateOpen(false)} onCreated={() => refresh()} />}
      </EmptyPanel>
    );
  }

  return (
    <Box sx={{ display: "flex", flexDirection: "column", gap: 2, minHeight: 0 }}>
      <Box sx={{ display: "flex", justifyContent: "flex-end" }}>
        <M3Button emphasis="filled" onClick={() => setCreateOpen(true)}>
          Add credential
        </M3Button>
      </Box>
      <Stack spacing={1.5}>
        {credentials.map((credential) => (
          <Box
            key={credential.credential_id}
            sx={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              border: "1px solid",
              borderColor: "divider",
              borderRadius: 2,
              p: 1.5,
              gap: 2,
            }}
          >
            <Box sx={{ minWidth: 0 }}>
              <Typography variant="body1">{credential.display_name}</Typography>
              <Typography variant="caption" color="text.secondary" component="div">
                {KIND_LABEL[credential.kind]} · {credential.username} · secret set <Ts at={credential.secret_set_at} />
                {credential.community && ` · community: ${credential.community}`}
                {credential.snmp && ` · ${credential.snmp.securityLevel} · auth secret: ${credential.auth_secret} · privacy secret: ${credential.priv_secret}`}
              </Typography>
              {deleteError[credential.credential_id] && (
                <Typography variant="caption" color="error" sx={{ display: "block" }}>
                  {deleteError[credential.credential_id]}
                </Typography>
              )}
            </Box>
            <Stack direction="row" spacing={1} alignItems="center">
              <Button size="small" onClick={() => setReplaceSecretFor(credential)}>
                {credential.kind.startsWith("snmp_") ? "Edit" : "Replace secret"}
              </Button>
              <Button size="small" color="error" onClick={() => handleDelete(credential.credential_id)}>
                Delete
              </Button>
            </Stack>
          </Box>
        ))}
      </Stack>
      {createOpen && <CreateCredentialDialog onClose={() => setCreateOpen(false)} onCreated={() => refresh()} />}
      {replaceSecretFor?.kind.startsWith("snmp_") ? (
        <CreateCredentialDialog credential={replaceSecretFor} onClose={() => setReplaceSecretFor(null)} onCreated={refresh} />
      ) : replaceSecretFor && (
        <ReplaceSecretDialog
          credentialId={replaceSecretFor.credential_id}
          kind={replaceSecretFor.kind}
          onClose={() => setReplaceSecretFor(null)}
          onDone={refresh}
        />
      )}
    </Box>
  );
}

function ReplaceSecretDialog({
  credentialId,
  kind,
  onClose,
  onDone,
}: {
  readonly credentialId: string;
  readonly kind: CredentialView["kind"];
  readonly onClose: () => void;
  readonly onDone: () => void;
}) {
  const [secret, setSecret] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [error, setError] = useState<string | null>(null);

  return (
    <Dialog open onClose={onClose}>
      <DialogTitle>Replace secret</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ pt: 1, minWidth: 320 }}>
          <TextField label="New secret" type="password" value={secret} onChange={(e) => setSecret(e.target.value)} autoFocus />
          {kind === "ssh_private_key" && (
            <TextField
              label="Passphrase (optional)"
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
          onClick={() =>
            replaceCredentialSecret(credentialId, secret, passphrase)
              .then(() => {
                onDone();
                onClose();
              })
              .catch((err: ApiError) => setError(describeError(err)))
          }
        >
          Replace secret
        </Button>
      </DialogActions>
    </Dialog>
  );
}
