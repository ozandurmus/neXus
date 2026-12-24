package com.securityexpert.nexus.ui2.service.accesspath;

import java.time.Instant;
import java.util.Arrays;
import java.util.Optional;

import com.securityexpert.nexus.ui2.persistence.credential.CredentialRecord;
import com.securityexpert.nexus.ui2.persistence.credential.CredentialRepository;
import com.securityexpert.nexus.ui2.platform.CredentialStoreCipher;
import com.securityexpert.nexus.ui2.platform.CredentialStorePort;
import com.securityexpert.nexus.ui2.platform.CredentialStorePort.CredentialKind;
import com.securityexpert.nexus.ui2.platform.CredentialStorePort.CredentialView;

/**
 * The Tufin login in the credential store: an API password credential the settings card creates and links itself. Only a
 * credential under the card's own name is ever rewritten or removed; one linked from elsewhere is left as it is.
 */
public final class TufinLogins {

    static final String NAME = "Tufin SecureTrack (access path)";

    /** {@code setAt}: when the password was last set. */
    public record Login(Instant setAt) {
    }

    interface Use<T> {
        /** The password is zeroed when this returns. */
        T apply(String username, char[] password) throws InterruptedException;
    }

    private final CredentialStorePort store;
    private final CredentialRepository records;
    private final CredentialStoreCipher cipher;

    public TufinLogins(CredentialStorePort store, CredentialRepository records, CredentialStoreCipher cipher) {
        this.store = store;
        this.records = records;
        this.cipher = cipher;
    }

    Optional<Login> find(String referenceId) {
        return view(referenceId).map(v -> new Login(v.secretSetAt()));
    }

    /**
     * Stores the password and returns the reference to link. A null {@code username} keeps the stored user name, which then
     * needs an existing login. The password is zeroed.
     */
    String save(String actor, String currentReferenceId, String username, char[] password) {
        Optional<CredentialView> current = view(currentReferenceId);
        String user = username;
        if (user == null) {
            CredentialView stored = current.orElseThrow();
            if (NAME.equals(stored.displayName())) {
                store.replaceSecret(actor, stored.credentialId(), password, Optional.empty());
                return currentReferenceId;
            }
            user = stored.username();
        }
        return store.create(actor, NAME, CredentialKind.API_PASSWORD, user, false, false, password, Optional.empty())
                .credentialReferenceId();
    }

    /** Removes a login this card created and no longer links; a credential still used elsewhere stays. */
    void release(String actor, String referenceId) {
        view(referenceId).filter(v -> NAME.equals(v.displayName()))
                .ifPresent(v -> store.delete(actor, v.credentialId()));
    }

    <T> T use(String referenceId, Use<T> use) throws InterruptedException {
        CredentialView view = view(referenceId).orElseThrow(() -> new IllegalStateException("TUFIN_LOGIN_UNAVAILABLE"));
        CredentialRecord record = records.findById(view.credentialId())
                .filter(r -> r.kind() == CredentialKind.API_PASSWORD || r.kind() == CredentialKind.SSH_PASSWORD)
                .orElseThrow(() -> new IllegalStateException("TUFIN_LOGIN_UNAVAILABLE"));
        char[] password = cipher.decrypt(record.encryptedSecret()).toCharArray();
        try {
            return use.apply(record.username(), password);
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    private Optional<CredentialView> view(String referenceId) {
        return referenceId == null ? Optional.empty()
                : store.list().stream().filter(v -> referenceId.equals(v.credentialReferenceId())).findFirst();
    }
}
