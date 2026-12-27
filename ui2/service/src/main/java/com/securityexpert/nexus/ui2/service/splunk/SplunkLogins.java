package com.securityexpert.nexus.ui2.service.splunk;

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
 * The Splunk token in the credential store: an API password credential the settings card creates and links itself. Only a
 * credential under the card's own name is ever rewritten or removed.
 */
public final class SplunkLogins {

    static final String NAME = "Splunk (rule log query)";

    /** {@code setAt}: when the token was last set. */
    public record Login(Instant setAt) {
    }

    interface Use<T> {
        /** The token is zeroed when this returns. */
        T apply(char[] token) throws InterruptedException;
    }

    private final CredentialStorePort store;
    private final CredentialRepository records;
    private final CredentialStoreCipher cipher;

    public SplunkLogins(CredentialStorePort store, CredentialRepository records, CredentialStoreCipher cipher) {
        this.store = store;
        this.records = records;
        this.cipher = cipher;
    }

    Optional<Login> find(String referenceId) {
        return view(referenceId).map(v -> new Login(v.secretSetAt()));
    }

    /**
     * Stores the token and returns the reference to link. {@code userName} only labels a new credential; the label shown on
     * the card is the settings row's. The token is zeroed.
     */
    String save(String actor, String currentReferenceId, String userName, char[] token) {
        Optional<CredentialView> own = view(currentReferenceId).filter(v -> NAME.equals(v.displayName()));
        if (own.isPresent()) {
            store.replaceSecret(actor, own.get().credentialId(), token, Optional.empty());
            return currentReferenceId;
        }
        return store.create(actor, NAME, CredentialKind.API_PASSWORD, userName, false, false, token, Optional.empty())
                .credentialReferenceId();
    }

    <T> T use(String referenceId, Use<T> use) throws InterruptedException {
        CredentialView view = view(referenceId).orElseThrow(() -> new IllegalStateException("SPLUNK_TOKEN_UNAVAILABLE"));
        CredentialRecord record = records.findById(view.credentialId())
                .filter(r -> r.kind() == CredentialKind.API_PASSWORD)
                .orElseThrow(() -> new IllegalStateException("SPLUNK_TOKEN_UNAVAILABLE"));
        char[] token = cipher.decrypt(record.encryptedSecret()).toCharArray();
        try {
            return use.apply(token);
        } finally {
            Arrays.fill(token, '\0');
        }
    }

    private Optional<CredentialView> view(String referenceId) {
        return referenceId == null ? Optional.empty()
                : store.list().stream().filter(v -> referenceId.equals(v.credentialReferenceId())).findFirst();
    }
}
