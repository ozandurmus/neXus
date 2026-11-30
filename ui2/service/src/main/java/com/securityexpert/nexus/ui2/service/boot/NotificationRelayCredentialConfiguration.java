package com.securityexpert.nexus.ui2.service.boot;

import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import com.securityexpert.nexus.ui2.platform.CredentialStorePort;
import com.securityexpert.nexus.ui2.platform.CredentialStorePort.CredentialKind;
import com.securityexpert.nexus.ui2.platform.CredentialStorePort.CredentialView;
import com.securityexpert.nexus.ui2.service.notification.SmtpRelayCredentials;
import com.securityexpert.nexus.ui2.service.notification.SmtpRelaySender;
import com.securityexpert.nexus.ui2.service.script.ScriptCredentialSource;

/**
 * The SMTP relay credential (SCRIPT_EXECUTION_CONTRACT section 3.5): the settings hold a credential-store reference id,
 * this wires it to the credential store. The lookup and the decryption are {@link ScriptCredentialSource}'s (reference ->
 * backend pointer -> credential row, decrypted with the store cipher), not a second decrypt path; the reference list the
 * save check reads is the one the credential list route and the script editor show.
 */
@Configuration
public class NotificationRelayCredentialConfiguration {

    /** Kinds that carry a user name and a password: the only shapes AUTH PLAIN / AUTH LOGIN can use. */
    private static final Set<CredentialKind> LOGIN_KINDS = Set.of(CredentialKind.SSH_PASSWORD, CredentialKind.API_PASSWORD);

    @Bean
    public SmtpRelayCredentials smtpRelayCredentials(Optional<CredentialStorePort> credentialStore,
            ScriptCredentialSource scriptCredentialSource) {
        SmtpRelayCredentials credentials = new StoreBacked(credentialStore.orElse(null), scriptCredentialSource);
        SmtpRelaySender.useCredentials(credentials);
        return credentials;
    }

    /** Package-visible for tests. */
    static final class StoreBacked implements SmtpRelayCredentials {
        private final CredentialStorePort store;
        private final ScriptCredentialSource source;

        StoreBacked(CredentialStorePort store, ScriptCredentialSource source) {
            this.store = store;
            this.source = Objects.requireNonNull(source, "source");
        }

        @Override
        public Optional<String> problemWith(String referenceId) {
            if (store == null) {
                return Optional.of("cannot be checked: the credential store is not available");
            }
            if (referenceId == null || referenceId.isBlank()) {
                return Optional.of("reference is empty");
            }
            String wanted = referenceId.strip();
            Optional<CredentialView> found = store.list().stream()
                    .filter(view -> wanted.equals(view.credentialReferenceId())).findFirst();
            if (found.isEmpty()) {
                return Optional.of("does not exist in the credential store");
            }
            CredentialView view = found.get();
            if (!LOGIN_KINDS.contains(view.kind())) {
                return Optional.of("must be a user name and password credential, not " + view.kind().wireValue());
            }
            if (view.username() == null || view.username().isBlank()) {
                return Optional.of("has no stored user name");
            }
            return Optional.empty();
        }

        @Override
        public Optional<Login> resolve(String referenceId) {
            if (problemWith(referenceId).isPresent()) {
                return Optional.empty();
            }
            return source.resolve(referenceId.strip()).map(resolved -> new Login(resolved.username(),
                    resolved.secret().toCharArray()));
        }
    }
}
