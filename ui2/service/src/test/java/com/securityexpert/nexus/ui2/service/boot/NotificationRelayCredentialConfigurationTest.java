package com.securityexpert.nexus.ui2.service.boot;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.credential.CredentialRecord;
import com.securityexpert.nexus.ui2.persistence.credential.CredentialRepository;
import com.securityexpert.nexus.ui2.persistence.device.CredentialReferenceRecord;
import com.securityexpert.nexus.ui2.persistence.device.CredentialReferenceRepository;
import com.securityexpert.nexus.ui2.platform.CredentialStoreCipher;
import com.securityexpert.nexus.ui2.platform.CredentialStorePort;
import com.securityexpert.nexus.ui2.platform.CredentialStorePort.CredentialKind;
import com.securityexpert.nexus.ui2.platform.CredentialStorePort.CredentialView;
import com.securityexpert.nexus.ui2.service.notification.SmtpRelayCredentials;
import com.securityexpert.nexus.ui2.service.script.ScriptCredentialSource;

/** The relay credential's credential-store wiring: what a save may reference, and the send-time decryption. */
class NotificationRelayCredentialConfigurationTest {

    private static final Instant NOW = Instant.parse("2026-11-30T00:00:00Z");

    private static CredentialView view(String refId, CredentialKind kind, String username) {
        return new CredentialView("row-" + refId, refId, "Display " + refId, kind, username, false, false, NOW, NOW);
    }

    private static CredentialStorePort store(CredentialView... views) {
        CredentialStorePort port = mock(CredentialStorePort.class);
        when(port.list()).thenReturn(List.of(views));
        return port;
    }

    private static ScriptCredentialSource source(String secret) {
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        CredentialStoreCipher cipher = CredentialStoreCipher.fromBase64Key(Base64.getEncoder().encodeToString(key));
        CredentialReferenceRepository references = new CredentialReferenceRepository() {
            @Override public boolean exists(String id) { return "ref-mail".equals(id); }
            @Override public Optional<CredentialReferenceRecord> find(String id) {
                return "ref-mail".equals(id)
                        ? Optional.of(new CredentialReferenceRecord("ref-mail", "api_password", "row-1", NOW)) : Optional.empty();
            }
        };
        CredentialRepository credentials = mock(CredentialRepository.class);
        when(credentials.findById("row-1")).thenReturn(Optional.of(new CredentialRecord("row-1", "Mail relay login",
                CredentialKind.API_PASSWORD, "relay-user", cipher.encrypt(secret), null, "key-1", false, false, "actor", NOW, NOW)));
        return ScriptCredentialSource.fromStore(references, credentials, cipher);
    }

    @Test
    void aSaveMayReferenceOnlyAnExistingUserNameAndPasswordCredential() {
        SmtpRelayCredentials credentials = new NotificationRelayCredentialConfiguration.StoreBacked(
                store(view("ref-mail", CredentialKind.API_PASSWORD, "relay-user"),
                        view("ref-ssh", CredentialKind.SSH_PASSWORD, "ops"),
                        view("ref-key", CredentialKind.SSH_PRIVATE_KEY, "ops"),
                        view("ref-snmp", CredentialKind.SNMP_V3, "snmp"),
                        view("ref-nouser", CredentialKind.API_PASSWORD, " ")),
                source("unused"));
        assertEquals(Optional.empty(), credentials.problemWith("ref-mail"));
        assertEquals(Optional.empty(), credentials.problemWith(" ref-ssh "));
        assertEquals(Optional.of("does not exist in the credential store"), credentials.problemWith("ref-missing"));
        assertEquals(Optional.of("must be a user name and password credential, not ssh_private_key"), credentials.problemWith("ref-key"));
        assertTrue(credentials.problemWith("ref-snmp").orElseThrow().startsWith("must be a user name and password"));
        assertEquals(Optional.of("has no stored user name"), credentials.problemWith("ref-nouser"));
        assertEquals(Optional.of("reference is empty"), credentials.problemWith(" "));
    }

    @Test
    void withoutACredentialStoreNothingCanBeReferencedOrResolved() {
        SmtpRelayCredentials credentials = new NotificationRelayCredentialConfiguration.StoreBacked(null, source("unused"));
        assertTrue(credentials.problemWith("ref-mail").orElseThrow().contains("not available"));
        assertTrue(credentials.resolve("ref-mail").isEmpty());
    }

    @Test
    void resolveDecryptsThroughTheStoreCipherAndNeverPrintsTheSecret() {
        String secret = "pw-" + UUID.randomUUID();
        SmtpRelayCredentials credentials = new NotificationRelayCredentialConfiguration.StoreBacked(
                store(view("ref-mail", CredentialKind.API_PASSWORD, "relay-user")), source(secret));
        try (SmtpRelayCredentials.Login login = credentials.resolve("ref-mail").orElseThrow()) {
            assertEquals("relay-user", login.username());
            assertEquals(secret, new String(login.password()));
            assertFalse(login.toString().contains(secret));
        }
        // A reference the save check would refuse is never resolved either.
        assertTrue(credentials.resolve("ref-other").isEmpty());
    }
}
