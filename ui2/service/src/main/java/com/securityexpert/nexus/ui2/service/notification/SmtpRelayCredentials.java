package com.securityexpert.nexus.ui2.service.notification;

import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;

/**
 * The SMTP relay's login, as a credential-store reference (SCRIPT_EXECUTION_CONTRACT section 3.5). The settings carry
 * only the reference id; {@link #resolve} decrypts the secret at send time through the credential store's own cipher
 * (the same path Script Execution and the directory login use), and {@link #problemWith} answers a save-time question
 * without ever returning a secret.
 */
public interface SmtpRelayCredentials {

    /** A login for one send. {@link #close()} zeroes the password; {@link #toString()} never prints it. */
    final class Login implements AutoCloseable {
        private final String username;
        private final char[] password;

        public Login(String username, char[] password) {
            this.username = Objects.requireNonNull(username, "username");
            this.password = Objects.requireNonNull(password, "password");
        }

        public String username() {
            return username;
        }

        /** The live array, not a copy: the caller must not keep it past {@link #close()}. */
        public char[] password() {
            return password;
        }

        @Override
        public void close() {
            Arrays.fill(password, '\0');
        }

        @Override
        public String toString() {
            return "Login[username=" + username + ", password=[REDACTED]]";
        }
    }

    /**
     * The reason a reference cannot be used as a relay login, or empty when it can: unknown reference, a kind without
     * a user name and password, or no stored user name.
     */
    Optional<String> problemWith(String referenceId);

    /** The login for a reference, decrypted for this send only. Empty when the reference cannot be resolved. */
    Optional<Login> resolve(String referenceId);
}
