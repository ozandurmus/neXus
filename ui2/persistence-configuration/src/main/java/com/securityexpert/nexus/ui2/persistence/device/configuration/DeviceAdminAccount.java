package com.securityexpert.nexus.ui2.persistence.device.configuration;

import java.util.Locale;
import java.util.Set;

/**
 * One administrator account as a stored configuration states it (Administrator accounts report ADM-01, PO 2026-11-30).
 * Safe fields only (AGENTS.md raw-evidence law): a name, the role or profile the vendor names, how the account
 * authenticates, three closed three-valued flags and a short closed-vocabulary detail. Never a password, a hash, a key,
 * a token or a real name. A flag a configuration does not state is {@link #UNKNOWN}, never guessed.
 *
 * @param accountName the account's name as the configuration writes it (opaque; never normalised)
 * @param role        the vendor's role, access profile or privilege level token, or {@link #UNKNOWN}
 * @param authSource  one of {@link #AUTH_SOURCES}
 * @param twoFactor   {@link #YES}, {@link #NO} or {@link #UNKNOWN}: whether the configuration states a second factor
 * @param publicKey   whether a public key is configured for the account (the key itself is never read)
 * @param passwordSet whether a password hash is configured for the account (the hash itself is never read)
 * @param detail      {@code key=value; ...} from a closed key set (uid, shell, trusthosts, vdoms, ...); never a secret
 */
public record DeviceAdminAccount(String accountName, String role, String authSource, String twoFactor, String publicKey,
        String passwordSet, String detail) {

    public static final String YES = "YES";
    public static final String NO = "NO";
    public static final String UNKNOWN = "UNKNOWN";

    public static final String AUTH_LOCAL = "LOCAL";
    public static final String AUTH_REMOTE = "REMOTE";
    public static final String AUTH_RADIUS = "RADIUS";
    public static final String AUTH_TACACS_PLUS = "TACACS_PLUS";
    public static final String AUTH_LDAP = "LDAP";
    public static final String AUTH_SAML = "SAML";

    /** {@code REMOTE} states that a remote server authenticates the account while the protocol is not resolved. */
    public static final Set<String> AUTH_SOURCES =
            Set.of(AUTH_LOCAL, AUTH_REMOTE, AUTH_RADIUS, AUTH_TACACS_PLUS, AUTH_LDAP, AUTH_SAML, UNKNOWN);
    public static final Set<String> FLAGS = Set.of(YES, NO, UNKNOWN);

    public static final int MAX_NAME = 128;
    public static final int MAX_ROLE = 128;
    public static final int MAX_DETAIL = 300;

    public DeviceAdminAccount {
        accountName = clean(accountName, MAX_NAME);
        if (accountName.isEmpty()) {
            throw new IllegalArgumentException("an administrator account needs a name");
        }
        role = cleanOrUnknown(role, MAX_ROLE);
        authSource = authSource == null ? UNKNOWN : authSource.strip().toUpperCase(Locale.ROOT);
        if (!AUTH_SOURCES.contains(authSource)) {
            throw new IllegalArgumentException("unknown auth source");
        }
        twoFactor = flag(twoFactor);
        publicKey = flag(publicKey);
        passwordSet = flag(passwordSet);
        detail = detail == null ? "" : clean(detail, MAX_DETAIL);
    }

    private static String flag(String value) {
        String v = value == null ? UNKNOWN : value.strip().toUpperCase(Locale.ROOT);
        if (!FLAGS.contains(v)) {
            throw new IllegalArgumentException("a flag is YES, NO or UNKNOWN");
        }
        return v;
    }

    private static String cleanOrUnknown(String value, int max) {
        String v = value == null ? "" : clean(value, max);
        return v.isEmpty() ? UNKNOWN : v;
    }

    /** Control characters (a newline in a name would break a CSV row and a log line) become spaces; bounded in length. */
    private static String clean(String value, int max) {
        if (value == null) return "";
        String v = value.replaceAll("[\\p{Cntrl}]", " ").strip();
        return v.length() > max ? v.substring(0, max) : v;
    }

    /** True when a remote server is named as the authenticator; a local or an unknown source is not remote. */
    public boolean remote() {
        return !AUTH_LOCAL.equals(authSource) && !UNKNOWN.equals(authSource);
    }
}
