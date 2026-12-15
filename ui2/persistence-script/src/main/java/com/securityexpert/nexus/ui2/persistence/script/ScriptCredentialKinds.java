package com.securityexpert.nexus.ui2.persistence.script;

import java.util.List;

/**
 * The closed words of the credential-in-script scan (PO 2026-12-15, Mythos M-01), stored as the pattern class of a
 * {@link ScriptSecretFinding} on {@code script_version.secret_findings} (line number and word, never the matched value).
 * The patterns that produce them live in the service ({@code ScriptCredentialPatterns}); the words and the warning
 * sentence live here so the notifier and the service name them the same way without depending on each other.
 */
public final class ScriptCredentialKinds {

    public static final String ASSIGNMENT = "CREDENTIAL_ASSIGNMENT";
    public static final String FLAG = "CREDENTIAL_FLAG";
    public static final String SSHPASS = "SSHPASS_PASSWORD";
    public static final String URL_USERINFO = "URL_USERINFO";

    /** The closed list, in reporting order. */
    public static final List<String> ALL = List.of(ASSIGNMENT, FLAG, SSHPASS, URL_USERINFO);

    /** The sentence the editor, the script's warning list and the notice line carry (PO wording 2026-12-15). */
    public static final String WARNING = "This script contains a user name or password in clear text; "
            + "a script credential store is planned.";

    private ScriptCredentialKinds() {
    }
}
