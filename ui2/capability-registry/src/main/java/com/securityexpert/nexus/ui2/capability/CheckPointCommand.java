package com.securityexpert.nexus.ui2.capability;

/**
 * The one place a Check Point remote command gets its environment
 * (docs/design/CP_REMOTE_SHELL_NORMALIZATION_CONTRACT_2026_11_11.md, FROZEN -- PO APPROVED 2026-12-05).
 *
 * <p>neXus never starts a login shell on a Check Point device. A command that needs the Check Point environment is sent
 * as it is, preceded by {@link #PREFIX}, in the one shell sshd already starts for the account: {@code BASH_ENV} and
 * {@code ENV} are cleared, the Check Point profile (and, where present, the {@code vsenv} definition) is sourced
 * explicitly with its output discarded, and both variables are cleared again. A login shell reads the vendor
 * {@code /root/.bash_profile}, which exports {@code BASH_ENV=$HOME/.bashrc} (MDS, 2026-11-11; R82 Jumbo Take 132
 * gateways, 2026-12-05); every non-interactive bash a command then starts re-sources the Check Point profile -- the
 * fork storm of INCIDENT_2026_11_11_MDS_FORK_STORM.md.</p>
 *
 * <p>Every Check Point command builder, gate row literal and gate-key comparison uses this class; no other code may
 * build login-shell text for Check Point (a test scans every production source for it).</p>
 */
public final class CheckPointCommand {

    /** The fixed prefix; contains no placeholder and no {@code %}. */
    public static final String PREFIX = "unset BASH_ENV ENV; . /etc/profile.d/CP.sh >/dev/null 2>&1; "
            + "[ -r /etc/profile.d/vsenv.sh ] && . /etc/profile.d/vsenv.sh >/dev/null 2>&1; unset BASH_ENV ENV; ";

    private CheckPointCommand() {
    }

    /** {@link #PREFIX} followed by the command, unchanged (no quoting, nothing nested). Idempotent. */
    public static String withEnvironment(String command) {
        if (command == null || command.isEmpty()) {
            throw new IllegalArgumentException("a Check Point command must not be empty");
        }
        return command.startsWith(PREFIX) ? command : PREFIX + command;
    }

    /** {@code PREFIX vsenv <vsid> && <command>}; {@code vsid} is a validated digit string or the {@code <VSID>} gate placeholder. */
    public static String withVsenv(String vsid, String command) {
        return withEnvironment("vsenv " + vsid + " && " + command);
    }

    /** True when the text already carries the fixed prefix. */
    public static boolean isNormalized(String command) {
        return command != null && command.startsWith(PREFIX);
    }
}
