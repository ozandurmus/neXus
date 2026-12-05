package com.securityexpert.nexus.ui2.jobs;

import com.securityexpert.nexus.ui2.capability.CheckPointCommand;

/**
 * The spelling an immutable, already-applied migration carries for a Check Point command that
 * docs/design/CP_REMOTE_SHELL_NORMALIZATION_CONTRACT_2026_11_11.md (FROZEN 2026-12-05) has since moved to
 * {@link CheckPointCommand#PREFIX}. Tests that pin the fixture to the migration that first seeded a row compare through this,
 * so the original migration stays untouched and the later one (V306) is the single place the rewrite happens.
 */
public final class LegacyCpShellText {

    /** The phase 1 prefix (V206, V230, V238, V239) before the optional vsenv definition was added. */
    public static final String PHASE_1_PREFIX = "unset BASH_ENV ENV; . /etc/profile.d/CP.sh >/dev/null 2>&1; unset BASH_ENV ENV; ";

    private LegacyCpShellText() {
    }

    /** {@code bash -lc '<command>'}, the form every login-shell row was seeded with. */
    public static String loginShell(String key) {
        return key.startsWith(CheckPointCommand.PREFIX) ? "bash -lc '" + key.substring(CheckPointCommand.PREFIX.length()) + "'" : key;
    }

    /** The phase 1 spelling of a support bundle or MDS export row. */
    public static String phase1(String key) {
        return key.startsWith(CheckPointCommand.PREFIX) ? PHASE_1_PREFIX + key.substring(CheckPointCommand.PREFIX.length()) : key;
    }
}
