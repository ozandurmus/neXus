package com.securityexpert.nexus.ui2.architecture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.capability.CheckPointCommand;

/**
 * Permanent guard of docs/design/CP_REMOTE_SHELL_NORMALIZATION_CONTRACT_2026_11_11.md (FROZEN -- PO APPROVED 2026-12-05):
 * neXus never starts a login shell on a Check Point device. A login shell reads the vendor {@code /root/.bash_profile},
 * which exports {@code BASH_ENV=$HOME/.bashrc} (MDS 2026-11-11; R82 Jumbo Hotfix Take 132 gateways 2026-12-05); every
 * non-interactive bash a command starts then re-sources the Check Point profile -- the 2026-11-11 fork storm
 * (INCIDENT_2026_11_11_MDS_FORK_STORM.md). Every Check Point command is built through
 * {@link CheckPointCommand}; no production source may spell a login-shell wrapper, in code or in a comment.
 */
class CpNoLoginShellFenceTest {

    /** Built by concatenation so this file never spells the forbidden text itself. */
    private static final String BASH_LC = "bash -" + "lc";
    private static final Pattern LOGIN_FLAGS = Pattern.compile("\\bbash\\s+(-[a-zA-Z]*l[a-zA-Z]*\\b|--" + "login\\b)");

    private static final String RULE = "CP_REMOTE_SHELL_NORMALIZATION_CONTRACT_2026_11_11.md (FROZEN, PO 2026-12-05): a "
            + "login shell on a Check Point device exports BASH_ENV from the vendor profile (2026-11-11 MDS fork storm, "
            + "2026-12-05 R82 Take 132 gateways); build the command with CheckPointCommand instead";

    @Test
    void noProductionSourceSpellsALoginShell() throws IOException {
        List<String> violations = scan(ui2Root());
        assertTrue(violations.isEmpty(), RULE + "\n" + String.join("\n", violations));
    }

    @Test
    void theScannerFindsALoginShellWrapperAndIgnoresTheNormalizedForm() {
        assertFalse(violations("x = \"" + BASH_LC + " 'cplic print'\";").isEmpty());
        assertFalse(violations("// " + BASH_LC).isEmpty());
        assertFalse(violations("bash -l -c 'x'").isEmpty());
        assertFalse(violations("bash --" + "login").isEmpty());
        assertTrue(violations("setsid nohup bash --noprofile --norc -c \"x\"").isEmpty());
        assertTrue(violations("\"" + CheckPointCommand.PREFIX + "cplic print\"").isEmpty());
    }

    @Test
    void theSharedPrefixClearsBashEnvAroundTheExplicitProfile() {
        String prefix = CheckPointCommand.PREFIX;
        assertTrue(prefix.startsWith("unset BASH_ENV ENV; . /etc/profile.d/CP.sh >/dev/null 2>&1; "), prefix);
        assertTrue(prefix.endsWith("unset BASH_ENV ENV; "), prefix);
        assertTrue(prefix.contains("[ -r /etc/profile.d/vsenv.sh ] && . /etc/profile.d/vsenv.sh >/dev/null 2>&1; "), prefix);
        assertFalse(prefix.contains("%") || prefix.contains("<"), "the prefix carries no placeholder");
        assertEquals(prefix + "vsenv 0 && fw stat", CheckPointCommand.withVsenv("0", "fw stat"));
        assertEquals(prefix + "cphaprob stat", CheckPointCommand.withEnvironment(CheckPointCommand.withEnvironment("cphaprob stat")));
    }

    private static List<String> violations(String text) {
        List<String> found = new ArrayList<>();
        if (text.contains(BASH_LC) || LOGIN_FLAGS.matcher(text).find()) {
            found.add(text);
        }
        return found;
    }

    private static List<String> scan(Path ui2) throws IOException {
        List<String> violations = new ArrayList<>();
        try (Stream<Path> modules = Files.list(ui2)) {
            for (Path module : modules.sorted().toList()) {
                Path main = module.resolve("src/main/java");
                if (!Files.isDirectory(main)) {
                    continue;
                }
                try (Stream<Path> files = Files.walk(main)) {
                    for (Path file : files.filter(p -> p.toString().endsWith(".java")).toList()) {
                        String text = Files.readString(file);
                        if (!violations(text).isEmpty()) {
                            violations.add(ui2.relativize(file) + " spells a login-shell wrapper");
                        }
                    }
                }
            }
        }
        return violations;
    }

    private static Path ui2Root() {
        return Paths.get(System.getProperty("user.dir")).getParent();
    }
}
