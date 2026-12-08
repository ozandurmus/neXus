package com.securityexpert.nexus.ui2.worker.backup;

import java.util.Locale;
import java.util.Optional;

/**
 * The {@code df -P /var/log} free-space parser and the CLI-error marker test it relies on. They sit in worker-core because
 * the backup executors and the support-bundle executor both read a Gaia free-space answer (module independence phase 2,
 * step 3: a worker module no longer calls another worker module).
 */
public final class DfFreeSpace {

    private static final String[] CLI_ERROR_MARKERS = {"invalid command", "unknown command", "command not found",
            "syntax error", "not a valid command", "permission denied", "not authorized", "clinfr", "clicmd"};

    private DfFreeSpace() {
    }

    public static boolean looksLikeCliError(String output) {
        if (output == null) {
            return false;
        }
        String lower = output.toLowerCase(Locale.ROOT);
        for (String marker : CLI_ERROR_MARKERS) {
            if (lower.contains(marker)) {
                return true;
            }
        }
        return false;
    }

    /** {@code df -P /var/log}: POSIX format, one data line, "Available" is the 4th column in 1K blocks. */
    public static Optional<Long> parseDfAvailableBytes(String dfOutput) {
        if (dfOutput == null || dfOutput.isBlank() || looksLikeCliError(dfOutput)) {
            return Optional.empty();
        }
        for (String line : dfOutput.split("\\R")) {
            String[] tokens = line.trim().split("\\s+");
            if (tokens.length >= 6 && tokens[1].matches("\\d+") && tokens[3].matches("\\d+")) {
                try {
                    return Optional.of(Long.parseLong(tokens[3]) * 1024L);
                } catch (NumberFormatException notANumber) {
                    return Optional.empty();
                }
            }
        }
        return Optional.empty();
    }
}
