package com.securityexpert.nexus.ui2.worker.configuration.core;

import java.util.Optional;
import java.util.regex.Pattern;

/**
 * The two line tests of a Gaia {@code show hostname} answer: a CLI message line ({@code CLINFR<digits> ...}) and a
 * hostname token. They sit in worker-core because both the configuration collector and the inventory hostname-read
 * measurement use them (module independence phase 2, step 3: a worker module no longer calls another worker module).
 */
public final class GaiaHostnameLines {

    private static final Pattern HOSTNAME_TOKEN = Pattern.compile("^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$");

    private static final Pattern CLINFR_LINE = Pattern.compile("^CLINFR[0-9]+(\\s.*)?$");

    private GaiaHostnameLines() {
    }

    /** True for a Gaia CLI message line ({@code CLINFR<digits> ...}, an error or warning), never a hostname. */
    public static boolean isCliMessageLine(String line) {
        return line != null && CLINFR_LINE.matcher(line.strip()).matches();
    }

    /** True when the whole stripped line is one hostname token. */
    public static boolean isHostnameToken(String line) {
        return line != null && HOSTNAME_TOKEN.matcher(line.strip()).matches();
    }

    /** True when the already stripped text is one hostname token (no further stripping). */
    public static boolean matchesHostnameToken(String stripped) {
        return HOSTNAME_TOKEN.matcher(stripped).matches();
    }

    /**
     * {@code show hostname}: one token on one line; anything else (a CLI error, a prompt) is no hostname. Known Gaia CLI
     * message lines ({@code CLINFR<digits> ...}) are skipped wherever they stand, so a warning printed before or after the
     * name does not hide it; the first remaining non-empty line must still be exactly one token (never an arbitrary token
     * picked from a longer line).
     */
    public static Optional<String> parseHostname(String output) {
        if (output == null) {
            return Optional.empty();
        }
        for (String line : output.split("\\R")) {
            String t = line.strip();
            if (t.isEmpty() || isCliMessageLine(t)) {
                continue;
            }
            return matchesHostnameToken(t) ? Optional.of(t) : Optional.empty();
        }
        return Optional.empty();
    }
}
