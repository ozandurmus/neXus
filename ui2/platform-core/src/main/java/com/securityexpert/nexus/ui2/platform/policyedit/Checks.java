package com.securityexpert.nexus.ui2.platform.policyedit;

import java.util.regex.Pattern;

/** The patterns of the order form. Identifiers are opaque: they are checked, never normalised. */
final class Checks {

    static final Pattern ID = Pattern.compile("[A-Za-z0-9._:-]{1,128}");
    static final Pattern DIGEST = Pattern.compile("[A-Za-z0-9+/=._:-]{1,128}");
    static final Pattern REQUEST_NUMBER = Pattern.compile("[A-Za-z0-9_/.:-]{1,40}");
    /** One word of a comment: the label key of an order and the label text from the settings. */
    static final Pattern LABEL = Pattern.compile("[\\p{L}\\p{N}_/.:-]{1,40}");
    private static final Pattern OCTET = Pattern.compile("0|[1-9][0-9]{0,2}");

    private Checks() {
    }

    static <T> T present(T value, String field) {
        if (value == null) {
            throw new EditRefusedException(EditRefusal.MISSING_VALUE, field);
        }
        return value;
    }

    static String matching(String value, Pattern pattern, EditRefusal reason, String field) {
        present(value, field);
        if (!pattern.matcher(value).matches()) {
            throw new EditRefusedException(reason, field);
        }
        return value;
    }

    static <E extends Enum<E>> E word(Class<E> words, String word) {
        for (E candidate : words.getEnumConstants()) {
            if (candidate.name().equals(word)) {
                return candidate;
            }
        }
        throw new EditRefusedException(EditRefusal.UNKNOWN_WORD, words.getSimpleName());
    }

    /** A literal dotted IPv4 address without leading zeroes, as an unsigned 32 bit number. */
    static long ipv4(String address, String field) {
        present(address, field);
        String[] parts = address.split("\\.", -1);
        if (parts.length != 4) {
            throw new EditRefusedException(EditRefusal.BAD_ADDRESS, field);
        }
        long number = 0;
        for (String part : parts) {
            if (!OCTET.matcher(part).matches() || Integer.parseInt(part) > 255) {
                throw new EditRefusedException(EditRefusal.BAD_ADDRESS, field);
            }
            number = number << 8 | Integer.parseInt(part);
        }
        return number;
    }
}
