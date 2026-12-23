package com.securityexpert.nexus.ui2.accesspath;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The validated input of a saved access query. Only the {@code any} service is accepted: the value Tufin takes for a protocol
 * and port is not established in its official documentation, and nothing else is sent to it.
 */
public record AccessPathInput(String name, List<String> sources, List<String> destinations, String service) {

    public static final int MAX_NAME = 80;
    public static final int MAX_SOURCES = 50;
    public static final int MAX_DESTINATIONS = 20;
    public static final int MAX_PAIRS = 200;
    public static final String ANY = "any";

    private static final String OCTET = "(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])";
    private static final Pattern IPV4 = Pattern.compile("(?:" + OCTET + "\\.){3}" + OCTET);

    public AccessPathInput {
        sources = List.copyOf(sources);
        destinations = List.copyOf(destinations);
    }

    public static final class Invalid extends RuntimeException {
        private static final long serialVersionUID = 1L;
        private final String code;

        Invalid(String code, String message) {
            super(message);
            this.code = code;
        }

        public String code() {
            return code;
        }
    }

    public static boolean isIpv4(String value) {
        return value != null && IPV4.matcher(value).matches();
    }

    /** A repeated address is asked once. Messages name the rule broken, never the value typed. */
    public static AccessPathInput of(String name, List<String> sources, List<String> destinations, String service) {
        String title = name == null ? "" : name.strip();
        if (title.isEmpty() || title.length() > MAX_NAME) {
            throw new Invalid("NAME_INVALID", "A name of 1 to " + MAX_NAME + " characters is needed.");
        }
        List<String> from = addresses("SOURCES_INVALID", "source", sources, MAX_SOURCES);
        List<String> to = addresses("DESTINATIONS_INVALID", "destination", destinations, MAX_DESTINATIONS);
        if (from.size() * to.size() > MAX_PAIRS) {
            throw new Invalid("TOO_MANY_PAIRS", "At most " + MAX_PAIRS + " source-destination pairs; this query has "
                    + from.size() * to.size() + ".");
        }
        String wanted = service == null || service.isBlank() ? ANY : service.strip();
        if (!ANY.equalsIgnoreCase(wanted)) {
            throw new Invalid("SERVICE_NOT_SUPPORTED", "Only the service \"any\" is supported while Tufin answers.");
        }
        return new AccessPathInput(title, from, to, ANY);
    }

    private static List<String> addresses(String code, String kind, List<String> values, int max) {
        Set<String> out = new LinkedHashSet<>();
        for (String value : values == null ? List.<String>of() : values) {
            String address = value == null ? "" : value.strip();
            if (!isIpv4(address)) {
                throw new Invalid(code, "Every " + kind + " must be one IPv4 address.");
            }
            out.add(address);
        }
        if (out.isEmpty() || out.size() > max) {
            throw new Invalid(code, "1 to " + max + " " + kind + " addresses are needed.");
        }
        return new ArrayList<>(out);
    }
}
