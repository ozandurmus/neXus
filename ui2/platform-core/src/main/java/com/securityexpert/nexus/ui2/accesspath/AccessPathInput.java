package com.securityexpert.nexus.ui2.accesspath;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * The validated input of a saved access query: either lists of sources and destinations with one service, or lines that each
 * name one access. A service is {@code any}, {@code tcp:<port>} or {@code udp:<port>}
 * (PO_DECISION_RECORD_2026_12_23_TUFIN_DIRECT_QUERY.md). {@code accesses} is empty for a list query.
 */
public record AccessPathInput(String name, List<String> sources, List<String> destinations, String service,
        List<Access> accesses, List<Integer> unreadableLines) {

    public static final int MAX_NAME = 80;
    public static final int MAX_SOURCES = 50;
    public static final int MAX_DESTINATIONS = 20;
    public static final int MAX_PAIRS = 200;
    public static final int MAX_TEXT = 100_000;
    public static final String ANY = "any";
    /** The service of a line query whose lines name different services. */
    public static final String PER_LINE = "lines";

    private static final String OCTET = "(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])";
    private static final Pattern IPV4 = Pattern.compile("(?:" + OCTET + "\\.){3}" + OCTET);
    private static final Pattern SERVICE = Pattern.compile("(tcp|udp):([1-9][0-9]{0,4})");

    private static final Pattern LINE_ADDRESS =
            Pattern.compile("(?<![0-9.])[0-9]{1,3}(?:\\.[0-9]{1,3}){3}(?:/[0-9]{1,2})?(?![0-9.])");
    private static final Pattern PROTOCOL = Pattern.compile("(?<![a-z])(tcp|udp)(?![a-z])");
    private static final Pattern PROTOCOL_PORT = Pattern.compile("(?<![a-z])(tcp|udp)(?![a-z])[^0-9]{0,3}([0-9]{1,5})(?![0-9])");
    private static final Pattern PORT_PROTOCOL = Pattern.compile("(?<![0-9])([0-9]{1,5})[^0-9]{0,3}?(?<![a-z])(tcp|udp)(?![a-z])");
    private static final Pattern LIST_BEFORE = Pattern.compile("[0-9]\\s*[,;/\\-]\\s*$");
    private static final Pattern DIGIT = Pattern.compile("[0-9]");
    private static final Pattern ANY_WORD = Pattern.compile("(?<![a-z])any(?![a-z])");

    public AccessPathInput {
        sources = List.copyOf(sources);
        destinations = List.copyOf(destinations);
        accesses = List.copyOf(accesses);
        unreadableLines = List.copyOf(unreadableLines);
    }

    /** One access of a line query. */
    public record Access(String source, String destination, String service) {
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

    /** {@code any}, {@code tcp:<1-65535>} or {@code udp:<1-65535>}, as written. */
    public static boolean isService(String value) {
        if (ANY.equals(value)) return true;
        if (value == null) return false;
        Matcher m = SERVICE.matcher(value);
        return m.matches() && Integer.parseInt(m.group(2)) <= 65535;
    }

    /** A repeated address is asked once. Messages name the rule broken, never the value typed. */
    public static AccessPathInput of(String name, List<String> sources, List<String> destinations, String service) {
        String title = title(name);
        List<String> from = addresses("SOURCES_INVALID", "source", sources, MAX_SOURCES);
        List<String> to = addresses("DESTINATIONS_INVALID", "destination", destinations, MAX_DESTINATIONS);
        if (from.size() * to.size() > MAX_PAIRS) {
            throw new Invalid("TOO_MANY_PAIRS", "At most " + MAX_PAIRS + " source-destination pairs; this query has "
                    + from.size() * to.size() + ".");
        }
        String wanted = service == null || service.isBlank() ? ANY : service.strip().toLowerCase(Locale.ROOT);
        if (!isService(wanted)) {
            throw new Invalid("SERVICE_NOT_SUPPORTED", "The service is \"any\", \"tcp:<port>\" or \"udp:<port>\".");
        }
        return new AccessPathInput(title, from, to, wanted, List.of(), List.of());
    }

    /**
     * One access per line: two IPv4 addresses (source first) and one TCP or UDP port, or the word {@code any}, in any layout. Blank lines and lines
     * starting with {@code #} are skipped. A line that cannot be read is listed by its number in {@code unreadableLines},
     * never dropped silently; a repeated access is asked once.
     */
    public static AccessPathInput ofLines(String name, String text) {
        String title = title(name);
        if (text != null && text.length() > MAX_TEXT) {
            throw new Invalid("TOO_MANY_PAIRS", "The text is too long; at most " + MAX_PAIRS + " accesses.");
        }
        Set<Access> read = new LinkedHashSet<>();
        List<Integer> unreadable = new ArrayList<>();
        String[] lines = (text == null ? "" : text).split("\\R", -1);
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i].strip();
            if (line.isEmpty() || line.startsWith("#")) continue;
            Access access = line(line);
            if (access == null) {
                unreadable.add(i + 1);
            } else {
                read.add(access);
            }
        }
        if (read.isEmpty()) {
            throw new Invalid("NO_ACCESS_READ", unreadable.isEmpty() ? "Enter one access per line: source, destination, TCP or "
                    + "UDP and port." : "No line could be read. Unreadable lines: "
                    + unreadable.stream().limit(20).map(String::valueOf).collect(Collectors.joining(", "))
                    + (unreadable.size() > 20 ? " +" + (unreadable.size() - 20) + " more" : "") + ".");
        }
        if (read.size() > MAX_PAIRS) {
            throw new Invalid("TOO_MANY_PAIRS", "At most " + MAX_PAIRS + " accesses; this text has " + read.size() + ".");
        }
        List<Access> accesses = List.copyOf(read);
        List<String> services = accesses.stream().map(Access::service).distinct().toList();
        return new AccessPathInput(title, accesses.stream().map(Access::source).distinct().toList(),
                accesses.stream().map(Access::destination).distinct().toList(),
                services.size() == 1 ? services.get(0) : PER_LINE, accesses, unreadable);
    }

    /** Null: the line is not exactly one access. */
    private static Access line(String line) {
        List<String> addresses = new ArrayList<>();
        Matcher found = LINE_ADDRESS.matcher(line);
        while (found.find()) {
            String address = found.group();
            if (address.endsWith("/32")) address = address.substring(0, address.length() - 3);
            if (!isIpv4(address)) return null;
            addresses.add(address);
        }
        if (addresses.size() != 2) return null;
        String rest = LINE_ADDRESS.matcher(line).replaceAll(" ").toLowerCase(Locale.ROOT);
        long protocols = PROTOCOL.matcher(rest).results().count();
        // Every service is said by its own word, with no number beside it.
        if (protocols == 0 && ANY_WORD.matcher(rest).results().count() == 1 && !DIGIT.matcher(rest).find()) {
            return new Access(addresses.get(0), addresses.get(1), ANY);
        }
        if (protocols != 1) return null;
        String protocol;
        String port;
        String before;
        String after;
        Matcher forward = PROTOCOL_PORT.matcher(rest);
        if (forward.find()) {
            protocol = forward.group(1);
            port = forward.group(2);
            before = rest.substring(0, forward.start());
            after = rest.substring(forward.end());
        } else {
            Matcher backward = PORT_PROTOCOL.matcher(rest);
            if (!backward.find()) return null;
            protocol = backward.group(2);
            port = backward.group(1);
            before = rest.substring(0, backward.start());
            after = rest.substring(backward.end());
        }
        // A second number next to the port (a list or a range) is not silently left out.
        if (DIGIT.matcher(after).find() || LIST_BEFORE.matcher(before).find()) return null;
        String service = protocol + ":" + Integer.parseInt(port);
        return isService(service) ? new Access(addresses.get(0), addresses.get(1), service) : null;
    }

    private static String title(String name) {
        String title = name == null ? "" : name.strip();
        if (title.isEmpty() || title.length() > MAX_NAME) {
            throw new Invalid("NAME_INVALID", "A name of 1 to " + MAX_NAME + " characters is needed.");
        }
        return title;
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
