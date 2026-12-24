package com.securityexpert.nexus.ui2.service.ipam;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.CharacterCodingException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository.Attributes;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository.BlockKey;
import com.securityexpert.nexus.ui2.persistence.ipam.IpamNetworkRepository.ImportRow;
import com.securityexpert.nexus.ui2.service.policy.OfflineCsv;

/**
 * Reads an Infoblox CSV export of IPv4 networks (UTF-8, comma, first column {@code header-network}). A cell is text and
 * stays text: nothing is ever evaluated, so a spreadsheet formula is stored as the characters it is. Unknown columns are
 * counted and dropped. An invalid row is refused and counted by reason; nothing of it is repeated in an answer or a log.
 * A file that is not such an export is refused whole.
 */
public final class IpamCsv {

    public static final int MAX_BYTES = 20_000_000;
    public static final int MAX_ROWS = 100_000;

    static final String FIRST_HEADER = "header-network";
    private static final List<String> REQUIRED = List.of("address", "netmask", "network_view");
    private static final Set<String> KNOWN = Set.of(FIRST_HEADER, "address", "netmask", "comment", "disabled", "network_view",
            "vlans", "ea-zone", "ea-role", "ea-environment", "ea-iptype", "ea-lb role", "ea-company", "ea-location", "ea-node",
            "ea-application origin", "ea-internal dependency status");
    private static final Pattern OCTET = Pattern.compile("0|[1-9][0-9]{0,2}");

    private static final int MAX_VIEW = 128;
    private static final int MAX_VLAN = 1000;
    private static final int MAX_COMMENT = 2000;
    private static final int MAX_ATTRIBUTE = 256;

    /** The file is refused whole; {@code code} is a closed word. */
    public static final class Rejected extends RuntimeException {
        private final String code;

        Rejected(String code, String message) {
            super(message);
            this.code = code;
        }

        public String code() {
            return code;
        }
    }

    /**
     * @param rows accepted rows
     * @param alsoSeen the block of a refused row whose view and block could still be read
     * @param dataRows the data rows of the file
     * @param refusedByReason refused rows by closed reason word
     * @param unknownColumns columns that are not read
     */
    public record Parsed(List<ImportRow> rows, Set<BlockKey> alsoSeen, int dataRows, Map<String, Integer> refusedByReason,
            int unknownColumns) {
        public int refused() {
            return refusedByReason.values().stream().mapToInt(Integer::intValue).sum();
        }

        @Override
        public String toString() {
            return "Parsed[rows=" + rows.size() + ", refused=" + refused() + "]";
        }
    }

    private static final class Refused extends RuntimeException {
        Refused(String reason) {
            super(reason, null, false, false);
        }
    }

    private IpamCsv() {
    }

    public static Parsed parse(byte[] file) {
        if (file.length > MAX_BYTES) {
            throw new Rejected("FILE_TOO_LARGE", "The file is larger than " + MAX_BYTES + " bytes.");
        }
        try {
            // The byte order mark is skipped before the reader, so a quoted first header cell reads like any other.
            int start = file.length >= 3 && file[0] == (byte) 0xEF && file[1] == (byte) 0xBB && file[2] == (byte) 0xBF ? 3 : 0;
            return read(new OfflineCsv(new ByteArrayInputStream(file, start, file.length - start), MAX_BYTES));
        } catch (CharacterCodingException notUtf8) {
            throw new Rejected("NOT_UTF8", "The file is not UTF-8 text.");
        } catch (IOException | IllegalArgumentException syntax) {
            // OfflineCsv messages are fixed words about the syntax or a bound; they carry nothing of the file.
            throw new Rejected("CSV_INVALID", syntax.getMessage() != null && syntax.getMessage().startsWith("CSV_")
                    ? syntax.getMessage() : "The file is not readable CSV.");
        }
    }

    private static Parsed read(OfflineCsv csv) throws IOException {
        List<String> header = csv.next();
        if (header == null) {
            throw new Rejected("EMPTY_FILE", "The file is empty.");
        }
        Map<String, Integer> columns = new HashMap<>();
        int unknown = 0;
        for (int i = 0; i < header.size(); i++) {
            String name = columnName(header.get(i));
            if (i == 0 && !FIRST_HEADER.equals(name)) {
                throw new Rejected("NOT_A_NETWORK_EXPORT", "The first column of a network export is " + FIRST_HEADER + ".");
            }
            if (!KNOWN.contains(name)) {
                unknown++;
            } else if (columns.put(name, i) != null) {
                throw new Rejected("DUPLICATE_COLUMN", "A column is named twice.");
            }
        }
        for (String required : REQUIRED) {
            if (!columns.containsKey(required)) {
                throw new Rejected("MISSING_COLUMN", "The export needs the column " + required + ".");
            }
        }
        List<ImportRow> rows = new ArrayList<>();
        Set<BlockKey> accepted = new LinkedHashSet<>();
        Set<BlockKey> alsoSeen = new LinkedHashSet<>();
        Map<String, Integer> refused = new LinkedHashMap<>();
        int dataRows = 0;
        for (List<String> cells = csv.next(); cells != null; cells = csv.next()) {
            if (cells.size() == 1 && cells.get(0).isEmpty()) {
                continue;
            }
            if (++dataRows > MAX_ROWS) {
                throw new Rejected("TOO_MANY_ROWS", "The file holds more than " + MAX_ROWS + " rows.");
            }
            BlockKey key = null;
            try {
                if (cells.size() != header.size()) {
                    throw new Refused("COLUMN_COUNT");
                }
                if (!"network".equalsIgnoreCase(cells.get(0).strip())) {
                    throw new Refused("NOT_A_NETWORK_ROW");
                }
                String view = text(cells, columns, "network_view", MAX_VIEW);
                if (view == null) {
                    throw new Refused("VIEW_MISSING");
                }
                String block = block(cell(cells, columns, "address"), cell(cells, columns, "netmask"));
                key = new BlockKey(view, block);
                if (accepted.contains(key)) {
                    throw new Refused("DUPLICATE_BLOCK");
                }
                rows.add(new ImportRow(view, block, disabled(cell(cells, columns, "disabled")),
                        text(cells, columns, "vlans", MAX_VLAN), text(cells, columns, "comment", MAX_COMMENT),
                        new Attributes(attribute(cells, columns, "ea-zone"), attribute(cells, columns, "ea-role"),
                                attribute(cells, columns, "ea-environment"), attribute(cells, columns, "ea-iptype"),
                                attribute(cells, columns, "ea-lb role"), attribute(cells, columns, "ea-company"),
                                attribute(cells, columns, "ea-location"), attribute(cells, columns, "ea-node"),
                                attribute(cells, columns, "ea-application origin"),
                                attribute(cells, columns, "ea-internal dependency status"))));
                accepted.add(key);
            } catch (Refused refusal) {
                refused.merge(refusal.getMessage(), 1, Integer::sum);
                if (key != null && !accepted.contains(key)) {
                    alsoSeen.add(key);
                }
            }
        }
        alsoSeen.removeAll(accepted);
        return new Parsed(List.copyOf(rows), alsoSeen, dataRows, refused, unknown);
    }

    /** Lower case, without the {@code *} of a required column. */
    private static String columnName(String header) {
        String name = header.strip().toLowerCase(Locale.ROOT);
        return name.endsWith("*") ? name.substring(0, name.length() - 1) : name;
    }

    private static String cell(List<String> cells, Map<String, Integer> columns, String name) {
        Integer index = columns.get(name);
        return index == null ? "" : cells.get(index).strip();
    }

    private static String text(List<String> cells, Map<String, Integer> columns, String name, int max) {
        String value = cell(cells, columns, name);
        if (value.isEmpty()) {
            return null;
        }
        if (value.length() > max) {
            throw new Refused("VALUE_TOO_LONG");
        }
        if (value.chars().anyMatch(c -> Character.isISOControl(c) && c != '\n' && c != '\r' && c != '\t')) {
            throw new Refused("CONTROL_CHARACTER");
        }
        return value;
    }

    private static String attribute(List<String> cells, Map<String, Integer> columns, String name) {
        return text(cells, columns, name, MAX_ATTRIBUTE);
    }

    private static boolean disabled(String value) {
        if (value.isEmpty() || "false".equalsIgnoreCase(value)) {
            return false;
        }
        if ("true".equalsIgnoreCase(value)) {
            return true;
        }
        throw new Refused("DISABLED_VALUE");
    }

    /** {@code address/prefix}; an address with host bits set is refused, never silently corrected. */
    private static String block(String address, String netmask) {
        long value = ipv4(address, "ADDRESS");
        int prefix = prefix(netmask);
        long mask = prefix == 0 ? 0 : (0xFFFF_FFFFL << (32 - prefix)) & 0xFFFF_FFFFL;
        if ((value & mask) != value) {
            throw new Refused("HOST_BITS_SET");
        }
        return (value >>> 24) + "." + ((value >>> 16) & 255) + "." + ((value >>> 8) & 255) + "." + (value & 255) + "/" + prefix;
    }

    private static int prefix(String netmask) {
        if (netmask.indexOf('.') < 0) {
            if (OCTET.matcher(netmask).matches() && Integer.parseInt(netmask) <= 32) {
                return Integer.parseInt(netmask);
            }
            throw new Refused("NETMASK");
        }
        long mask = ipv4(netmask, "NETMASK");
        int prefix = Long.bitCount(mask);
        if (mask != (prefix == 0 ? 0 : (0xFFFF_FFFFL << (32 - prefix)) & 0xFFFF_FFFFL)) {
            throw new Refused("NETMASK");
        }
        return prefix;
    }

    private static long ipv4(String text, String reason) {
        String[] octets = text.split("\\.", -1);
        if (octets.length != 4) {
            throw new Refused(reason);
        }
        long value = 0;
        for (String octet : octets) {
            if (!OCTET.matcher(octet).matches() || Integer.parseInt(octet) > 255) {
                throw new Refused(reason);
            }
            value = (value << 8) | Integer.parseInt(octet);
        }
        return value;
    }
}
