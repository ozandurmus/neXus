package com.securityexpert.nexus.ui2.service.ipam;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.CharacterCodingException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import com.securityexpert.nexus.ui2.persistence.ipam.DcNetworkRepository.Row;
import com.securityexpert.nexus.ui2.service.policy.OfflineCsv;

/**
 * Reads the data center network table (PO 2026-12-24) as CSV: UTF-8, separator {@code ;} or {@code ,}, header names in
 * English or Turkish, any column order. A cell is text and stays text: nothing is ever evaluated. A row whose network cannot
 * be read is skipped and named by its row number and a closed reason word; the rest is loaded. A second-site network that
 * cannot be read is left out of its row and named the same way. Nothing of a row is repeated in an answer or a log.
 */
public final class DcNetworkCsv {

    static final int MAX_BYTES = IpamCsv.MAX_BYTES;
    static final int MAX_ROWS = IpamCsv.MAX_ROWS;

    /** The seven columns, each with the header names that mean it (compared as {@link #headerKey}). */
    enum Column {
        VLAN_ID("VLAN id", "vlanid", "vlan", "vlanno", "vlannumarasi"),
        VLAN_NAME("VLAN name", "vlanname", "vlanadi", "vlanismi"),
        NETWORK("network", "network", "ag", "agadresi", "subnet"),
        VRF("VRF", "vrf", "vrfadi", "vrfname"),
        VLAN_GROUP("VLAN group", "vlangroup", "vlangrubu", "vlangrup"),
        TENANT("tenant", "tenant", "kiraci"),
        SECOND_SITE("second-site network", "secondsitenetwork", "secondsite", "ikincisiteagi", "ikincisahaagi",
                "ikincilokasyonagi", "ikincimerkezagi", "ikinciverimerkeziagi", "ikincisitenetwork");

        private final String shown;
        private final List<String> names;

        Column(String shown, String... names) {
            this.shown = shown;
            this.names = List.of(names);
        }

        String shown() {
            return shown;
        }

        private static Column of(String header) {
            String key = headerKey(header);
            for (Column column : values()) {
                if (column.names.contains(key)) {
                    return column;
                }
            }
            return null;
        }
    }

    /** A row, or part of it, that was not loaded. {@code row} counts the header as row 1, as a spreadsheet does. */
    record Unreadable(int row, String reason, boolean loaded) {
    }

    record Parsed(List<Row> rows, int dataRows, List<Unreadable> unreadable, List<String> missingColumns, int unknownColumns) {
        @Override
        public String toString() {
            return "Parsed[rows=" + rows.size() + ", unreadable=" + unreadable.size() + "]";
        }
    }

    private DcNetworkCsv() {
    }

    static Parsed parse(byte[] file) {
        if (file.length > MAX_BYTES) {
            throw new IpamCsv.Rejected("FILE_TOO_LARGE", "The file is larger than " + MAX_BYTES + " bytes.");
        }
        try {
            int start = file.length >= 3 && file[0] == (byte) 0xEF && file[1] == (byte) 0xBB && file[2] == (byte) 0xBF ? 3 : 0;
            return read(new OfflineCsv(new ByteArrayInputStream(file, start, file.length - start), MAX_BYTES,
                    separator(file, start)));
        } catch (CharacterCodingException notUtf8) {
            throw new IpamCsv.Rejected("NOT_UTF8", "The file is not UTF-8 text; save it as CSV UTF-8.");
        } catch (IOException | IllegalArgumentException syntax) {
            // OfflineCsv messages are fixed words about the syntax or a bound; they carry nothing of the file.
            throw new IpamCsv.Rejected("CSV_INVALID", syntax.getMessage() != null && syntax.getMessage().startsWith("CSV_")
                    ? syntax.getMessage() : "The file is not readable CSV.");
        }
    }

    /** The separator of the header line: no header name holds a comma or a semicolon. */
    private static char separator(byte[] file, int start) {
        for (int i = start; i < file.length && file[i] != '\n' && file[i] != '\r'; i++) {
            if (file[i] == ';') {
                return ';';
            }
        }
        return ',';
    }

    private static Parsed read(OfflineCsv csv) throws IOException {
        List<String> header = csv.next();
        if (header == null) {
            throw new IpamCsv.Rejected("EMPTY_FILE", "The file is empty.");
        }
        Map<Column, Integer> columns = new HashMap<>();
        int unknown = 0;
        for (int i = 0; i < header.size(); i++) {
            Column column = Column.of(header.get(i));
            if (column == null) {
                unknown++;
            } else if (columns.put(column, i) != null) {
                throw new IpamCsv.Rejected("DUPLICATE_COLUMN", "The column " + column.shown() + " is named twice.");
            }
        }
        for (Column required : new Column[] {Column.NETWORK, Column.VRF}) {
            if (!columns.containsKey(required)) {
                throw new IpamCsv.Rejected("MISSING_COLUMN", "The table needs the column " + required.shown() + ".");
            }
        }
        List<String> missing = new ArrayList<>();
        for (Column column : Column.values()) {
            if (!columns.containsKey(column)) {
                missing.add(column.shown());
            }
        }
        List<Row> rows = new ArrayList<>();
        List<Unreadable> unreadable = new ArrayList<>();
        int dataRows = 0;
        int number = 1;
        for (List<String> cells = csv.next(); cells != null; cells = csv.next()) {
            number++;
            if (cells.stream().allMatch(String::isBlank)) {
                continue;
            }
            if (++dataRows > MAX_ROWS) {
                throw new IpamCsv.Rejected("TOO_MANY_ROWS", "The file holds more than " + MAX_ROWS + " rows.");
            }
            try {
                if (cells.size() != header.size()) {
                    throw new IpamCsv.Refused("COLUMN_COUNT");
                }
                String network = network(cell(cells, columns, Column.NETWORK), "NETWORK");
                String second = cell(cells, columns, Column.SECOND_SITE);
                String secondNetwork = null;
                String secondReason = null;
                if (!second.isEmpty() && !"-".equals(second)) {
                    try {
                        secondNetwork = network(second, "SECOND_SITE_NETWORK");
                    } catch (IpamCsv.Refused refusal) {
                        secondReason = refusal.getMessage();
                    }
                }
                rows.add(new Row(text(cells, columns, Column.VLAN_ID, 64), text(cells, columns, Column.VLAN_NAME, 256), network,
                        text(cells, columns, Column.VRF, 128), text(cells, columns, Column.VLAN_GROUP, 256),
                        text(cells, columns, Column.TENANT, 256), secondNetwork));
                if (secondReason != null) {
                    unreadable.add(new Unreadable(number, secondReason, true));
                }
            } catch (IpamCsv.Refused refusal) {
                unreadable.add(new Unreadable(number, refusal.getMessage(), false));
            }
        }
        return new Parsed(List.copyOf(rows), dataRows, List.copyOf(unreadable), List.copyOf(missing), unknown);
    }

    /**
     * {@code address/prefix} or {@code address/netmask} as canonical CIDR. An address without a prefix, or with host bits
     * set, is unreadable: never completed or corrected. {@code reason} is the word a refusal carries.
     */
    private static String network(String cell, String reason) {
        int slash = cell.indexOf('/');
        if (slash < 0) {
            throw new IpamCsv.Refused(reason);
        }
        try {
            return IpamCsv.block(cell.substring(0, slash).strip(), cell.substring(slash + 1).strip());
        } catch (IpamCsv.Refused refusal) {
            throw new IpamCsv.Refused(reason);
        }
    }

    private static String cell(List<String> cells, Map<Column, Integer> columns, Column column) {
        Integer index = columns.get(column);
        return index == null ? "" : cells.get(index).strip();
    }

    private static String text(List<String> cells, Map<Column, Integer> columns, Column column, int max) {
        String value = cell(cells, columns, column);
        if (value.isEmpty()) {
            return null;
        }
        if (value.length() > max) {
            throw new IpamCsv.Refused("VALUE_TOO_LONG");
        }
        if (value.chars().anyMatch(Character::isISOControl)) {
            throw new IpamCsv.Refused("CONTROL_CHARACTER");
        }
        return value;
    }

    /** Lower case without Turkish marks, blanks, punctuation or the {@code *} of a required column: "VLAN Adı" is vlanadi. */
    static String headerKey(String header) {
        String lower = header.replace('İ', 'I').toLowerCase(Locale.ROOT);
        StringBuilder key = new StringBuilder();
        for (int i = 0; i < lower.length(); i++) {
            char c = lower.charAt(i);
            switch (c) {
                case 'ı' -> key.append('i');
                case 'ç' -> key.append('c');
                case 'ğ' -> key.append('g');
                case 'ö' -> key.append('o');
                case 'ş' -> key.append('s');
                case 'ü' -> key.append('u');
                default -> {
                    if (c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
                        key.append(c);
                    }
                }
            }
        }
        return key.toString();
    }
}
