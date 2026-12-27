package com.securityexpert.nexus.ui2.service.splunk;

import java.util.ArrayList;
import java.util.List;

/** The CSV Splunk answers with, and the CSV a person downloads. */
public final class SplunkCsv {

    private SplunkCsv() {
    }

    /**
     * The records of {@code text}, quoted cells with commas, quotes and line breaks included. {@code cut}: the text was
     * cut off, so its last record is not whole and is left out. Empty lines are no records.
     */
    static List<List<String>> parse(String text, boolean cut) {
        List<List<String>> records = new ArrayList<>();
        List<String> record = new ArrayList<>();
        StringBuilder cell = new StringBuilder();
        boolean quoted = false;
        boolean started = false;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (quoted) {
                if (c != '"') cell.append(c);
                else if (i + 1 < text.length() && text.charAt(i + 1) == '"') cell.append(text.charAt(++i));
                else quoted = false;
            } else if (c == '"') {
                quoted = true;
                started = true;
            } else if (c == ',') {
                record.add(cell.toString());
                cell.setLength(0);
                started = true;
            } else if (c == '\n' || c == '\r') {
                if (started) {
                    record.add(cell.toString());
                    records.add(record);
                    record = new ArrayList<>();
                    cell.setLength(0);
                    started = false;
                }
            } else {
                cell.append(c);
                started = true;
            }
        }
        if (started && !cut) {
            record.add(cell.toString());
            records.add(record);
        }
        return records;
    }

    /**
     * One cell of the download. A value a spreadsheet would run as a formula ({@code = + @}, or {@code -} not followed by a
     * digit) gets an apostrophe: log values are written by whoever made the traffic.
     */
    public static String cell(String value) {
        String text = value;
        if (!text.isEmpty()) {
            char first = text.charAt(0);
            boolean formula = first == '=' || first == '+' || first == '@' || first == '\t' || first == '\r'
                    || first == '-' && !(text.length() > 1 && Character.isDigit(text.charAt(1)));
            if (formula) text = "'" + text;
        }
        if (text.indexOf('"') < 0 && text.indexOf(',') < 0 && text.indexOf('\n') < 0 && text.indexOf('\r') < 0) return text;
        return "\"" + text.replace("\"", "\"\"") + "\"";
    }
}
