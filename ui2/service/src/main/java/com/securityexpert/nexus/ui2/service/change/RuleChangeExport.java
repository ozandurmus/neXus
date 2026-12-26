package com.securityexpert.nexus.ui2.service.change;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.List;

import org.apache.poi.ss.usermodel.Row;
import org.apache.poi.ss.usermodel.Sheet;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;

/**
 * The selected rules of a job in the column form of the present scripts: {@code Domain, Policy Package, Rule UID} for Check
 * Point, {@code Device Group, Rule Name} for Palo Alto. One sheet per vendor that has rules; every value is a string cell,
 * never a formula.
 */
final class RuleChangeExport {

    static final List<String> CP_COLUMNS = List.of("Domain", "Policy Package", "Rule UID");
    static final List<String> PAN_COLUMNS = List.of("Device Group", "Rule Name");

    private RuleChangeExport() {
    }

    /** @param checkPoint rows in {@link #CP_COLUMNS} order; {@code paloAlto} rows in {@link #PAN_COLUMNS} order */
    static byte[] workbook(List<List<String>> checkPoint, List<List<String>> paloAlto) {
        try (XSSFWorkbook workbook = new XSSFWorkbook(); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            if (!checkPoint.isEmpty()) sheet(workbook, "Check Point", CP_COLUMNS, checkPoint);
            if (!paloAlto.isEmpty() || checkPoint.isEmpty()) sheet(workbook, "Palo Alto", PAN_COLUMNS, paloAlto);
            workbook.write(out);
            return out.toByteArray();
        } catch (IOException failed) {
            throw new UncheckedIOException(failed);
        }
    }

    private static void sheet(XSSFWorkbook workbook, String name, List<String> columns, List<List<String>> rows) {
        Sheet sheet = workbook.createSheet(name);
        List<List<String>> all = new ArrayList<>();
        all.add(columns);
        all.addAll(rows);
        for (int r = 0; r < all.size(); r++) {
            Row row = sheet.createRow(r);
            for (int c = 0; c < all.get(r).size(); c++) row.createCell(c).setCellValue(all.get(r).get(c));
        }
    }
}
