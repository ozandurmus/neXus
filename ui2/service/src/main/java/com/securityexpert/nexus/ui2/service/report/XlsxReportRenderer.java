package com.securityexpert.nexus.ui2.service.report;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

import org.apache.poi.ss.usermodel.CellStyle;
import org.apache.poi.ss.usermodel.Font;
import org.apache.poi.ss.usermodel.Row;
import org.apache.poi.ss.util.CellRangeAddress;
import org.apache.poi.xssf.usermodel.XSSFSheet;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;

/**
 * XLSX with the existing Apache POI (Reports R1 contract "Renderers"). A "Summary" sheet carries the header (report,
 * projection, generated, parameters, data as of, notices) and every section's figures and notes; each table gets its
 * own sheet with a bold frozen header row, an autofilter over its rows and column widths that follow the content
 * (PO 2026-12-07, POL-01). Every value is written as a string cell, never a formula, and every text goes through the
 * same formula guard as the CSV writer ({@link CsvReportRenderer#guard}). The package is repacked with fixed entry times
 * and fixed document properties, so the same document gives the same bytes.
 */
public final class XlsxReportRenderer implements ReportRenderer {

    private static final Instant FIXED_TIME = Instant.parse("2000-01-01T00:00:00Z");
    private static final long FIXED_ZIP_TIME = FIXED_TIME.toEpochMilli();
    /** Under Excel's limit of 32,767 characters per cell, with room for the formula guard. */
    private static final int CELL_CHARS = 32_000;

    @Override
    public ReportFormat format() {
        return ReportFormat.XLSX;
    }

    @Override
    public byte[] render(ReportDocument d) {
        ReportRenderer.requireProjected(d);
        try (XSSFWorkbook wb = new XSSFWorkbook()) {
            Font boldFont = wb.createFont();
            boldFont.setBold(true);
            CellStyle bold = wb.createCellStyle();
            bold.setFont(boldFont);

            if (AccessPathReportBuilder.TEMPLATE_ID.equals(d.templateId())
                    || ExposureReportBuilder.TEMPLATE_ID.equals(d.templateId())) {
                AccessPathReportBuilder.writeWorkbook(wb, bold, d);
                return finish(wb, d);
            }
            if (PolicyUnusedRulesReport.isUnusedRules(d)) {
                PolicyUnusedRulesReport.writeWorkbook(wb, bold, d);
                return finish(wb, d);
            }
            if (SourceReachReportBuilder.TEMPLATE_ID.equals(d.templateId())) {
                SourceReachReportBuilder.writeWorkbook(wb, bold, d);
                return finish(wb, d);
            }
            XSSFSheet summary = wb.createSheet("Summary");
            int[] r = {0};
            put(summary, r, bold, d.templateId() + " " + d.title());
            put(summary, r, null, "Projection", ReportRenderer.projectionLabel(d));
            put(summary, r, null, "Generated", d.generatedAt().toString());
            put(summary, r, null, "Audience", d.audience());
            put(summary, r, null, "Question", d.question());
            d.parameters().forEach((k, v) -> put(summary, r, null, "Parameter " + k, v));
            r[0]++;
            put(summary, r, bold, "Data as of", "Newest", "Oldest", "Covered", "Total", "Stale", "Unit");
            for (ReportDocument.PlaneAsOf p : d.dataAsOf()) {
                put(summary, r, null, p.plane(), ReportRenderer.show(ReportJson.iso(p.newest())),
                        ReportRenderer.show(ReportJson.iso(p.oldest())), Integer.toString(p.covered()),
                        Integer.toString(p.total()), Integer.toString(p.stale()), p.unit());
            }
            if (!d.notices().isEmpty()) {
                r[0]++;
                for (String notice : d.notices()) put(summary, r, null, "Notice", notice);
            }
            Set<String> sheetNames = new HashSet<>(Set.of("summary"));
            for (ReportDocument.Section s : d.sections()) {
                r[0]++;
                put(summary, r, bold, s.title());
                for (ReportDocument.Kpi k : s.kpis()) put(summary, r, null, k.label(), k.value(), k.tone());
                for (String note : s.notes()) put(summary, r, null, "Note", note);
                for (ReportDocument.Table t : s.tables()) {
                    XSSFSheet sheet = wb.createSheet(sheetName(t.title(), sheetNames));
                    int[] tr = {0};
                    put(sheet, tr, bold, s.title() + " - " + t.title());
                    put(sheet, tr, bold, t.columns().stream().map(ReportDocument.Column::label).toArray(String[]::new));
                    if (t.rows().isEmpty()) put(sheet, tr, null, ReportRenderer.show(t.emptyText()));
                    for (List<ReportDocument.Cell> row : t.rows()) {
                        String[] values = row.stream().map(c -> ReportRenderer.show(c.text())).toArray(String[]::new);
                        for (String[] line : continued(values)) put(sheet, tr, null, line);
                    }
                    widths(sheet, t);
                    if (!t.rows().isEmpty()) {
                        sheet.setAutoFilter(new CellRangeAddress(1, tr[0] - 1, 0, t.columns().size() - 1));
                    }
                    sheet.createFreezePane(0, 2);
                }
            }
            summary.setColumnWidth(0, 36 * 256);
            for (int c = 1; c < 7; c++) summary.setColumnWidth(c, 26 * 256);
            return finish(wb, d);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static byte[] finish(XSSFWorkbook wb, ReportDocument d) throws IOException {
        var props = wb.getProperties().getCoreProperties();
        props.setCreated(Optional.of(java.util.Date.from(FIXED_TIME)));
        props.setModified(Optional.of(java.util.Date.from(FIXED_TIME)));
        props.setCreator("Overwatch Reports");
        props.setLastModifiedByUser("Overwatch Reports");
        props.setTitle(d.templateId() + " " + d.title());
        ByteArrayOutputStream raw = new ByteArrayOutputStream();
        wb.write(raw);
        return repack(raw.toByteArray());
    }

    /** One row, or several when a text is longer than an Excel cell holds: the rest follows below, nothing is cut. */
    private static List<String[]> continued(String[] values) {
        int lines = 1;
        for (String value : values) lines = Math.max(lines, (value.length() + CELL_CHARS - 1) / CELL_CHARS);
        if (lines == 1) return List.<String[]>of(values);
        List<String[]> out = new ArrayList<>(lines);
        for (int i = 0; i < lines; i++) {
            String[] line = new String[values.length];
            for (int c = 0; c < values.length; c++) {
                int from = Math.min(values[c].length(), i * CELL_CHARS);
                line[c] = values[c].substring(from, Math.min(values[c].length(), from + CELL_CHARS));
            }
            out.add(line);
        }
        return out;
    }

    static void put(XSSFSheet sheet, int[] row, CellStyle style, String... values) {
        Row r = sheet.createRow(row[0]++);
        for (int i = 0; i < values.length; i++) {
            var cell = r.createCell(i);
            cell.setCellValue(CsvReportRenderer.guard(values[i]));
            if (style != null) cell.setCellStyle(style);
        }
    }

    /** Column widths that follow the longest header or cell text of the column, between 10 and 60 characters. */
    static void widths(XSSFSheet sheet, ReportDocument.Table t) {
        for (int c = 0; c < t.columns().size(); c++) {
            int longest = t.columns().get(c).label().length();
            for (List<ReportDocument.Cell> row : t.rows()) {
                String text = ReportRenderer.show(row.get(c).text());
                longest = Math.max(longest, text.length());
            }
            sheet.setColumnWidth(c, Math.max(10, Math.min(60, longest + 2)) * 256);
        }
    }

    /** A unique sheet name of at most 31 characters without the characters Excel forbids. */
    static String sheetName(String title, Set<String> used) {
        String base = title.replaceAll("[\\\\/?*\\[\\]:']", " ").strip();
        if (base.isEmpty()) base = "Table";
        if (base.length() > 28) base = base.substring(0, 28).strip();
        String name = base;
        for (int i = 2; used.contains(name.toLowerCase(java.util.Locale.ROOT)); i++) name = base + " " + i;
        used.add(name.toLowerCase(java.util.Locale.ROOT));
        return name;
    }

    /** Same entries, same order, fixed timestamps; capped at the report size limit. */
    static byte[] repack(byte[] zip) throws IOException {
        CappedBuffer out = new CappedBuffer(MAX_BYTES);
        try (ZipInputStream in = new ZipInputStream(new ByteArrayInputStream(zip));
                ZipOutputStream zo = new ZipOutputStream(out)) {
            zo.setLevel(9);
            ZipEntry entry;
            while ((entry = in.getNextEntry()) != null) {
                ZipEntry copy = new ZipEntry(entry.getName());
                copy.setTime(FIXED_ZIP_TIME);
                zo.putNextEntry(copy);
                in.transferTo(zo);
                zo.closeEntry();
            }
        }
        return out.toByteArray();
    }
}
