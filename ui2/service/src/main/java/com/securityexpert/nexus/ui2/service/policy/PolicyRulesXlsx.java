package com.securityexpert.nexus.ui2.service.policy;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.regex.Pattern;

import org.apache.poi.ss.usermodel.CellStyle;
import org.apache.poi.ss.usermodel.Font;
import org.apache.poi.ss.usermodel.Row;
import org.apache.poi.ss.util.CellRangeAddress;
import org.apache.poi.xssf.streaming.SXSSFSheet;
import org.apache.poi.xssf.streaming.SXSSFWorkbook;

import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryAddress;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryInterface;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;
import com.securityexpert.nexus.ui2.persistence.device.inventory.RouteNetworks;
import com.securityexpert.nexus.ui2.persistence.device.inventory.VirtualSystemLookup;
import com.securityexpert.nexus.ui2.policy.PolicySnapshot;
import com.securityexpert.nexus.ui2.service.pathanalysis.query.TargetContexts;
import com.securityexpert.nexus.ui2.service.report.CsvReportRenderer;

/**
 * One policy as an Excel file: the sheet "Rules" holds the cells of {@code rules.csv} ({@link PolicyRulesCsv.Table}) plus
 * "Rule UID", "Rule created" and "Last changed" ({@link RuleReferenceDates}); the sheet "Networks behind" holds the interface networks and the static and connected routes of the policy's
 * install targets, from their latest stored inventory. The file holds real names and addresses: it has no masked form. Every
 * text cell is a string cell with the CSV's formula guard, never a formula.
 */
final class PolicyRulesXlsx {
    private PolicyRulesXlsx() {}

    static final String RULES_SHEET = "Rules";
    static final String NETWORKS_SHEET = "Networks behind";
    static final List<String> NETWORK_COLUMNS = List.of("Firewall", "Context", "Kind", "Network", "Interface", "Next hop",
            "Inventory collected at");
    static final String INTERFACE_NETWORK = "Interface network";
    static final String STATIC_ROUTE = "Static route";
    static final String CONNECTED_ROUTE = "Connected route";
    static final String NO_INVENTORY = "No inventory collected";
    static final String NO_NETWORK = "No network in the inventory";
    /** Excel's limit of one cell. */
    private static final int EXCEL_CELL = 32_767;
    private static final String CUT = " (cut)";
    private static final String UNKNOWN = "UNKNOWN";
    private static final Set<String> NUMERIC = Set.of("Rule number", "Hit count", "Log days with traffic", "Log flows counted",
            "Covered log days", "Log calendar span days");
    private static final Pattern NUMBER = Pattern.compile("[0-9]{1,15}");
    private static final Pattern IP_LITERAL = Pattern.compile("[0-9]{1,3}(\\.[0-9]{1,3}){3}|[0-9a-fA-F.]*:[0-9a-fA-F:.]*");

    /** The stored evidence of the second sheet. */
    record Evidence(Function<List<String>, List<InventoryRun>> latestInventory, Supplier<List<DeviceSummaryRecord>> devices) {}

    /** One row of the second sheet. */
    record Network(String firewall, String context, String kind, String network, String iface, String nextHop, String collectedAt) {
        List<String> cells() { return List.of(firewall, context, kind, network, iface, nextHop, collectedAt); }
    }

    record Result(byte[] body, boolean cellsCut) {}

    /** The rows of the second sheet, sorted by firewall, kind and network, identical rows once. */
    static List<Network> networks(PolicySnapshot.Metadata policy, Evidence evidence) {
        List<PolicySnapshot.Target> targets = policy.targets() == null ? List.of() : policy.targets();
        List<String> ids = targets.stream().map(PolicySnapshot.Target::deviceId).filter(id -> id != null).distinct().toList();
        Map<String, InventoryRun> runs = new HashMap<>();
        if (!ids.isEmpty()) evidence.latestInventory().apply(ids).forEach(run -> runs.put(run.deviceId(), run));
        VirtualSystemLookup[] virtualSystems = new VirtualSystemLookup[1];
        Supplier<VirtualSystemLookup> lookup = () -> {
            if (virtualSystems[0] == null) virtualSystems[0] = virtualSystems(evidence, runs);
            return virtualSystems[0];
        };
        Set<Network> rows = new LinkedHashSet<>();
        for (PolicySnapshot.Target target : targets) {
            String firewall = target.name() != null ? target.name() : text(target.deviceId());
            InventoryRun run = target.deviceId() == null ? null : runs.get(target.deviceId());
            var contexts = TargetContexts.of(policy.vendor(), target, run, lookup);
            if (contexts.isEmpty()) {
                rows.add(new Network(firewall, text(target.context()), NO_INVENTORY, "", "", "", ""));
                continue;
            }
            for (TargetContexts.Held held : contexts) {
                int before = rows.size();
                String collectedAt = text(held.collectedAt());
                boolean found = add(rows, firewall, held.context(), collectedAt);
                if (!found && rows.size() == before)
                    rows.add(new Network(firewall, held.context().context(), NO_NETWORK, "", "", "", collectedAt));
            }
        }
        List<Network> sorted = new ArrayList<>(rows);
        sorted.sort(Comparator.comparing(Network::firewall).thenComparing(Network::kind)
                .thenComparing((a, b) -> compareNetworks(a.network(), b.network()))
                .thenComparing(Network::context).thenComparing(Network::iface).thenComparing(Network::nextHop)
                .thenComparing(Network::collectedAt));
        return sorted;
    }

    private static VirtualSystemLookup virtualSystems(Evidence evidence, Map<String, InventoryRun> runs) {
        List<DeviceSummaryRecord> listed = evidence.devices().get();
        Map<String, InventoryRun> all = new HashMap<>(runs);
        List<String> others = listed.stream().filter(VirtualSystemLookup::checkPoint).map(DeviceSummaryRecord::deviceId)
                .filter(id -> !runs.containsKey(id)).toList();
        if (!others.isEmpty()) evidence.latestInventory().apply(others).forEach(run -> all.put(run.deviceId(), run));
        return new VirtualSystemLookup(listed, id -> Optional.ofNullable(all.get(id)));
    }

    /** @return whether the context holds any network, listed before or not */
    private static boolean add(Set<Network> rows, String firewall, InventoryContext context, String collectedAt) {
        boolean found = false;
        for (InventoryInterface face : context.interfaces()) {
            for (InventoryAddress address : face.addresses()) {
                // An address without a mask takes the network its routes prove, else it stays a host.
                String cidr = cidr(RouteNetworks.find(context, face.name(), address.address()).map(RouteNetworks.Found::cidr)
                        .orElse(address.address()));
                if (cidr == null) continue;
                rows.add(new Network(firewall, context.context(), INTERFACE_NETWORK, cidr, face.name(), "", collectedAt));
                found = true;
            }
        }
        for (InventoryRoute route : context.routes()) {
            String kind = InventoryRoute.PROTOCOL_STATIC.equals(route.protocol()) ? STATIC_ROUTE
                    : InventoryRoute.PROTOCOL_CONNECTED.equals(route.protocol()) ? CONNECTED_ROUTE : null;
            String cidr = kind == null ? null : cidr(route.destination());
            if (cidr == null) continue;
            rows.add(new Network(firewall, context.context(), kind, cidr, route.interfaceName().orElse(""),
                    route.nextHop().orElse(""), collectedAt));
            found = true;
        }
        return found;
    }

    /**
     * The network of an address or destination as CIDR with the host bits cleared; {@code null} for a default route (prefix 0).
     * A text that is no address literal is returned as it is.
     */
    static String cidr(String value) {
        String text = value.strip();
        if (text.isEmpty() || text.equalsIgnoreCase("default")) return null;
        int slash = text.indexOf('/');
        byte[] bytes = bytes(slash < 0 ? text : text.substring(0, slash));
        if (bytes == null) return text;
        int length = bytes.length * 8;
        if (slash >= 0) {
            String mask = text.substring(slash + 1);
            if (!mask.matches("[0-9]{1,3}") || Integer.parseInt(mask) > length) return text;
            length = Integer.parseInt(mask);
        }
        if (length == 0) return null;
        for (int i = 0; i < bytes.length; i++) {
            int keep = Math.max(0, Math.min(8, length - i * 8));
            bytes[i] &= (byte) (0xff << (8 - keep));
        }
        try {
            return InetAddress.getByAddress(bytes).getHostAddress() + "/" + length;
        } catch (UnknownHostException impossible) {
            return text;
        }
    }

    /** The bytes of an address literal; a name is never looked up. */
    private static byte[] bytes(String literal) {
        if (!IP_LITERAL.matcher(literal).matches()) return null;
        try {
            return InetAddress.getByName(literal).getAddress();
        } catch (UnknownHostException invalid) {
            return null;
        }
    }

    private static int compareNetworks(String a, String b) {
        int left = a.indexOf('/'), right = b.indexOf('/');
        byte[] x = left < 0 ? null : bytes(a.substring(0, left)), y = right < 0 ? null : bytes(b.substring(0, right));
        if (x == null || y == null) return a.compareTo(b);
        if (x.length != y.length) return Integer.compare(x.length, y.length);
        int order = Arrays.compareUnsigned(x, y);
        return order != 0 ? order : Integer.compare(Integer.parseInt(a.substring(left + 1)), Integer.parseInt(b.substring(right + 1)));
    }

    /** When the rule was created; a date that is not known is UNKNOWN, never guessed. */
    static String created(RuleReferenceDates.Dates dates) {
        if (dates == null) return UNKNOWN;
        if (dates.created() != null) return text(dates.created()) + (dates.createdOrEarlier() ? " or earlier" : "");
        return dates.changed() != null && dates.changeIsAddition() ? text(dates.changed()) + " (first seen by a collection)" : UNKNOWN;
    }

    /** The last real change after the creation; empty for none, UNKNOWN when no date is known or the history that would tell could not be read. */
    static String lastChanged(RuleReferenceDates.Dates dates) {
        if (dates == null || dates.at() == null) return UNKNOWN;
        if (RuleReferenceDates.CHANGED.equals(dates.kind())) return text(dates.changed());
        return dates.historyUnreadable() ? UNKNOWN : "";
    }

    /** @param dates the reference dates by rule id */
    static Result workbook(PolicyRulesCsv.Table table, List<Network> networks, Map<String, RuleReferenceDates.Dates> dates) {
        SXSSFWorkbook workbook = new SXSSFWorkbook(100);
        try (workbook; ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            CellStyle bold = workbook.createCellStyle();
            Font font = workbook.createFont();
            font.setBold(true);
            bold.setFont(font);

            List<String> header = new ArrayList<>(Arrays.asList(table.header().split(",")));
            int uid = header.indexOf("Rule name") + 1;
            header.addAll(uid, List.of("Rule UID", "Rule created", "Last changed"));
            SXSSFSheet rules = sheet(workbook, RULES_SHEET, header, bold);
            boolean cut = false;
            for (int i = 0; i < table.rows().size(); i++) {
                List<String> cells = new ArrayList<>(table.rows().get(i));
                var rule = dates.get(table.ruleIds().get(i));
                cells.addAll(uid, List.of(table.ruleUids().get(i), created(rule), lastChanged(rule)));
                cut |= row(rules, i + 1, header, cells);
            }
            rules.setAutoFilter(new CellRangeAddress(0, table.rows().size(), 0, header.size() - 1));
            if (table.capped()) rules.createRow(table.rows().size() + 1).createCell(0).setCellValue(PolicyRulesCsv.cappedLine(table.cap()));

            SXSSFSheet behind = sheet(workbook, NETWORKS_SHEET, NETWORK_COLUMNS, bold);
            for (int i = 0; i < networks.size(); i++) cut |= row(behind, i + 1, NETWORK_COLUMNS, networks.get(i).cells());
            behind.setAutoFilter(new CellRangeAddress(0, networks.size(), 0, NETWORK_COLUMNS.size() - 1));

            workbook.write(out);
            return new Result(out.toByteArray(), cut || table.cellsCut());
        } catch (IOException failed) {
            throw new UncheckedIOException(failed);
        } finally {
            workbook.dispose(); // the streaming writer's temporary files hold real values
        }
    }

    private static SXSSFSheet sheet(SXSSFWorkbook workbook, String name, List<String> header, CellStyle bold) {
        SXSSFSheet sheet = workbook.createSheet(name);
        Row row = sheet.createRow(0);
        for (int c = 0; c < header.size(); c++) {
            var cell = row.createCell(c);
            cell.setCellValue(header.get(c));
            cell.setCellStyle(bold);
            sheet.setColumnWidth(c, (header.get(c).endsWith(" contents") ? 60 : 24) * 256);
        }
        sheet.createFreezePane(0, 1);
        return sheet;
    }

    /** @return whether a cell was longer than Excel holds and was cut */
    private static boolean row(SXSSFSheet sheet, int number, List<String> header, List<String> cells) {
        Row row = sheet.createRow(number);
        boolean cut = false;
        for (int c = 0; c < cells.size(); c++) {
            String value = cells.get(c);
            if (value.isEmpty()) continue;
            if (NUMERIC.contains(header.get(c)) && NUMBER.matcher(value).matches()) {
                row.createCell(c).setCellValue(Double.parseDouble(value));
                continue;
            }
            String text = CsvReportRenderer.guard(value);
            if (text.length() > EXCEL_CELL) {
                text = text.substring(0, EXCEL_CELL - CUT.length()) + CUT;
                cut = true;
            }
            row.createCell(c).setCellValue(text);
        }
        return cut;
    }

    /** {@code <policy-name>-rules.xlsx} of the characters {@code [A-Za-z0-9._-]}, else {@code policy-rules.xlsx}. */
    static String fileName(String policy) {
        String safe = text(policy).replaceAll("[^A-Za-z0-9._-]+", "_").replaceAll("^[._-]+|[._-]+$", "");
        if (safe.length() > 120) safe = safe.substring(0, 120);
        return safe.isEmpty() ? "policy-rules.xlsx" : safe + "-rules.xlsx";
    }

    private static String text(String value) { return value == null ? "" : value; }
    private static String text(Instant value) { return value == null ? "" : value.toString(); }
}
