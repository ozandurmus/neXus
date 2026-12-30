package com.securityexpert.nexus.ui2.service.report;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.configuration.DeviceAdminAccount;
import com.securityexpert.nexus.ui2.persistence.device.configuration.StoredAdminAccount;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Cell;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Kpi;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.PlaneAsOf;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Section;
import com.securityexpert.nexus.ui2.service.report.ReportDocument.Table;

/**
 * ADM-01 Administrator accounts (PO 2026-11-30, {@code docs/design/ADMIN_ACCOUNTS_REPORT_2026_11_30.md}): the administrator
 * accounts the stored configurations of the firewalls and management servers list. Stored evidence only, no device is
 * contacted: the accounts were parsed from configuration text the collection already holds and stored without a password,
 * a hash, a key or a real name (migration V287).
 *
 * <p>Section 1 is the summary: the devices covered and the devices without data, each with its reason; the accounts per role;
 * local against remote accounts; and the accounts known to have no second factor (a vendor that does not state it leaves the
 * account UNKNOWN, counted apart). Section 2 lists one row per account, grouped by device. Account names are
 * {@link Cell#principal principal} cells: real in a RAW projection, keyed {@code USR-} tokens in a MASKED one.</p>
 */
final class AdminAccountsReportBuilder implements ReportBuilder {

    /** The vendors whose gateways and management servers are in the report's scope. */
    static final Set<String> SCOPE_VENDORS = Set.of("check_point", "palo_alto", "fortinet", "cisco_asa");

    @Override
    public ReportTemplate template() {
        return ReportTemplate.ADM_01;
    }

    /** One device in scope and what is stored for it. */
    private record Scoped(DeviceSummaryRecord device, String kind, List<StoredAdminAccount> rows, Instant configuredAt) {
        Instant newest() {
            Instant newest = null;
            for (StoredAdminAccount r : rows) if (newest == null || r.collectedAt().isAfter(newest)) newest = r.collectedAt();
            return newest;
        }
    }

    @Override
    public ReportDocument build(Context ctx, ReportData data) {
        Instant now = ctx.now();
        List<DeviceSummaryRecord> devices = data.devices();
        Map<String, List<StoredAdminAccount>> byDevice = new LinkedHashMap<>();
        for (StoredAdminAccount a : data.adminAccounts()) byDevice.computeIfAbsent(a.deviceId(), k -> new ArrayList<>()).add(a);
        Map<String, Instant> newestConfiguration = data.newestConfiguration();

        List<Scoped> scoped = new ArrayList<>();
        for (DeviceSummaryRecord d : devices) {
            if (!inScope(d)) continue;
            scoped.add(new Scoped(d, kind(d), byDevice.getOrDefault(d.deviceId(), List.of()),
                    newestConfiguration.get(d.deviceId())));
        }
        scoped.sort(Comparator.comparing((Scoped s) -> sortKey(s.device())).thenComparing(s -> s.device().deviceId()));
        List<Scoped> covered = scoped.stream().filter(s -> !s.rows().isEmpty()).toList();
        List<Scoped> uncovered = scoped.stream().filter(s -> s.rows().isEmpty()).toList();
        List<StoredAdminAccount> all = new ArrayList<>();
        for (Scoped s : covered) all.addAll(s.rows());

        PlaneAsOf plane = Freshness.plane("administrator accounts",
                scoped.stream().map(s -> s.rows().isEmpty() ? null : s.newest()).toList(), scoped.size(), now, "devices");
        List<String> notices = new ArrayList<>();
        if (scoped.isEmpty()) {
            notices.add("NO EVIDENCE: no firewall or management server is registered, so administrator accounts are UNKNOWN.");
        }
        boolean cpManagement = scoped.stream().anyMatch(s -> "check_point".equals(s.device().vendorHint())
                && "management_server".equals(s.device().role()));
        if (cpManagement) {
            notices.add("Check Point management administrators (the accounts of the management database) are not part of this "
                    + "report yet: a separate read is pending. Check Point rows are Gaia operating-system users.");
        }
        return ReportBuilder.document(ctx, List.of(plane), notices, List.of(summary(scoped, covered, uncovered, all, plane),
                accounts(scoped, covered, all, plane)));
    }

    static boolean inScope(DeviceSummaryRecord d) {
        return SCOPE_VENDORS.contains(d.vendorHint()) && ("gateway".equals(d.role()) || "management_server".equals(d.role()));
    }

    static String kind(DeviceSummaryRecord d) {
        return com.securityexpert.nexus.ui2.service.device.configuration.ConfigurationQueryService.deviceKind(d.role(),
                d.vendorHint());
    }

    private static String sortKey(DeviceSummaryRecord d) {
        return d.observedHostname().orElse(d.deviceId()).toLowerCase(Locale.ROOT);
    }

    // ---- summary --------------------------------------------------------------------------------------------

    private static Section summary(List<Scoped> scoped, List<Scoped> covered, List<Scoped> uncovered,
            List<StoredAdminAccount> all, PlaneAsOf plane) {
        long local = all.stream().filter(a -> DeviceAdminAccount.AUTH_LOCAL.equals(a.account().authSource())).count();
        long remote = all.stream().filter(a -> a.account().remote()).count();
        long authUnknown = all.size() - local - remote;
        long noFactor = all.stream().filter(a -> DeviceAdminAccount.NO.equals(a.account().twoFactor())).count();
        long factor = all.stream().filter(a -> DeviceAdminAccount.YES.equals(a.account().twoFactor())).count();
        long factorUnknown = all.size() - noFactor - factor;
        boolean none = scoped.isEmpty();
        List<Kpi> kpis = List.of(
                new Kpi("Devices in scope (firewalls and management servers)", Integer.toString(scoped.size()), none ? "UNKNOWN" : "INFO"),
                new Kpi("Devices with account data", Integer.toString(covered.size()), none ? "UNKNOWN" : "OK"),
                new Kpi("Devices without account data", Integer.toString(uncovered.size()),
                        none ? "UNKNOWN" : uncovered.isEmpty() ? "OK" : "UNKNOWN"),
                new Kpi("Administrator accounts", Integer.toString(all.size()), "INFO"),
                new Kpi("Local accounts", Long.toString(local), "INFO"),
                new Kpi("Remote-authenticated accounts", Long.toString(remote), "INFO"),
                new Kpi("Accounts with unknown authentication source", Long.toString(authUnknown), authUnknown > 0 ? "UNKNOWN" : "OK"),
                new Kpi("Accounts known to have no second factor", Long.toString(noFactor), noFactor > 0 ? "WARN" : "OK"),
                new Kpi("Accounts with a second factor", Long.toString(factor), "INFO"),
                new Kpi("Accounts where the second factor is not reported", Long.toString(factorUnknown),
                        factorUnknown > 0 ? "UNKNOWN" : "OK"));

        // Accounts per role: vendor and role, most accounts first.
        Map<String, Long> perRole = new TreeMap<>();
        for (StoredAdminAccount a : all) {
            perRole.merge(ReportBuilder.vendorLabel(a.vendor()) + "\u0000" + a.account().role(), 1L, Long::sum);
        }
        List<List<Cell>> roleRows = new ArrayList<>();
        perRole.entrySet().stream().sorted(Map.Entry.<String, Long>comparingByValue().reversed()
                .thenComparing(Map.Entry.comparingByKey())).forEach(e -> {
            String[] parts = e.getKey().split("\u0000", 2);
            roleRows.add(List.of(Cell.text(parts[0]), Cell.text(parts[1]), Cell.number(e.getValue())));
        });

        Map<String, Long> perAuth = new TreeMap<>();
        for (StoredAdminAccount a : all) perAuth.merge(a.account().authSource(), 1L, Long::sum);
        List<List<Cell>> authRows = new ArrayList<>();
        perAuth.forEach((k, v) -> authRows.add(List.of(Cell.text(k), Cell.number(v))));

        List<List<Cell>> gapRows = new ArrayList<>();
        for (Scoped s : uncovered) {
            gapRows.add(List.of(ReportBuilder.device(s.device(), s.device().deviceId()),
                    Cell.text(ReportBuilder.vendorLabel(s.device().vendorHint())), Cell.text(s.kind()),
                    Cell.status(reasonCode(s)), Cell.text(reasonText(s))));
        }
        return new Section("summary", "Summary", List.of(plane), kpis, List.of(
                new Table("devices_without_data", "Devices without account data",
                        ReportBuilder.columns("device", "Device", "vendor", "Vendor", "kind", "Kind", "reason_code", "Reason",
                                "reason", "Explanation"),
                        gapRows, "Every device in scope has stored account data."),
                new Table("per_role", "Accounts per role or profile",
                        ReportBuilder.columns("vendor", "Vendor", "role", "Role or profile", "accounts", "Accounts"), roleRows,
                        "No administrator account is stored yet."),
                new Table("per_auth_source", "Accounts per authentication source",
                        ReportBuilder.columns("auth_source", "Authentication source", "accounts", "Accounts"), authRows,
                        "No administrator account is stored yet.")),
                List.of("Local and remote are the authentication sources the configuration states; REMOTE means a remote "
                                + "server authenticates the account while the configuration does not name the protocol.",
                        "A second factor is counted only where the vendor's configuration states it. A FortiGate account with "
                                + "no two-factor line is UNKNOWN, not 'no': the stored output omits default values.",
                        "Accounts come from stored configuration text. Passwords, hashes, keys and real names are never read."));
    }

    static String reasonCode(Scoped s) {
        String vendor = s.device().vendorHint();
        boolean parsed = "gateway".equals(s.device().role())
                || "management_server".equals(s.device().role()) && ("check_point".equals(vendor) || "palo_alto".equals(vendor));
        if (!parsed) return "VENDOR NOT PARSED";
        if (s.configuredAt() == null) return "NOT COLLECTED";
        return "NOT STORED YET";
    }

    static String reasonText(Scoped s) {
        String code = reasonCode(s);
        String suffix = "check_point".equals(s.device().vendorHint()) && "management_server".equals(s.device().role())
                ? " Check Point management administrators are pending the next lane." : "";
        return switch (code) {
            case "VENDOR NOT PARSED" -> "This kind of device has no account parser yet." + suffix;
            case "NOT COLLECTED" -> "No configuration has been collected for this device yet." + suffix;
            default -> "Its configuration was collected but holds no stored account data: it was collected before account "
                    + "parsing existed, or its account section was not recognised. The next collection refreshes it." + suffix;
        };
    }

    // ---- accounts -------------------------------------------------------------------------------------------

    private static Section accounts(List<Scoped> scoped, List<Scoped> covered, List<StoredAdminAccount> all, PlaneAsOf plane) {
        List<List<Cell>> rows = new ArrayList<>();
        for (Scoped s : covered) {
            for (StoredAdminAccount a : s.rows()) {
                DeviceAdminAccount acc = a.account();
                rows.add(List.of(ReportBuilder.device(s.device(), s.device().deviceId()),
                        Cell.text(ReportBuilder.vendorLabel(s.device().vendorHint())), Cell.text(s.kind()),
                        Cell.principal(acc.accountName()), Cell.text(acc.role()), Cell.text(acc.authSource()),
                        Cell.status(acc.twoFactor()), Cell.status(acc.publicKey()), Cell.status(acc.passwordSet()),
                        Cell.accountDetail(acc.detail().isEmpty() ? "-" : acc.detail()), Cell.time(a.collectedAt()),
                        Cell.status(a.enabled())));
            }
        }
        return new Section("accounts", "Administrator accounts by device", List.of(plane), List.of(
                new Kpi("Accounts listed", Integer.toString(all.size()), "INFO")), List.of(new Table("accounts",
                "Administrator accounts (one row per account, grouped by device)",
                ReportBuilder.columns("device", "Device", "vendor", "Vendor", "kind", "Kind", "account", "Account",
                        "role", "Role or profile", "auth_source", "Authentication source", "two_factor", "Second factor",
                        "public_key", "Public key configured", "password", "Password configured", "detail", "Detail",
                        "collected", "Source configuration collected", "enabled", "Enabled"),
                rows, "No administrator account is stored yet.")),
                List.of("YES, NO and UNKNOWN are the configuration's own statement: UNKNOWN means it does not say, never 'no'.",
                        "Enabled is NO only for a Check Point Gaia user whose shell is /sbin/nologin; it is UNKNOWN everywhere "
                                + "else, because the stored configuration does not state it."));
    }
}
