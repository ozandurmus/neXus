package com.securityexpert.nexus.ui2.service.policy;

import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

/**
 * When a policy package was last installed, from the rows of the policy installation monitoring. Only a firewall whose own
 * read names the package gives a time: Check Point the install time, Palo Alto the last commit on the firewall.
 */
@Service
public class PolicyLastInstall implements RuleTrafficStart {

    public static final String BASIS_POLICY_INSTALL = "POLICY_INSTALL";
    public static final String BASIS_LAST_COMMIT = "LAST_COMMIT";
    private static final Duration SAME_INSTALL = Duration.ofMinutes(60);

    public record Gateway(String hostname, String installedAt, String state, String reason) {
    }

    /** {@code warning} is null exactly when {@code crossChecked}. */
    public record Install(Instant lastInstall, String basis, boolean crossChecked, String warning, List<Gateway> gateways) {
    }

    private final PolicyInstallMonitoringService monitoring;

    @Autowired
    public PolicyLastInstall(PolicyInstallMonitoringService monitoring) {
        this.monitoring = monitoring;
    }

    /** One entry for every id, from one read of the monitoring rows. */
    public Map<String, Install> of(Set<String> policyIds) {
        Map<String, List<Map<String, Object>>> rows = new HashMap<>();
        if (!policyIds.isEmpty()) {
            for (var row : monitoring.rowsForPackages(policyIds)) {
                rows.computeIfAbsent(String.valueOf(row.get("package_id")), id -> new ArrayList<>()).add(row);
            }
        }
        Map<String, Install> installs = new HashMap<>();
        for (String id : policyIds) installs.put(id, derive(rows.getOrDefault(id, List.of())));
        return installs;
    }

    @Override
    public Optional<Instant> lastInstall(String policyId) {
        return Optional.ofNullable(of(Set.of(policyId)).get(policyId).lastInstall());
    }

    /** {@code rows}: the monitoring rows of one policy package. */
    static Install derive(List<Map<String, Object>> rows) {
        List<Gateway> gateways = new ArrayList<>();
        List<Instant> confirmed = new ArrayList<>();
        List<Instant> unjudged = new ArrayList<>();
        boolean paloAlto = false;
        int unconfirmed = 0, otherPackage = 0, virtualSystems = 0;
        for (var row : rows) {
            String state = text(row.get("state")), reason = text(row.get("reason"));
            boolean pan = PolicyInstallMonitoringService.VENDOR_PALO_ALTO.equals(row.get("vendor"));
            paloAlto |= pan;
            // A virtual system without a value of its own: no time on its row is ever shown or used.
            boolean virtual = virtualSystemWithoutValue(reason);
            Instant at = virtual ? null : instant(row.get("installed_at"));
            String reported = text(row.get("policy_name")), packageName = text(row.get("package_name"));
            boolean other = !virtual && runsAnotherPackage(reported, packageName);
            gateways.add(new Gateway(text(row.get("hostname")), at == null ? null : at.toString(), state, reason));
            // A Check Point gateway's own read that names the package gives the time, whatever the state says: its
            // UNKNOWN there only means that the package's last change is not known.
            boolean confirms = pan
                    ? !other && (PolicyInstallMonitoringService.STATE_INSTALLED.equals(state)
                            || PolicyInstallMonitoringService.STATE_OUT_OF_DATE.equals(state))
                    : reported != null && !reported.isBlank() && reported.trim().equals(packageName);
            if (!virtual && at != null && confirms) {
                confirmed.add(at);
                continue;
            }
            unconfirmed++;
            if (virtual) virtualSystems++;
            else if (other) otherPackage++;
            else if (pan && at != null && PolicyInstallMonitoringService.STATE_UNKNOWN.equals(state)) unjudged.add(at);
        }
        List<Instant> times = confirmed.isEmpty() ? unjudged : confirmed;
        Instant last = times.stream().max(Instant::compareTo).orElse(null);
        boolean crossChecked = !rows.isEmpty() && unconfirmed == 0
                && Duration.between(Collections.min(confirmed), last).compareTo(SAME_INSTALL) <= 0;
        String warning = null;
        if (!crossChecked) {
            if (virtualSystems > 0) {
                warning = "A virtual system's own install time is not known.";
            } else if (last == null) {
                warning = otherPackage > 0 && otherPackage == rows.size()
                        ? "The firewalls run another package, so no install time is known."
                        : "No install time is known for this package.";
            } else if (otherPackage > 0) {
                warning = otherPackage + " of " + rows.size() + " firewalls run another package and do not confirm this time.";
            } else if (unconfirmed > 0) {
                warning = unconfirmed + " of " + rows.size() + " firewalls do not confirm this time.";
            } else {
                warning = "The install times of the firewalls differ by more than 60 minutes.";
            }
        }
        String basis = last == null ? null : paloAlto ? BASIS_LAST_COMMIT : BASIS_POLICY_INSTALL;
        return new Install(last, basis, crossChecked, warning, List.copyOf(gateways));
    }

    /**
     * The monitoring's reasons for a virtual system that has no value: not tied, not read, members differ, read failed,
     * or a cut policy name that no one package could be tied to.
     */
    private static boolean virtualSystemWithoutValue(String reason) {
        return reason != null && (reason.equals(PolicyInstallMonitoringService.REASON_VIRTUAL_SYSTEM_NOT_TIED)
                || reason.startsWith(PolicyInstallMonitoringService.REASON_VIRTUAL_SYSTEM_NOT_READ)
                || reason.equals(PolicyInstallMonitoringService.REASON_VIRTUAL_SYSTEM_MEMBERS_DIFFER)
                || reason.startsWith(PolicyInstallMonitoringService.REASON_VIRTUAL_SYSTEM_READ_FAILED)
                || reason.startsWith(PolicyInstallMonitoringService.REASON_VIRTUAL_SYSTEM_NAME_CUT));
    }

    private static boolean runsAnotherPackage(String reported, String packageName) {
        String name = reported == null ? "" : reported.trim();
        return !name.isEmpty() && !"-".equals(name) && !"none".equalsIgnoreCase(name) && !name.equals(packageName);
    }

    private static String text(Object value) {
        return value == null ? null : value.toString();
    }

    private static Instant instant(Object value) {
        if (value == null) return null;
        try {
            return Instant.parse(value.toString());
        } catch (DateTimeParseException unreadable) {
            return null;
        }
    }
}
