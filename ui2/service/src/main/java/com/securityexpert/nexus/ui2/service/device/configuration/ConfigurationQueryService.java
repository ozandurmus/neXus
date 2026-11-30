package com.securityexpert.nexus.ui2.service.device.configuration;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.configuration.ConfigurationReadKind;
import com.securityexpert.nexus.ui2.persistence.device.configuration.ConfigurationRun;
import com.securityexpert.nexus.ui2.persistence.device.configuration.ConfigurationRunView;
import com.securityexpert.nexus.ui2.persistence.device.configuration.DeviceConfigurationRepository;
import com.securityexpert.nexus.ui2.configuration.FortiGateConfigurationAllowlist;

/**
 * {@code GET /devices/{id}/configuration}, {@code GET /devices/{id}/
 * configuration/text} and {@code GET /configuration} (WORKER.md
 * "Service"): a thin read composition over {@link
 * DeviceConfigurationRepository}, mirroring {@code
 * service.device.inventory.InventoryQueryService}'s own shape.
 */
public final class ConfigurationQueryService {

    public sealed interface DeviceConfigurationOutcome {
        record Found(String deviceId, ConfigurationRunView view) implements DeviceConfigurationOutcome {
        }

        record NotFound() implements DeviceConfigurationOutcome {
        }
    }

    /**
     * One list row. {@code clusterMemberRef} lets the screen present the cluster as the unit
     * (design language section 2); {@code projectedSettings} is the latest run's index entry
     * total, so two members' agreement is judged by canonical hash and by count, never by eye.
     */
    public record DeviceListEntry(String deviceId, Optional<String> hostname, String vendor,
            Optional<ConfigurationRun> latestRun, Optional<String> clusterMemberRef) {

        public DeviceListEntry(String deviceId, Optional<String> hostname, String vendor, Optional<ConfigurationRun> latestRun) {
            this(deviceId, hostname, vendor, latestRun, Optional.empty());
        }

        public int projectedSettings() {
            return latestRun.map(run -> run.index().stream().mapToInt(e -> e.entryCount()).sum()).orElse(0);
        }
    }

    /** One device's stored administrator accounts (V287), with what a list or the device screen shows beside them. */
    public record DeviceAdminAccounts(String deviceId, Optional<String> hostname, String vendor,
            Optional<String> clusterMemberRef, String kind,
            List<com.securityexpert.nexus.ui2.persistence.device.configuration.StoredAdminAccount> accounts) {
    }

    private final DeviceRepository deviceRepository;
    private final DeviceConfigurationRepository deviceConfigurationRepository;
    private com.securityexpert.nexus.ui2.persistence.device.configuration.DeviceAdminAccountRepository adminAccounts;

    public ConfigurationQueryService(DeviceRepository deviceRepository,
            DeviceConfigurationRepository deviceConfigurationRepository) {
        this.deviceRepository = Objects.requireNonNull(deviceRepository, "deviceRepository");
        this.deviceConfigurationRepository =
                Objects.requireNonNull(deviceConfigurationRepository, "deviceConfigurationRepository");
    }

    /** The administrator account store (V287); without it the account routes answer an empty set, never a guess. */
    public ConfigurationQueryService withAdminAccounts(
            com.securityexpert.nexus.ui2.persistence.device.configuration.DeviceAdminAccountRepository repository) {
        this.adminAccounts = repository;
        return this;
    }

    /** What the device screen and the report call a device: a firewall, a Panorama or another management server. */
    public static String deviceKind(String role, String vendor) {
        if ("management_server".equals(role)) return "palo_alto".equals(vendor) ? "Panorama" : "Management server";
        if ("gateway".equals(role)) return "Firewall";
        return "Appliance";
    }

    /** {@code GET /devices/{id}/configuration/admin-accounts}: empty when the device is unknown. */
    public Optional<DeviceAdminAccounts> deviceAdminAccounts(String deviceId) {
        for (DeviceSummaryRecord d : deviceRepository.listAll()) {
            if (d.deviceId().equals(deviceId)) {
                return Optional.of(new DeviceAdminAccounts(d.deviceId(), d.observedHostname(), d.vendorHint(),
                        d.clusterMemberRef(), deviceKind(d.role(), d.vendorHint()),
                        adminAccounts == null ? List.of() : adminAccounts.listForDevice(deviceId)));
            }
        }
        return Optional.empty();
    }

    /** {@code GET /configuration/admin-accounts}: every device that has at least one stored account. */
    public List<DeviceAdminAccounts> allAdminAccounts() {
        if (adminAccounts == null) return List.of();
        Map<String, List<com.securityexpert.nexus.ui2.persistence.device.configuration.StoredAdminAccount>> byDevice =
                new LinkedHashMap<>();
        for (var a : adminAccounts.listAll()) byDevice.computeIfAbsent(a.deviceId(), k -> new java.util.ArrayList<>()).add(a);
        List<DeviceAdminAccounts> out = new java.util.ArrayList<>();
        for (DeviceSummaryRecord d : deviceRepository.listAll()) {
            List<com.securityexpert.nexus.ui2.persistence.device.configuration.StoredAdminAccount> rows = byDevice.get(d.deviceId());
            if (rows != null) {
                out.add(new DeviceAdminAccounts(d.deviceId(), d.observedHostname(), d.vendorHint(), d.clusterMemberRef(),
                        deviceKind(d.role(), d.vendorHint()), List.copyOf(rows)));
            }
        }
        return List.copyOf(out);
    }

    /** 404 when {@code deviceId} is unknown; 200 with an empty view when it has no run yet. */
    public DeviceConfigurationOutcome deviceConfiguration(String deviceId) {
        if (deviceRepository.find(deviceId).isEmpty()) {
            return new DeviceConfigurationOutcome.NotFound();
        }
        return new DeviceConfigurationOutcome.Found(deviceId, deviceConfigurationRepository.findRunView(deviceId));
    }

    /**
     * {@code GET /devices/{id}/configuration/text}: the sanitized configuration text, or empty (404) when there is none.
     * Check Point, FortiGate and Cisco ASA store it on their SHOW_CONFIGURATION run (FortiGate V85, ASA 2026-09-26 --
     * both were missing here, so their Configuration tab said "could not be read"); Palo Alto on ACTIVE/EFFECTIVE_RUNNING.
     */
    public Optional<String> sanitizedText(String deviceId) {
        Optional<DeviceRecord> device = deviceRepository.find(deviceId);
        if (device.isEmpty()) {
            return Optional.empty();
        }
        String vendor = device.get().vendorHint();
        if ("fortinet".equalsIgnoreCase(vendor)) {
            return deviceConfigurationRepository.findLatestRun(deviceId, ConfigurationReadKind.SHOW_CONFIGURATION)
                    .flatMap(ConfigurationRun::sanitizedText).map(text -> FortiGateConfigurationAllowlist.filter(text).text());
        } else if ("check_point".equalsIgnoreCase(vendor) || "cisco_asa".equalsIgnoreCase(vendor)) {
            return deviceConfigurationRepository.findLatestRun(deviceId, ConfigurationReadKind.SHOW_CONFIGURATION)
                    .flatMap(ConfigurationRun::sanitizedText);
        } else if ("palo_alto".equalsIgnoreCase(vendor)) {
            Optional<ConfigurationRun> activeRun = deviceConfigurationRepository.findLatestRun(deviceId, ConfigurationReadKind.ACTIVE);
            if (activeRun.isPresent() && activeRun.get().sanitizedText().isPresent()) {
                return activeRun.get().sanitizedText();
            }
            return deviceConfigurationRepository.findLatestRun(deviceId, ConfigurationReadKind.EFFECTIVE_RUNNING)
                    .flatMap(ConfigurationRun::sanitizedText);
        }
        return Optional.empty();
    }

    /** {@code GET /configuration}: every device, its vendor, and its latest primary run if any. */
    public List<DeviceListEntry> listDevices() {
        List<DeviceSummaryRecord> devices = deviceRepository.listAll();
        List<String> deviceIds = devices.stream().map(DeviceSummaryRecord::deviceId).toList();
        Map<String, ConfigurationRun> latestByDeviceId = new LinkedHashMap<>();
        for (ConfigurationRun run : deviceConfigurationRepository.findLatestRuns(deviceIds)) {
            latestByDeviceId.put(run.deviceId(), run);
        }
        return devices.stream()
                .map(device -> new DeviceListEntry(device.deviceId(), device.observedHostname(), device.vendorHint(),
                        Optional.ofNullable(latestByDeviceId.get(device.deviceId())), device.clusterMemberRef()))
                .toList();
    }
}
