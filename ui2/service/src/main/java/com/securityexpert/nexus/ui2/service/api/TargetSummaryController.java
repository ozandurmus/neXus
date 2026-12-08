package com.securityexpert.nexus.ui2.service.api;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.service.device.DeviceQueryService;
import com.securityexpert.nexus.ui2.service.overview.OverviewService;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;

/**
 * {@code GET /api/v2/targets/summary} (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 4.5 item 1; action
 * {@code target_summary_read}): the narrow target-picker projection for the Backups and Operations screens, so a role
 * entitled to recovery or operations but not to inventory never needs {@code GET /devices}. One row per device, with no
 * hardware, interface, configuration, platform-fact, address or advisory payload.
 *
 * <p>Row fields: {@code device_id} (opaque), {@code display_name} (the observed hostname, null when none was observed),
 * {@code vendor_hint}, {@code role}, {@code cluster_member_ref}, {@code ha_peer_unconfirmed}, {@code backup_capable}, and
 * the two backup-screen facts the target picker needs to keep its counts and switches ({@code backup_target},
 * {@code enrollment_state}), and the observed HA role with the age of the inventory read it came from ({@code ha_role},
 * {@code inventory_collected_at}) so the Operations cluster list keeps its Active/Standby column and its evidence age. {@code backup_capable} is true when the device is enrolled and its role has a backup method
 * (a gateway, firewall or appliance, or a Check Point, Radware, Blue Coat or Palo Alto management server), or it is already a
 * backup target.</p>
 *
 * <p>The aiview persona (replay viewer) gets the masked projection: each row's name and cluster reference go through the
 * same record masking as the {@code GET /devices} row of the same device, so the pseudonyms match that screen; the
 * {@link TargetSummaryResponse} then passes through the body advice unchanged (masking a pseudonym twice gives another pseudonym).</p>
 */
@RestController
public final class TargetSummaryController {

    /** The body; {@code masked} is true only when every row went through the record masking. */
    public record TargetSummaryResponse(boolean masked, Map<String, Object> body) {
        public TargetSummaryResponse {
            body = Map.copyOf(Objects.requireNonNull(body, "body"));
        }
    }

    private final DeviceQueryService devices;
    private final PrivacyMaskingResponseBodyAdvice masking;
    private OverviewService overviewService;

    public TargetSummaryController(DeviceQueryService devices, PrivacyMaskingResponseBodyAdvice masking) {
        this.devices = devices;
        this.masking = masking;
    }

    /** The latest inventory read per device; absent in narrow test contexts, where every age reads null (not observed). */
    @Autowired(required = false)
    public void setOverviewService(OverviewService overviewService) {
        this.overviewService = overviewService;
    }

    @GetMapping("/api/v2/targets/summary")
    public ResponseEntity<TargetSummaryResponse> summary(HttpServletRequest request) {
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        Map<String, Instant> inventoryAt = overviewService == null ? Map.of() : overviewService.latestInventoryAll();
        List<Map<String, Object>> rows = new ArrayList<>();
        for (DeviceSummaryRecord device : devices.listDevices()) {
            rows.add(row(device, masked, inventoryAt.get(device.deviceId())));
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("targets", rows);
        body.put("total", rows.size());
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(new TargetSummaryResponse(masked, body));
    }

    private Map<String, Object> row(DeviceSummaryRecord device, boolean masked, Instant inventoryCollectedAt) {
        // A masked row keeps no raw name or cluster reference: both come back from the record masking below.
        String name = device.observedHostname().orElse(null);
        String cluster = device.clusterMemberRef().orElse(null);
        if (masked) {
            // The same keys as a GET /devices row, so the record masking picks the same pseudonyms; the address only
            // lets the masking recognise a name that is the address fallback, and never leaves this method.
            Map<String, Object> identity = new LinkedHashMap<>();
            identity.put("device_id", device.deviceId());
            identity.put("hostname", name);
            identity.put("cluster_member_ref", cluster);
            identity.put("management_ip", device.managementIp().orElse(null));
            Object projected = masking.maskObject(identity, null);
            if (!(projected instanceof Map<?, ?> m)) {
                throw new IllegalStateException("target summary masking returned no record");
            }
            name = m.get("hostname") instanceof String s ? s : null;
            cluster = m.get("cluster_member_ref") instanceof String s ? s : null;
        }
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("device_id", device.deviceId());
        row.put("display_name", name);
        row.put("vendor_hint", device.vendorHint());
        row.put("role", device.role());
        row.put("cluster_member_ref", cluster);
        row.put("ha_peer_unconfirmed", device.haPeerUnconfirmed());
        row.put("backup_capable", backupCapable(device));
        row.put("backup_target", device.backupTarget());
        row.put("enrollment_state", device.enrollmentState() == null ? null : device.enrollmentState().name());
        row.put("ha_role", device.observedHaRole().orElse(null));
        row.put("inventory_collected_at", inventoryCollectedAt == null ? null : inventoryCollectedAt.toString());
        return row;
    }

    /** The backup screen's own fleet-row rule (backupCounts.ts {@code isBackupFleetRow}), evaluated on the server. */
    static boolean backupCapable(DeviceSummaryRecord device) {
        if (device.enrollmentState() != DeviceEnrollmentState.ENROLLED) return false;
        if (device.backupTarget()) return true;
        String role = device.role();
        if (role == null || role.equals("gateway") || role.equals("firewall") || role.equals("appliance")) return true;
        return role.equals("management_server")
                && java.util.Set.of("check_point", "radware", "bluecoat", "palo_alto").contains(device.vendorHint());
    }
}
