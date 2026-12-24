package com.securityexpert.nexus.ui2.service.device;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.DeviceDeclaredNameRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.diagnostic.GenericDeviceConnectionRepository;
import com.securityexpert.nexus.ui2.persistence.diagnostic.JooqGenericDeviceConnectionRepository;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

import jakarta.servlet.http.HttpServletRequest;

/**
 * Generic Devices (PO_DECISION_RECORD_2026_12_24_NETWORK_AND_LOAD_BALANCER_REGULAR_READS.md): switches, ACI, NetScaler
 * and F5 with their connection state. Stored state only, the service contacts no device. The replay viewer gets pseudonyms
 * and no address. The manual check is an operator action and belongs to the Operations module
 * ({@code device.diagnostic.GenericDeviceCheckController}).
 */
@RestController
public final class GenericDeviceController {

    private final DeviceRepository devices;
    private final DeviceDeclaredNameRepository declaredNames;
    private final GenericDeviceConnectionRepository connections;
    private final TopologyNamePseudonymizer names;

    @Autowired
    public GenericDeviceController(DeviceRepository devices, DeviceDeclaredNameRepository declaredNames,
            TransactionBoundary transactions, TopologyNamePseudonymizer names) {
        this(devices, declaredNames, new JooqGenericDeviceConnectionRepository(transactions), names);
    }

    GenericDeviceController(DeviceRepository devices, DeviceDeclaredNameRepository declaredNames,
            GenericDeviceConnectionRepository connections, TopologyNamePseudonymizer names) {
        this.devices = devices;
        this.declaredNames = declaredNames;
        this.connections = connections;
        this.names = names;
    }

    @GetMapping("/api/v2/generic-devices")
    public ResponseEntity<GenericDeviceResponse> list(HttpServletRequest request) {
        boolean masked = PrivacyMaskingResponseBodyAdvice.isReplayViewer(request);
        var states = connections.connections();
        Set<String> pending = connections.pendingRequests();
        var declared = declaredNames.findAll();
        List<Map<String, Object>> rows = new ArrayList<>();
        for (DeviceSummaryRecord device : devices.listGeneric()) {
            String known = device.observedHostname().orElseGet(() -> declared.containsKey(device.deviceId())
                    ? declared.get(device.deviceId()).name() : null);
            var state = states.get(device.deviceId());
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("device_id", device.deviceId());
            row.put("name", masked ? pseudonym(known, device) : known != null ? known : device.managementIp().orElse(null));
            row.put("vendor", device.vendorHint());
            // The summary row does not carry the flag; these lists are short.
            row.put("disabled", devices.find(device.deviceId()).map(DeviceRecord::disabled).orElse(false));
            // Never checked stays UNKNOWN; it is never shown as reachable.
            row.put("connection_state", state == null ? "UNKNOWN" : state.state().name());
            row.put("last_check_result", state == null ? null : state.lastResult().name());
            row.put("last_checked_at", state == null ? null : state.lastCheckedAt().toString());
            row.put("state_changed_at", state == null ? null : state.stateChangedAt().toString());
            row.put("check_requested", pending.contains(device.deviceId()));
            // No regular read of these devices exists yet.
            row.put("last_successful_read_at", null);
            rows.add(row);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("devices", rows);
        body.put("total", rows.size());
        body.put("check_interval_minutes", GenericDeviceConnectionRepository.INTERVAL.toMinutes());
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(new GenericDeviceResponse(masked, body));
    }

    /** The same pseudonym the notification mail uses for the same device. */
    private String pseudonym(String known, DeviceSummaryRecord device) {
        return known == null || known.isBlank() ? names.maskManagedDeviceName(device.deviceId())
                : names.maskDeviceName(known, null, device.deviceId());
    }
}
