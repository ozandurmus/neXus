package com.securityexpert.nexus.ui2.service.device.diagnostic;

import java.util.Map;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.GenericDevices;
import com.securityexpert.nexus.ui2.persistence.diagnostic.GenericDeviceConnectionRepository;
import com.securityexpert.nexus.ui2.persistence.diagnostic.JooqGenericDeviceConnectionRepository;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;
import com.securityexpert.nexus.ui2.service.security.GateChainInterceptor;

import jakarta.servlet.http.HttpServletRequest;

/**
 * The manual connection check of one Generic Device (switch, ACI, NetScaler, F5). It queues the check for the worker: the
 * service contacts no device. In the Operations module, where the other read-only operator actions are.
 */
@RestController
public final class GenericDeviceCheckController {

    private final DeviceRepository devices;
    private final GenericDeviceConnectionRepository connections;

    @Autowired
    public GenericDeviceCheckController(DeviceRepository devices, TransactionBoundary transactions) {
        this(devices, new JooqGenericDeviceConnectionRepository(transactions));
    }

    GenericDeviceCheckController(DeviceRepository devices, GenericDeviceConnectionRepository connections) {
        this.devices = devices;
        this.connections = connections;
    }

    @PostMapping("/api/v2/generic-device-checks/{deviceId}")
    public ResponseEntity<Map<String, Object>> check(@PathVariable String deviceId, HttpServletRequest request) {
        DeviceRecord device = devices.find(deviceId).filter(d -> GenericDevices.isGeneric(d.vendorHint())).orElse(null);
        if (device == null) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("error", "NOT_A_GENERIC_DEVICE"));
        }
        if (device.disabled()) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("error", "DEVICE_DISABLED"));
        }
        String actor = (String) request.getAttribute(GateChainInterceptor.ACTOR_FINGERPRINT_ATTRIBUTE);
        boolean queued = connections.requestCheck(deviceId, actor, ActionRegistry.GENERIC_DEVICE_CHECK);
        return ResponseEntity.status(HttpStatus.ACCEPTED).body(Map.of("outcome", queued ? "REQUESTED" : "ALREADY_REQUESTED"));
    }
}
