package com.securityexpert.nexus.ui2.persistence.device.configuration;

import java.time.Instant;

/** One stored {@code device_admin_account} row: the account, the device it belongs to and when its source was collected. */
public record StoredAdminAccount(String deviceId, String vendor, String source, DeviceAdminAccount account,
        Instant collectedAt) {
}
