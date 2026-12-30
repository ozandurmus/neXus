package com.securityexpert.nexus.ui2.persistence.device.configuration;

import java.time.Instant;

/** One stored {@code device_admin_account} row: the account, the device it belongs to and when its source was collected. */
public record StoredAdminAccount(String deviceId, String vendor, String source, DeviceAdminAccount account,
        Instant collectedAt) {

    /**
     * Whether the stored configuration states that the account may log in: {@link DeviceAdminAccount#NO} or
     * {@link DeviceAdminAccount#UNKNOWN}. No parsed source writes a positive "enabled" statement, so YES is never derived
     * (a missing field is not "enabled"; a lockout is runtime state).
     *
     * <p>Only Check Point Gaia has a citable disabling value: the Gaia Administration Guide (R80.40 and R81.20, Gaia Clish,
     * Users, "Login Shells") says of {@code /sbin/nologin}: "User is not allowed to log in to Gaia." {@code /usr/bin/scponly}
     * still accepts SCP and stays UNKNOWN.</p>
     */
    public String enabled() {
        if (AdminAccountSnapshot.GAIA_USER.equals(source)) {
            for (String pair : account.detail().split(";")) {
                if (pair.strip().equals("shell=/sbin/nologin")) return DeviceAdminAccount.NO;
            }
        }
        return DeviceAdminAccount.UNKNOWN;
    }
}
