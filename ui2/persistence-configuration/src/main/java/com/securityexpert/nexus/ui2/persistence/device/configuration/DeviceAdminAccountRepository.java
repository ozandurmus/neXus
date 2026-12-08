package com.securityexpert.nexus.ui2.persistence.device.configuration;

import java.time.Instant;
import java.util.List;

/** {@code device_admin_account} persistence (migration V287; Administrator accounts report ADM-01, PO 2026-11-30). */
public interface DeviceAdminAccountRepository {

    /**
     * Replaces the device's rows of {@code snapshot.source()} with {@code snapshot.accounts()} in one audited
     * transaction. Rows of any other source of the device are untouched.
     */
    void replace(String deviceId, String vendor, AdminAccountSnapshot snapshot, Instant collectedAt, String actorFingerprint,
            String actionId);

    /** Every stored account of every device, ordered by device, source and account name. */
    List<StoredAdminAccount> listAll();

    /** The stored accounts of one device, ordered by source and account name. */
    List<StoredAdminAccount> listForDevice(String deviceId);
}
