package com.securityexpert.nexus.ui2.persistence.device.configuration;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

import org.jooq.DSLContext;
import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/** jOOQ-backed {@link DeviceAdminAccountRepository} (migration V287). */
public final class JooqDeviceAdminAccountRepository implements DeviceAdminAccountRepository {

    private static final String COLUMNS = "device_id, vendor, source, account_name, role_profile, auth_source, two_factor, "
            + "public_key, password_set, detail, collected_at";

    private final TransactionBoundary transactionBoundary;
    private final AuditedTransactionBoundary auditedTransactionBoundary;

    public JooqDeviceAdminAccountRepository(TransactionBoundary transactionBoundary) {
        this.transactionBoundary = Objects.requireNonNull(transactionBoundary, "transactionBoundary");
        this.auditedTransactionBoundary = new AuditedTransactionBoundary(transactionBoundary);
    }

    @Override
    public void replace(String deviceId, String vendor, AdminAccountSnapshot snapshot, Instant collectedAt,
            String actorFingerprint, String actionId) {
        Objects.requireNonNull(deviceId, "deviceId");
        Objects.requireNonNull(vendor, "vendor");
        Objects.requireNonNull(snapshot, "snapshot");
        Objects.requireNonNull(collectedAt, "collectedAt");
        auditedTransactionBoundary.inTransaction(actorFingerprint, actionId, dsl -> {
            dsl.execute("delete from device_admin_account where device_id = {0} and source = {1}", deviceId, snapshot.source());
            for (DeviceAdminAccount a : snapshot.accounts()) {
                dsl.execute("insert into device_admin_account(account_id, device_id, vendor, source, account_name, "
                        + "role_profile, auth_source, two_factor, public_key, password_set, detail, collected_at) "
                        + "values ({0}, {1}, {2}, {3}, {4}, {5}, {6}, {7}, {8}, {9}, {10}, {11})",
                        UUID.randomUUID().toString(), deviceId, vendor, snapshot.source(), a.accountName(), a.role(),
                        a.authSource(), a.twoFactor(), a.publicKey(), a.passwordSet(), a.detail(),
                        Timestamp.from(collectedAt));
            }
            return null;
        });
    }

    @Override
    public List<StoredAdminAccount> listAll() {
        return transactionBoundary.inTransaction(dsl -> read(dsl, "select " + COLUMNS + " from device_admin_account "
                + "order by device_id, source, account_name"));
    }

    @Override
    public List<StoredAdminAccount> listForDevice(String deviceId) {
        return transactionBoundary.inTransaction(dsl -> read(dsl, "select " + COLUMNS + " from device_admin_account "
                + "where device_id = {0} order by source, account_name", deviceId));
    }

    private static List<StoredAdminAccount> read(DSLContext dsl, String sql, Object... bindings) {
        List<StoredAdminAccount> out = new ArrayList<>();
        for (Record r : dsl.fetch(sql, bindings)) {
            out.add(new StoredAdminAccount(r.get("device_id", String.class), r.get("vendor", String.class),
                    r.get("source", String.class),
                    new DeviceAdminAccount(r.get("account_name", String.class), r.get("role_profile", String.class),
                            r.get("auth_source", String.class), r.get("two_factor", String.class),
                            r.get("public_key", String.class), r.get("password_set", String.class),
                            r.get("detail", String.class)),
                    r.get("collected_at", Timestamp.class).toInstant()));
        }
        return List.copyOf(out);
    }
}
