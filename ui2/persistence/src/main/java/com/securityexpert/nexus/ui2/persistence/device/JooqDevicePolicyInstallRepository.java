package com.securityexpert.nexus.ui2.persistence.device;

import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

public final class JooqDevicePolicyInstallRepository implements DevicePolicyInstallRepository {

    private static final String COLUMNS = "device_id, policy_name, installed_at_text, installed_at, source_read, observed_at";
    /** A row that holds virtual-system reads only (V503) says nothing about the device's own policy. */
    private static final String OWN_POLICY_READ = "(policy_name is not null or installed_at_text is not null)";

    private final TransactionBoundary transactionBoundary;

    public JooqDevicePolicyInstallRepository(TransactionBoundary transactionBoundary) {
        this.transactionBoundary = Objects.requireNonNull(transactionBoundary, "transactionBoundary");
    }

    @Override
    public void record(DevicePolicyInstall install) {
        if (install.isEmpty()) {
            return;
        }
        transactionBoundary.inTransaction(dsl -> dsl.execute(
                "insert into device_policy_install(device_id, policy_name, installed_at_text, installed_at, source_read, observed_at) "
                        + "values ({0}, {1}, {2}, {3}, {4}, now()) on conflict (device_id) do update set "
                        + "policy_name = excluded.policy_name, installed_at_text = excluded.installed_at_text, "
                        + "installed_at = excluded.installed_at, source_read = excluded.source_read, observed_at = now()",
                install.deviceId(), install.policyName().orElse(null), install.installedAtText().orElse(null),
                install.installedAt().map(i -> OffsetDateTime.ofInstant(i, ZoneOffset.UTC)).orElse(null), install.sourceRead()));
    }

    @Override
    public Optional<DevicePolicyInstall> find(String deviceId) {
        return transactionBoundary.inTransaction(dsl -> dsl
                .fetch("select " + COLUMNS + " from device_policy_install where device_id = {0} and " + OWN_POLICY_READ, deviceId)
                .stream().findFirst().map(JooqDevicePolicyInstallRepository::toInstall));
    }

    @Override
    public Map<String, DevicePolicyInstall> findAll() {
        return transactionBoundary.inTransaction(dsl -> {
            Map<String, DevicePolicyInstall> out = new LinkedHashMap<>();
            for (Record r : dsl.fetch("select " + COLUMNS + " from device_policy_install where " + OWN_POLICY_READ)) {
                DevicePolicyInstall p = toInstall(r);
                out.put(p.deviceId(), p);
            }
            return out;
        });
    }

    @Override
    public void recordVirtualSystems(String deviceId, List<VirtualSystemPolicyInstall> reads) {
        transactionBoundary.inTransaction(dsl -> {
            dsl.execute("insert into device_policy_install(device_id, source_read, virtual_system_policies) "
                    + "values ({0}, 'cp_cpstat_policy_vs', '[]'::jsonb) "
                    + "on conflict (device_id) do update set virtual_system_policies = '[]'::jsonb", deviceId);
            for (VirtualSystemPolicyInstall read : reads) {
                dsl.execute("update device_policy_install set virtual_system_policies = virtual_system_policies "
                        + "|| jsonb_build_array(jsonb_build_object('context', cast({1} as text), "
                        + "'policy_name', cast({2} as text), 'installed_at_text', cast({3} as text), "
                        + "'installed_at', cast({4} as timestamptz), 'unknown_reason', cast({5} as text), "
                        + "'observed_at', now(), 'cut_policy_name', cast({6} as text))) where device_id = {0}",
                        deviceId, read.context(), read.policyName().orElse(null), read.installedAtText().orElse(null),
                        read.installedAt().map(i -> OffsetDateTime.ofInstant(i, ZoneOffset.UTC)).orElse(null),
                        read.unknownReason().orElse(null), read.cutPolicyName().orElse(null));
            }
            return null;
        });
    }

    @Override
    public Map<String, List<VirtualSystemPolicyInstall>> findAllVirtualSystems() {
        return transactionBoundary.inTransaction(dsl -> {
            Map<String, List<VirtualSystemPolicyInstall>> out = new LinkedHashMap<>();
            for (Record r : dsl.fetch("select d.device_id, v.context, v.policy_name, v.installed_at_text, v.installed_at, "
                    + "v.unknown_reason, v.observed_at, v.cut_policy_name from device_policy_install d "
                    + "cross join lateral jsonb_to_recordset(d.virtual_system_policies) as v(context text, policy_name text, "
                    + "installed_at_text text, installed_at timestamptz, unknown_reason text, observed_at timestamptz, cut_policy_name text)")) {
                out.computeIfAbsent(r.get("device_id", String.class), k -> new ArrayList<>()).add(new VirtualSystemPolicyInstall(
                        r.get("context", String.class), Optional.ofNullable(r.get("policy_name", String.class)),
                        Optional.ofNullable(r.get("installed_at_text", String.class)),
                        Optional.ofNullable(r.get("installed_at", OffsetDateTime.class)).map(OffsetDateTime::toInstant),
                        Optional.ofNullable(r.get("unknown_reason", String.class)),
                        Optional.ofNullable(r.get("observed_at", OffsetDateTime.class)).map(OffsetDateTime::toInstant),
                        Optional.ofNullable(r.get("cut_policy_name", String.class))));
            }
            return out;
        });
    }

    private static DevicePolicyInstall toInstall(Record r) {
        return new DevicePolicyInstall(r.get("device_id", String.class), Optional.ofNullable(r.get("policy_name", String.class)),
                Optional.ofNullable(r.get("installed_at_text", String.class)),
                Optional.ofNullable(r.get("installed_at", OffsetDateTime.class)).map(OffsetDateTime::toInstant),
                r.get("source_read", String.class),
                Optional.ofNullable(r.get("observed_at", OffsetDateTime.class)).map(OffsetDateTime::toInstant));
    }
}
