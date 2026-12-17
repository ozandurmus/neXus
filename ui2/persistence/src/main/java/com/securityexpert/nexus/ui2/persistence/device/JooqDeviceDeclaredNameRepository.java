package com.securityexpert.nexus.ui2.persistence.device;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * {@link DeviceDeclaredNameRepository} over the two V401 columns of {@code devices}. Reads select by device ID or every named row
 * only: the declared name is never a lookup key.
 */
public final class JooqDeviceDeclaredNameRepository implements DeviceDeclaredNameRepository {

    private final TransactionBoundary tx;

    public JooqDeviceDeclaredNameRepository(TransactionBoundary tx) {
        this.tx = Objects.requireNonNull(tx, "tx");
    }

    @Override
    public Optional<DeclaredName> find(String deviceId) {
        return tx.inTransaction(dsl -> dsl.fetch("select device_id, declared_name, declared_name_source from devices "
                + "where device_id = {0} and declared_name is not null", deviceId).stream().findFirst()
                .map(JooqDeviceDeclaredNameRepository::toDeclaredName));
    }

    @Override
    public Map<String, DeclaredName> findAll() {
        return tx.inTransaction(dsl -> {
            Map<String, DeclaredName> out = new LinkedHashMap<>();
            for (Record r : dsl.fetch("select device_id, declared_name, declared_name_source from devices "
                    + "where declared_name is not null")) {
                DeclaredName d = toDeclaredName(r);
                out.put(d.deviceId(), d);
            }
            return out;
        });
    }

    private static DeclaredName toDeclaredName(Record r) {
        return new DeclaredName(r.get("device_id", String.class), r.get("declared_name", String.class),
                r.get("declared_name_source", String.class));
    }
}
