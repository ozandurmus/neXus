package com.securityexpert.nexus.ui2.persistence.device.switchread;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/** {@link SwitchConfigRepository} on PostgreSQL (V445). The table holds collected answers only, so it carries no audit trigger. */
public final class JooqSwitchConfigRepository implements SwitchConfigRepository {

    private final TransactionBoundary transactions;

    public JooqSwitchConfigRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
    }

    @Override
    public List<Version> versions(String deviceId) {
        return transactions.inTransaction(dsl -> dsl.fetch("select version_id, device_id, job_id, artefact_ref, wrapped_data_key, "
                        + "key_id, content_sha256, plaintext_bytes, line_count, first_read_at, last_read_at "
                        + "from switch_config_version where device_id = {0} order by first_read_at desc, version_id desc", deviceId)
                .map(r -> new Version(r.get("version_id", String.class), r.get("device_id", String.class),
                        r.get("job_id", String.class), r.get("artefact_ref", String.class),
                        r.get("wrapped_data_key", byte[].class), r.get("key_id", String.class),
                        r.get("content_sha256", String.class), r.get("plaintext_bytes", Long.class),
                        r.get("line_count", Integer.class), r.get("first_read_at", Timestamp.class).toInstant(),
                        r.get("last_read_at", Timestamp.class).toInstant())));
    }

    @Override
    public void add(Version version) {
        transactions.inTransaction(dsl -> {
            dsl.execute("insert into switch_config_version(version_id, device_id, job_id, artefact_ref, wrapped_data_key, "
                    + "key_id, content_sha256, plaintext_bytes, line_count, first_read_at, last_read_at) "
                    + "values ({0}, {1}, {2}, {3}, {4}, {5}, {6}, {7}, {8}, {9}, {10})",
                    version.versionId(), version.deviceId(), version.jobId(), version.artefactRef(), version.wrappedDataKey(),
                    version.keyId(), version.contentSha256(), version.plaintextBytes(), version.lineCount(),
                    Timestamp.from(version.firstReadAt()), Timestamp.from(version.lastReadAt()));
            return null;
        });
    }

    @Override
    public void seenAgain(String versionId, Instant readAt) {
        transactions.inTransaction(dsl -> {
            dsl.execute("update switch_config_version set last_read_at = {0} where version_id = {1}",
                    Timestamp.from(readAt), versionId);
            return null;
        });
    }

    @Override
    public void delete(String versionId) {
        transactions.inTransaction(dsl -> {
            dsl.execute("delete from switch_config_version where version_id = {0}", versionId);
            return null;
        });
    }

    @Override
    public Optional<LastJob> lastJob(String deviceId, List<String> jobTypes) {
        return transactions.inTransaction(dsl -> dsl.fetch("select job_type, state, terminal_reason from jobs "
                        + "where target_device_id = {0} and job_type = any(string_to_array({1}, ',')) "
                        + "order by submitted_at desc limit 1", deviceId, String.join(",", jobTypes))
                .stream().findFirst().map(r -> new LastJob(r.get("job_type", String.class), r.get("state", String.class),
                        Optional.ofNullable(r.get("terminal_reason", String.class)))));
    }

    @Override
    public int registeredSwitches() {
        return transactions.inTransaction(dsl -> dsl.fetchOne(
                "select count(*)::int as n from devices where vendor_hint = 'cisco_nxos'").get("n", Integer.class));
    }
}
