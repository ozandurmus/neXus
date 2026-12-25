package com.securityexpert.nexus.ui2.persistence.topology;

import java.util.List;
import java.util.Objects;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * Which F5 jobs hold a credential reference right now: every one of them sends that account's password
 * (F5_REGULAR_READ_CONTRACT_2026_12_25.md 4.3). Stored state only; the reference never leaves the query.
 */
@FunctionalInterface
public interface F5LoginRuns {

    /**
     * Whether a job of one of {@code jobTypes} in one of {@code states}, other than {@code exceptJobId} (null: none), targets
     * a unit that has this credential reference.
     */
    boolean active(String credentialReferenceId, String exceptJobId, List<String> jobTypes, List<String> states);

    static F5LoginRuns of(TransactionBoundary transactions) {
        Objects.requireNonNull(transactions, "transactions");
        return (credentialReferenceId, exceptJobId, jobTypes, states) -> transactions.inTransaction(db -> db.fetchOne(
                "select 1 from jobs j join devices d on d.device_id = j.target_device_id "
                        + "where j.job_type = any(string_to_array(?, ',')) and j.state = any(string_to_array(?, ',')) "
                        + "and j.job_id <> ? and d.credential_reference_id = ? limit 1",
                String.join(",", jobTypes), String.join(",", states), exceptJobId == null ? "" : exceptJobId,
                credentialReferenceId) != null);
    }
}
