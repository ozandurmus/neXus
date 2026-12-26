package com.securityexpert.nexus.ui2.persistence.device.switchread;

import java.util.List;
import java.util.Objects;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * What the stored router jobs say about the registered account (PO_DECISION_RECORD_2026_12_26_ROUTER_READ_COMMANDS.md
 * section 2: a refused login stops the reads of every router of that kind). Stored state only. Step 0 of each login job is
 * the login; a job that did not reach a decision (no connection, closed before the password, changed host key) says nothing.
 */
public interface RouterLoginHold {

    /** The newest login of any router of this kind was refused. */
    boolean held(String vendor);

    /** A login of this job's router kind was refused after the job was submitted: it must not log in. */
    boolean refusedSinceSubmitted(String jobId);

    /** A login job of any router of this kind has not ended. */
    boolean active(String vendor);

    /** Nothing is stored: no hold. */
    RouterLoginHold NONE = new RouterLoginHold() {
        @Override
        public boolean held(String vendor) {
            return false;
        }

        @Override
        public boolean refusedSinceSubmitted(String jobId) {
            return false;
        }

        @Override
        public boolean active(String vendor) {
            return false;
        }
    };

    static RouterLoginHold of(TransactionBoundary transactions, List<String> loginJobTypes, List<String> activeStates) {
        Objects.requireNonNull(transactions, "transactions");
        String types = String.join(",", loginJobTypes);
        String active = String.join(",", activeStates);
        return new RouterLoginHold() {
            @Override
            public boolean held(String vendor) {
                return transactions.inTransaction(db -> db.fetch(
                        "select coalesce(j.terminal_reason = 'AUTH_FAILED', false) as refused from jobs j "
                                + "join devices d on d.device_id = j.target_device_id "
                                + "where j.job_type = any(string_to_array(?, ',')) and d.vendor_hint = ? "
                                + "and j.finished_at is not null and (j.terminal_reason = 'AUTH_FAILED' or exists "
                                + "(select 1 from job_step_attempt a where a.job_id = j.job_id and a.step_index = 0 "
                                + "and a.matched_expectation)) order by j.finished_at desc, j.job_id desc limit 1",
                        types, vendor).stream().findFirst().map(r -> r.get("refused", Boolean.class)).orElse(false));
            }

            @Override
            public boolean refusedSinceSubmitted(String jobId) {
                return transactions.inTransaction(db -> db.fetchOne(
                        "select exists (select 1 from jobs me join devices mine on mine.device_id = me.target_device_id "
                                + "join devices d on d.vendor_hint = mine.vendor_hint "
                                + "join jobs j on j.target_device_id = d.device_id "
                                + "where me.job_id = ? and j.job_id <> me.job_id "
                                + "and j.job_type = any(string_to_array(?, ',')) and j.terminal_reason = 'AUTH_FAILED' "
                                + "and j.finished_at > me.submitted_at) as refused",
                        jobId, types).get("refused", Boolean.class));
            }

            @Override
            public boolean active(String vendor) {
                return transactions.inTransaction(db -> db.fetchOne(
                        "select exists (select 1 from jobs j join devices d on d.device_id = j.target_device_id "
                                + "where j.job_type = any(string_to_array(?, ',')) and d.vendor_hint = ? "
                                + "and j.state = any(string_to_array(?, ','))) as active",
                        types, vendor, active).get("active", Boolean.class));
            }
        };
    }
}
