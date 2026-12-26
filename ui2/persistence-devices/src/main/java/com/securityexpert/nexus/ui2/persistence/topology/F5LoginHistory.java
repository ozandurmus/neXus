package com.securityexpert.nexus.ui2.persistence.topology;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * What the ended F5 confirm and read jobs say about logins (F5_REGULAR_READ_CONTRACT_2026_12_25.md 4.3): per unit, and
 * per run started by a bulk action or a schedule. Stored state only; a credential reference never leaves a query. Only a
 * refused login ({@code AUTH_FAILED}) counts against a unit or an account; a unit that could not be reached says nothing.
 */
public interface F5LoginHistory {

    /** The idempotency-key suffix of a job that a bulk action ({@code :bulk:<run>}) or a schedule started. */
    Pattern RUN_SUFFIX = Pattern.compile(":(?:bulk|scheduled):[A-Za-z0-9-]{8,40}$");

    /** The form of a bulk run id. */
    Pattern RUN_ID = Pattern.compile("[A-Za-z0-9-]{8,40}");

    /** The unit's own newest login: refused or not, and when it last logged in. */
    record Unit(boolean lastLoginRefused, Optional<Instant> lastLoginAt) {
        public static final Unit NEVER = new Unit(false, Optional.empty());
    }

    /**
     * The other jobs of one run that used one credential reference.
     *
     * @param loggedIn how many of them logged in
     * @param refusedOtherUnits how many other units were refused
     */
    record Run(int loggedIn, int refusedOtherUnits) {
    }

    /** By device id; a unit with no login that was accepted or refused is absent. */
    Map<String, Unit> units();

    default Unit unit(String deviceId) {
        return units().getOrDefault(deviceId, Unit.NEVER);
    }

    /** The run of this job; empty when a person started this one job by itself. */
    Optional<Run> run(String jobId, String credentialReferenceId);

    /** Nothing is known and no job belongs to a run. */
    F5LoginHistory NONE = new F5LoginHistory() {
        @Override
        public Map<String, Unit> units() {
            return Map.of();
        }

        @Override
        public Optional<Run> run(String jobId, String credentialReferenceId) {
            return Optional.empty();
        }
    };

    static F5LoginHistory of(TransactionBoundary transactions, List<String> loginJobTypes) {
        Objects.requireNonNull(transactions, "transactions");
        String types = String.join(",", loginJobTypes);
        // Step 0 of these jobs is the login.
        String loggedIn = "exists (select 1 from job_step_attempt a where a.job_id = j.job_id and a.step_index = 0 "
                + "and a.matched_expectation)";
        return new F5LoginHistory() {
            @Override
            public Map<String, Unit> units() {
                return transactions.inTransaction(db -> {
                    Map<String, Unit> units = new HashMap<>();
                    db.fetch("select j.target_device_id::text as unit, j.finished_at, "
                            + "coalesce(j.terminal_reason = 'AUTH_FAILED', false) as refused from jobs j "
                            + "where j.job_type = any(string_to_array(?, ',')) and j.target_device_id is not null "
                            + "and j.finished_at is not null and (j.terminal_reason = 'AUTH_FAILED' or " + loggedIn + ") "
                            + "order by j.finished_at", types).forEach(r -> {
                                String unit = r.get("unit", String.class);
                                boolean refused = r.get("refused", Boolean.class);
                                Optional<Instant> at = refused ? units.getOrDefault(unit, Unit.NEVER).lastLoginAt()
                                        : Optional.of(r.get("finished_at", OffsetDateTime.class).toInstant());
                                units.put(unit, new Unit(refused, at));
                            });
                    return units;
                });
            }

            @Override
            public Optional<Run> run(String jobId, String credentialReferenceId) {
                return transactions.inTransaction(db -> {
                    var own = db.fetchOne("select idempotency_key, target_device_id::text as unit from jobs where job_id = ?",
                            jobId);
                    String key = own == null ? null : own.get("idempotency_key", String.class);
                    Matcher suffix = key == null ? null : RUN_SUFFIX.matcher(key);
                    if (suffix == null || !suffix.find()) {
                        return Optional.<Run>empty();
                    }
                    String unit = own.get("unit", String.class);
                    int[] accepted = {0};
                    Set<String> refused = new HashSet<>();
                    db.fetch("select j.target_device_id::text as unit, "
                            + "coalesce(j.terminal_reason = 'AUTH_FAILED', false) as refused, " + loggedIn + " as logged_in "
                            + "from jobs j join devices d on d.device_id = j.target_device_id "
                            + "where j.job_type = any(string_to_array(?, ',')) and d.credential_reference_id = ? "
                            + "and j.job_id <> ? and j.idempotency_key like ?",
                            types, credentialReferenceId, jobId, "%" + suffix.group()).forEach(r -> {
                                if (r.get("logged_in", Boolean.class)) accepted[0]++;
                                if (r.get("refused", Boolean.class)) refused.add(r.get("unit", String.class));
                            });
                    refused.remove(unit);
                    return Optional.of(new Run(accepted[0], refused.size()));
                });
            }
        };
    }
}
