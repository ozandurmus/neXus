package com.securityexpert.nexus.ui2.worker.rulechange;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.logging.Logger;

import javax.sql.DataSource;

import com.securityexpert.nexus.ui2.jobs.lease.JobLeaseRepository;
import com.securityexpert.nexus.ui2.jobs.lease.PersistenceJobLeaseRepository;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundaryFactory;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobLeaseDao;
import com.securityexpert.nexus.ui2.persistence.runtime.ModuleRuntimeRepository;
import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.platform.OverwatchEnv;
import com.securityexpert.nexus.ui2.platform.logging.MaskingFormatter;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeJob;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeLock;
import com.securityexpert.nexus.ui2.worker.health.WorkerHealth;

/**
 * The {@code ui2-change} program ({@code RULE_CHANGE_JOBS_CONTRACT} section 2; {@code args: [worker, change]}). It has its
 * own database login ({@code ui2_change}), holds its module row in {@code module_runtime_control} and claims the two rule
 * change job types only. With {@code NEXUS_RULE_CHANGE_ENABLED} unset or false it starts, reports healthy and claims
 * nothing.
 */
public final class Ui2ChangeMain {

    private static final Logger LOG = Logger.getLogger(Ui2ChangeMain.class.getName());

    private static final Duration LEASE_DURATION = Duration.ofSeconds(60);
    private static final Duration IDLE_POLL = Duration.ofSeconds(2);

    private Ui2ChangeMain() {
    }

    /** Ui2WorkerMain's entry: its probe server is already running on {@code health}. */
    public static void run(WorkerHealth health) {
        MaskingFormatter.install();
        Map<String, String> env = System.getenv();
        String role = RuleChangeJob.MODULE;
        String dbUrl = required(env, "UI2_DB_URL");
        String dbUsername = fromFile(env, "UI2_DB_APP_USER_FILE");
        String dbPassword = fromFile(env, "UI2_DB_APP_PASSWORD_FILE");
        RuleChangeLock lock = RuleChangeLock.fromValue(
                OverwatchEnv.get(env::get, RuleChangeLock.ENVIRONMENT_VARIABLE));

        DataSource dataSource = TransactionBoundaryFactory.jdbcDataSource(dbUrl, dbUsername, dbPassword);
        TransactionBoundary boundary = TransactionBoundaryFactory.fromDataSource(dataSource);
        ModuleRuntimeRepository runtime = new ModuleRuntimeRepository(boundary);
        String workerId = role + "-" + UUID.randomUUID();
        while (!health.observeHeartbeat(() -> runtime.heartbeat(role, workerId))) {
            try {
                Thread.sleep(2_000L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException("interrupted while waiting for change ownership", e);
            }
        }

        // A rule change is started by a person, at the hour the person chooses: no collection window applies.
        JobLeaseRepository leases = new PersistenceJobLeaseRepository(
                new JooqJobLeaseDao(boundary, new JobWindowPolicy(Clock.systemUTC(), 360)));
        final boolean[] draining = {false};
        RuleChangeClaimLoop loop = new RuleChangeClaimLoop(workerId, lock, leases, new RunNotBuiltExecutor(leases),
                LEASE_DURATION, IDLE_POLL, () -> draining[0])
                .withLiveness(health.register(role));

        var claims = Executors.newSingleThreadExecutor();
        claims.submit(loop::runLoop);

        var scheduled = Executors.newSingleThreadScheduledExecutor();
        scheduled.scheduleWithFixedDelay(() -> {
            try {
                if (!health.observeHeartbeat(() -> runtime.heartbeat(role, workerId))) {
                    health.markDraining();
                    draining[0] = true;
                    loop.requestStop();
                    claims.shutdown();
                }
            } catch (RuntimeException unavailable) {
                LOG.warning("MODULE_HEARTBEAT_UNAVAILABLE");
            }
        }, 10, 10, TimeUnit.SECONDS);
        health.markStarted();

        long drainSeconds = Long.parseLong(OverwatchEnv.getOrDefault(env::get, "UI2_WORKER_DRAIN_SECONDS", "840"));
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            health.markDraining();
            draining[0] = true;
            loop.requestStop();
            claims.shutdown();
            try {
                claims.awaitTermination(drainSeconds, TimeUnit.SECONDS);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
            } finally {
                scheduled.shutdownNow();
                runtime.releaseOwnership(role, workerId);
            }
        }, "rule-change-drain"));

        LOG.info(() -> "ui2_change_started: worker_id=" + workerId + " lock_enabled=" + lock.enabled());
    }

    private static String fromFile(Map<String, String> env, String name) {
        String file = required(env, name);
        try {
            String value = Files.readString(Path.of(file), StandardCharsets.UTF_8).strip();
            if (value.isEmpty()) {
                throw new IllegalStateException("empty secret file from " + name);
            }
            return value;
        } catch (IOException e) {
            throw new IllegalStateException("could not read secret file from " + name, e);
        }
    }

    private static String required(Map<String, String> env, String name) {
        String value = OverwatchEnv.get(env::get, name);
        if (value == null || value.isBlank()) {
            throw new IllegalStateException("missing required environment variable: " + name);
        }
        return value.strip();
    }
}
