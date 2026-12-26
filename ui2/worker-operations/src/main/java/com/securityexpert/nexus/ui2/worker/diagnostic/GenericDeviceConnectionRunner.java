package com.securityexpert.nexus.ui2.worker.diagnostic;

import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

import com.securityexpert.nexus.ui2.jobs.diagnostic.F5BigIpSshMeasurement;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.GenericDevices;
import com.securityexpert.nexus.ui2.persistence.diagnostic.GenericDeviceConnectionRepository;
import com.securityexpert.nexus.ui2.persistence.diagnostic.JooqGenericDeviceConnectionRepository;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository;

/**
 * The connection state check of the Generic Devices in the general worker: every few seconds it takes the devices that are
 * due (an hour since their last check, or a manual request), one at a time, and records the closed result. The state lives
 * in the database, so a restarted worker neither forgets it nor repeats an alert. The alert itself is the notification
 * router's ({@code generic_device_connection}).
 */
public final class GenericDeviceConnectionRunner implements AutoCloseable {

    private static final System.Logger LOG = System.getLogger(GenericDeviceConnectionRunner.class.getName());
    private static final int TICK_SECONDS = 10;
    /** Bounds one pass, so that a store that does not move a device's check time can never spin. */
    private static final int MAX_PER_PASS = 100;

    /** The pinned certificate of an endpoint and the record of a different one. */
    public interface Pins {
        Optional<String> pinned(String address, int port);

        void changed(String address, int port, HttpsCertificateTrustRepository.Certificate certificate);
    }

    private final GenericDeviceConnectionRepository connections;
    private final GenericDeviceProbe probe;
    private final Pins pins;
    private ScheduledExecutorService scheduler;

    public GenericDeviceConnectionRunner(GenericDeviceConnectionRepository connections, GenericDeviceProbe probe, Pins pins) {
        this.connections = Objects.requireNonNull(connections, "connections");
        this.probe = Objects.requireNonNull(probe, "probe");
        this.pins = Objects.requireNonNull(pins, "pins");
    }

    public static GenericDeviceConnectionRunner start(TransactionBoundary transactions, HttpsCertificateTrustRepository trust) {
        GenericDeviceConnectionRunner runner = new GenericDeviceConnectionRunner(
                new JooqGenericDeviceConnectionRepository(transactions), new GenericDeviceProbe(), pins(trust));
        runner.scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "generic-device-check");
            t.setDaemon(true);
            return t;
        });
        runner.scheduler.scheduleWithFixedDelay(runner::tick, TICK_SECONDS, TICK_SECONDS, TimeUnit.SECONDS);
        return runner;
    }

    /** The existing certificate store: the check never pins, it only records a certificate that differs from the pin. */
    static Pins pins(HttpsCertificateTrustRepository trust) {
        return new Pins() {
            @Override public Optional<String> pinned(String address, int port) {
                List<HttpsCertificateTrustRepository.Entry> entries = trust.entries(address, port);
                return entries.stream().filter(e -> "ACTIVE".equals(e.status()))
                        .map(e -> e.certificate().fingerprintSha256()).findFirst();
            }

            @Override public void changed(String address, int port, HttpsCertificateTrustRepository.Certificate certificate) {
                trust.observe(address, port, certificate);
            }
        };
    }

    /** One pass over the due devices, one at a time. */
    void tick() {
        try {
            for (int i = 0; i < MAX_PER_PASS && !Thread.currentThread().isInterrupted(); i++) {
                Optional<GenericDeviceConnectionRepository.Due> due = connections.nextDue();
                if (due.isEmpty()) return;
                check(due.get());
            }
        } catch (RuntimeException e) {
            // The class name only: a message could carry an address.
            LOG.log(System.Logger.Level.WARNING, "[GENERIC_DEVICE_CHECK_FAILED] " + e.getClass().getSimpleName());
        }
    }

    private void check(GenericDeviceConnectionRepository.Due due) {
        boolean overSsh = GenericDevices.SSH_CHECKED_VENDORS.contains(due.vendorHint());
        GenericDeviceProbe.Answer answer;
        try {
            String address = due.addressRef().strip();
            int port = overSsh ? 22 : 443;
            int colon = address.lastIndexOf(':');
            if (colon >= 0) {
                port = Integer.parseInt(address.substring(colon + 1));
                address = address.substring(0, colon);
            }
            // The F5's registered port is its HTTPS one; the read and so the check use SSH on the same address.
            if ("f5_bigip".equals(due.vendorHint())) port = F5BigIpSshMeasurement.SSH_PORT;
            if (overSsh) {
                answer = probe.ssh(address, port);
            } else {
                answer = probe.tls(address, port, pins.pinned(address, port));
                if (answer.changed().isPresent()) pins.changed(address, port, answer.changed().get());
            }
        } catch (IllegalArgumentException malformedAddress) {
            answer = GenericDeviceProbe.Answer.of(GenericDeviceConnectionRepository.Result.NO_ROUTE_OR_REFUSED);
        }
        connections.record(due.deviceId(), answer.result(), due.pickedAt());
    }

    @Override
    public void close() {
        if (scheduler != null) scheduler.shutdownNow();
    }
}
