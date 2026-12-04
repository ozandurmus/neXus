package com.securityexpert.nexus.ui2.worker.failover;

import static com.securityexpert.nexus.ui2.worker.failover.FgtFixtures.*;

import java.lang.reflect.Proxy;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import com.securityexpert.nexus.ui2.jobs.transport.ConnectResult;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectionTarget;
import com.securityexpert.nexus.ui2.jobs.transport.DeviceTransport;
import com.securityexpert.nexus.ui2.jobs.transport.ExecResult;
import com.securityexpert.nexus.ui2.jobs.transport.ExecSpec;
import com.securityexpert.nexus.ui2.jobs.transport.TransportSession;
import com.securityexpert.nexus.ui2.jobs.stepattempt.JobStepAttemptRepository;
import com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFacts;
import com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFactsRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRecord;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.EndpointRecord;
import com.securityexpert.nexus.ui2.persistence.device.HaPairIdentity;
import com.securityexpert.nexus.ui2.persistence.device.HaPairIdentityRepository;
import com.securityexpert.nexus.ui2.platform.DeviceEnrollmentState;

/**
 * A synthetic FortiGate two-member pair on per-unit addresses (Amendment A1): FW-TANGO-01 on 192.0.2.11 (serial SERIAL_A) and
 * FW-TANGO-02 on 192.0.2.12 (serial SERIAL_B). Each address is pinned to its own unit: {@code get system status} answers that
 * unit's own serial whatever its role, and each unit's {@code get system ha status} reports the roles as that unit sees them.
 * No socket, host or device contact.
 */
final class FgtPairFixtures {
    private FgtPairFixtures() {}

    static final String DEV_A = "FW-TANGO-01", DEV_B = "FW-TANGO-02";
    static final String ADDRESS_A = "192.0.2.11", ADDRESS_B = "192.0.2.12";
    static final String CLUSTER = "fgt-ha|0123456789abcdef";
    static final String WRITE = "diagnose sys ha reset-uptime";
    static final String OTHER_SERIAL = "FGT60F0000000009";

    /** The two members swapped: what a unit reports once the other one is primary. */
    static String swapped(String text) {
        return text.replace(SERIAL_A, "@@A@@").replace(SERIAL_B, SERIAL_A).replace("@@A@@", SERIAL_B);
    }

    /** The scripted pair: which unit is primary, when the switch shows, and what each address does after the write. */
    static final class Pair {
        final List<String> commands = new ArrayList<>();
        /** Every command with the device it was sent to ("FW-TANGO-01:get system status"). */
        final List<String> sent = new ArrayList<>();
        /** The serial that is primary now (SERIAL_A unless a test starts from the other direction). */
        String primary = SERIAL_A;
        boolean written;
        String writtenTo;
        int connects, connectsAfterWrite, passesAfterWrite;
        /** The switch becomes visible at this pass after the write (1 = the first pass); 0 never. */
        int settleAtPass = 1;
        /** Connections refused after the write, per device. */
        int unreachableAfterWriteA, unreachableAfterWriteB;
        /** Refuse every connection to this device (before or after the write). */
        String unreachable;
        /** The former primary keeps reporting the old roles after the switch (its view never moves). */
        boolean formerPrimaryStale;
        /** The unit's own HA view on the write's own session already shows the other unit as primary. */
        boolean swappedBeforeWrite;
        /** After the write this device answers with another unit's serial. */
        String identityChangesOn;
        String overrideA = "disable", overrideB = "disable";
        String haMgmt = "enable";
        FgtFixtures.Ha health = FgtFixtures.Ha.ok();
        FgtFixtures.Ha after = FgtFixtures.Ha.ok();
        private int sessionNo;
        private final Map<String, String> sessions = new java.util.HashMap<>();
        private int statusReadsBeforeWrite;

        DeviceTransport transport() {
            return (DeviceTransport) Proxy.newProxyInstance(DeviceTransport.class.getClassLoader(),
                new Class<?>[] {DeviceTransport.class}, (proxy, method, args) -> switch (method.getName()) {
                    case "connect" -> connect((ConnectionTarget) args[0]);
                    case "disconnect" -> null;
                    case "execInteractive" -> exec(sessions.get(((TransportSession) args[0]).sessionId()), ((ExecSpec) args[1]).command());
                    default -> throw new AssertionError(method.getName());
                });
        }
        private ConnectResult connect(ConnectionTarget target) {
            connects++;
            String device = ADDRESS_A.equals(target.host()) ? DEV_A : ADDRESS_B.equals(target.host()) ? DEV_B : null;
            if (device == null) throw new AssertionError("unexpected address");
            if (device.equals(unreachable)) return new ConnectResult.TimedOut("synthetic");
            if (written) {
                connectsAfterWrite++;
                if (device.equals(deviceOf(formerSecondarySerial()))) passesAfterWrite++;
                if (DEV_A.equals(device) && unreachableAfterWriteA-- > 0) return new ConnectResult.TimedOut("synthetic");
                if (DEV_B.equals(device) && unreachableAfterWriteB-- > 0) return new ConnectResult.TimedOut("synthetic");
            }
            String id = device + "#" + (++sessionNo);
            sessions.put(id, device);
            return new ConnectResult.Authenticated(() -> id);
        }
        private String formerSecondarySerial() { return writtenTo == null ? null : SERIAL_A.equals(writtenTo) ? SERIAL_B : SERIAL_A; }
        static String deviceOf(String serial) { return SERIAL_A.equals(serial) ? DEV_A : SERIAL_B.equals(serial) ? DEV_B : null; }
        static String serialOf(String device) { return DEV_A.equals(device) ? SERIAL_A : SERIAL_B; }
        private boolean switched() { return written && settleAtPass > 0 && passesAfterWrite >= settleAtPass; }

        private ExecResult exec(String device, String command) {
            commands.add(command);
            sent.add(device + ":" + command);
            if (command.equals(WRITE)) {
                written = true;
                writtenTo = serialOf(device);
                return new ExecResult.Completed("FGT-SYNTH-1 # ", 0);
            }
            return new ExecResult.Completed(answer(device, command), 0);
        }
        private String answer(String device, String command) {
            String own = serialOf(device);
            switch (command) {
                case "config global": return "FGT-SYNTH-1 (global) # ";
                case "end": return "FGT-SYNTH-1 # ";
                case "get system status": {
                    if (!written) statusReadsBeforeWrite++;
                    String serial = written && device.equals(identityChangesOn) ? OTHER_SERIAL : own;
                    return status(serial, false);
                }
                case "get system ha status": {
                    String current = primary;
                    if (switched()) {
                        boolean stale = formerPrimaryStale && own.equals(writtenTo);
                        if (!stale) current = SERIAL_A.equals(writtenTo) ? SERIAL_B : SERIAL_A;
                    } else if (swappedBeforeWrite && !written && statusReadsBeforeWrite > 2) {
                        // The write session (the third get system status of the run) already sees the other unit as primary.
                        current = SERIAL_A.equals(primary) ? SERIAL_B : SERIAL_A;
                    }
                    String text = (written && switched() ? after : health).text();
                    return SERIAL_A.equals(current) ? text : swapped(text);
                }
                case "show full-configuration system ha":
                    return FgtFixtures.config(DEV_A.equals(device) ? overrideA : overrideB, "enable", "300")
                        .replaceFirst("    set override", "    set ha-mgmt-status " + haMgmt + "\n    set override");
                case "diagnose sys ha checksum cluster": return checksums(true);
                case "diagnose sys ha dump-by group": return dump(1000);
                case "execute ha failover status": return flag(false);
                case "get system performance status": return "Average network usage: 12 / 8 kbps in 1 minute, 11 / 7 kbps in 10 minutes\n"
                    + "Average sessions: 1234 sessions in 1 minute, 1200 sessions in 10 minutes\n";
                case "get system arp": return "Address           Age(min)   Hardware Addr      Interface\n"
                    + "192.0.2.1         0          00:00:5e:00:53:01  port1\n";
                default: throw new AssertionError("unexpected command: " + command);
            }
        }
        long count(String c) { return commands.stream().filter(c::equals).count(); }
    }

    /** The two enrolled devices; the raw-reference rule holds unless {@code corroborated} is false. */
    static DeviceRepository devices(boolean corroborated) {
        return (DeviceRepository) Proxy.newProxyInstance(DeviceRepository.class.getClassLoader(),
            new Class<?>[] {DeviceRepository.class}, (proxy, method, args) -> switch (method.getName()) {
                case "find" -> Optional.of(new DeviceRecord((String) args[0], "gateway", "fortinet", "manual",
                    Instant.EPOCH, false, DeviceEnrollmentState.ENROLLED, false, "credential-ref-" + args[0]));
                case "findEndpointByDeviceId" -> Optional.of(new EndpointRecord((String) args[0], (String) args[0], "ssh_exec",
                    DEV_A.equals(args[0]) ? ADDRESS_A : ADDRESS_B, Instant.EPOCH));
                case "fortigatePairMembers" -> corroborated && CLUSTER.equals(args[0]) ? List.of(DEV_A, DEV_B) : List.of();
                default -> throw new AssertionError(method.getName());
            });
    }

    static DevicePlatformFactsRepository facts() {
        return new DevicePlatformFactsRepository() {
            @Override public Optional<DevicePlatformFacts> find(String deviceId) {
                return Optional.of(new DevicePlatformFacts(deviceId, Optional.of(Pair.serialOf(deviceId)), Optional.empty(), Optional.empty(),
                    Map.of(), Optional.empty(), "synthetic", Optional.empty()));
            }
            @Override public void record(DevicePlatformFacts facts) { throw new AssertionError("no write"); }
            @Override public Map<String, DevicePlatformFacts> findAll() { throw new AssertionError("no listing"); }
        };
    }

    static HaPairIdentityRepository identities(Optional<HaPairIdentity> recorded) {
        return new HaPairIdentityRepository() {
            @Override public Optional<HaPairIdentity.State> observe(String deviceId, String actor) { throw new AssertionError("no observe"); }
            @Override public Optional<HaPairIdentity> find(String clusterMemberRef) { return CLUSTER.equals(clusterMemberRef) ? recorded : Optional.empty(); }
        };
    }
    static HaPairIdentityRepository identities() {
        return identities(Optional.of(new HaPairIdentity(CLUSTER, "fortinet", SERIAL_A, SERIAL_B, HaPairIdentity.State.MATCH)));
    }

    /** Attempt records with distinct indices (the shared step counter of both members must never repeat one). */
    static JobStepAttemptRepository attempts(List<Integer> indices) {
        AtomicInteger counter = new AtomicInteger();
        return (JobStepAttemptRepository) Proxy.newProxyInstance(JobStepAttemptRepository.class.getClassLoader(),
            new Class<?>[] {JobStepAttemptRepository.class}, (proxy, method, args) -> switch (method.getName()) {
                case "findByJobAndStep" -> List.of();
                case "insertPreContact" -> { indices.add((Integer) args[2]); yield "attempt-" + counter.incrementAndGet(); }
                case "markBoundaryCrossed", "writeOutcome" -> true;
                default -> throw new AssertionError(method.getName());
            });
    }
}
