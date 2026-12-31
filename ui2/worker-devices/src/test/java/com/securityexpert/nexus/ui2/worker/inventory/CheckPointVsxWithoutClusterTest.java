package com.securityexpert.nexus.ui2.worker.inventory;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.capability.CheckPointCommand;
import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.executor.JobOutcome;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectionTarget;
import com.securityexpert.nexus.ui2.persistence.device.DeviceConfirmFacts;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryHaFact;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;

/**
 * A VSX gateway without clustering reads its virtual systems' interfaces with {@code fw getifs}; every other case keeps
 * the cluster member read and never sends it (on a member it returns internal VSX addresses).
 */
class CheckPointVsxWithoutClusterTest {

    private static final String JOB_ID = "job-vsx-1";
    private static final long LEASE_EPOCH = 2L;
    private static final String DEVICE_ID = "device-vsx-1";
    private static final String VS_GETIFS = CheckPointCommand.PREFIX + "vsenv 2 && fw getifs";
    private static final String NO_CLUSTER = "This machine is not defined as a part of any Cluster.\n";
    private static final String TOKEN = InventoryRun.CP_VS_WITHOUT_INTERFACES_PREFIX;

    private record Read(ScriptedCheckPointInventoryTransport transport, InventoryRun run) {

        InventoryContext virtualSystem() {
            return run.contexts().stream().filter(c -> "2".equals(c.context())).findFirst().orElseThrow();
        }

        boolean sentGetifs() {
            return transport.commands.stream().anyMatch(c -> c.contains("vsenv 2 && fw getifs"));
        }
    }

    private static InventoryJobExecutorFakes.FakeDeviceRepository noClusterKnown() {
        return new InventoryJobExecutorFakes.FakeDeviceRepository();
    }

    private static DeviceConfirmFacts confirm(String peerOutcome, String peerReason) {
        return new DeviceConfirmFacts(Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.empty(), Optional.empty(), DeviceConfirmFacts.IDENTITY_MISMATCH_NONE, Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.empty(), peerOutcome, Optional.ofNullable(peerReason));
    }

    private static Read read(String haAnswer, String clusterInterfaceAnswer,
            InventoryJobExecutorFakes.FakeDeviceRepository devices) {
        Map<String, String> output = new HashMap<>(Map.of(
                InventoryReadPlan.CP_VSX_STAT, "ID | Type | Name\n0 | S | VS0\n2 | S | vs-tango\n",
                zero(InventoryReadPlan.CP_FW_GETIFS), "localhost eth0 192.0.2.10 255.255.255.0\n",
                zero(InventoryReadPlan.CP_IP_ROUTE_SHOW), "default via 192.0.2.1 dev eth0 proto 7\n",
                zero(InventoryReadPlan.CP_CPHAPROB_STAT), haAnswer,
                CheckPointCommand.PREFIX + "vsenv 0 >/dev/null 2>&1 || true; " + InventoryReadPlan.CP_CPHAPROB_CLUSTER_IF,
                clusterInterfaceAnswer));
        output.put(CheckPointCommand.PREFIX + "vsenv 2 && ip -4 route show table all",
                "default via 198.51.100.1 dev eth1 proto 7\n198.51.100.0/24 dev eth1 proto kernel scope link src 198.51.100.2\n");
        output.put(VS_GETIFS, "localhost eth1 198.51.100.2 255.255.255.0\n");
        output.put(CheckPointCommand.PREFIX + "vsenv 2 && cphaprob -a if", "");
        output.put(CheckPointCommand.PREFIX + "vsenv 2 && cphaprob stat", haAnswer);
        ScriptedCheckPointInventoryTransport transport = new ScriptedCheckPointInventoryTransport(output);
        transport.allowExecInteractiveWithoutRejection();
        InventoryJobExecutorFakes.FakeDeviceInventoryRepository inventory =
                new InventoryJobExecutorFakes.FakeDeviceInventoryRepository();
        InventoryJobExecutor executor = new InventoryJobExecutor(
                new InventoryJobExecutorFakes.FakeLeaseRepository(JOB_ID, LEASE_EPOCH, JobState.CLAIMED),
                new InventoryJobExecutorFakes.FakeStepAttemptRepository(),
                new InventoryJobExecutorFakes.FakeDeviceEnrollmentReadPort(), devices, inventory,
                new InventoryCapabilityExecutor(transport, ref -> { throw new IllegalStateException("not used"); }));

        JobOutcome outcome = executor.execute(JOB_ID, LEASE_EPOCH, DEVICE_ID,
                InventoryRequest.checkPoint(new ConnectionTarget("ep-1", "192.0.2.10", 22), "cred-1", "trust-1"), false);

        assertTrue(outcome instanceof JobOutcome.Completed, "expected Completed, got " + outcome);
        return new Read(transport, inventory.lastRecordedRun);
    }

    private static String zero(String command) {
        return CheckPointCommand.PREFIX + "vsenv 0 && " + command;
    }

    @Test
    void aGatewayWithoutClusteringReadsItsVirtualSystemsInterfaces() {
        Read read = read(NO_CLUSTER, NO_CLUSTER, noClusterKnown());

        assertTrue(read.sentGetifs());
        assertTrue(read.transport().commands.stream().noneMatch(c -> c.contains("vsenv 2 && cphaprob -a if")));
        assertEquals(List.of("eth1"), read.virtualSystem().interfaces().stream().map(i -> i.name()).toList());
        assertEquals("198.51.100.2/24", read.virtualSystem().interfaces().get(0).addresses().get(0).address());
        assertEquals("eth1", read.virtualSystem().routes().get(0).interfaceName().orElseThrow(),
                "the route's interface is now in the context's read");
        assertEquals(List.of(), read.run().notCollected());
        assertEquals(List.of("unknown"), read.run().haFacts().stream()
                .filter(f -> InventoryContext.PHYSICAL.equals(f.context())).map(InventoryHaFact::role).toList(),
                "the stored role is still what the parser says");
    }

    /** A confirm that could not follow a peer for want of an address names no peer: the Check Point read carries none. */
    @Test
    void aConfirmWithoutAPeerAddressIsNotAKnownPeer() {
        var devices = noClusterKnown();
        devices.confirmFacts = Optional.of(confirm(DeviceConfirmFacts.PEER_FOLLOW_NOT_CONFIRMED, "ADDRESS_MISSING"));

        assertTrue(read(NO_CLUSTER, NO_CLUSTER, devices).sentGetifs());
    }

    private static void keepsTheMemberRead(Read read, String word) {
        assertFalse(read.sentGetifs(), read.transport().commands.toString());
        assertTrue(read.transport().commands.stream().anyMatch(c -> c.contains("vsenv 2 && cphaprob -a if")));
        assertTrue(read.virtualSystem().interfaces().isEmpty());
        assertFalse(read.virtualSystem().routes().isEmpty());
        assertEquals(List.of(TOKEN + word), read.run().notCollected(), "a safe word, never the device's text");
    }

    @Test
    void aClusterMemberKeepsTheMemberRead() {
        keepsTheMemberRead(read("1 (local) 192.0.2.10 100% ACTIVE gw-a\n", "Virtual cluster interfaces: 0\n",
                noClusterKnown()), "cluster_state");
    }

    @Test
    void aMemberWithStoppedClusteringKeepsTheMemberRead() {
        keepsTheMemberRead(read("HA module not started.\n", "HA module not started.\n", noClusterKnown()),
                "clustering_stopped");
    }

    @Test
    void anEmptyOrUnrecognisedAnswerKeepsTheMemberRead() {
        keepsTheMemberRead(read("", "", noClusterKnown()), "empty");
        keepsTheMemberRead(read("some answer about gw-a 192.0.2.10\n", "some answer\n", noClusterKnown()), "not_recognised");
    }

    @Test
    void aStoredClusterOrAKnownPeerKeepsTheMemberRead() {
        var clustered = noClusterKnown();
        clustered.clusterMemberRef = Optional.of("cluster-tango");
        keepsTheMemberRead(read(NO_CLUSTER, NO_CLUSTER, clustered), "no_clustering");

        for (DeviceConfirmFacts facts : List.of(confirm(DeviceConfirmFacts.PEER_FOLLOW_CORROBORATED, null),
                confirm(DeviceConfirmFacts.PEER_FOLLOW_NOT_CONFIRMED, "ONE_SIDED_CLAIM"))) {
            var peered = noClusterKnown();
            peered.confirmFacts = Optional.of(facts);
            keepsTheMemberRead(read(NO_CLUSTER, NO_CLUSTER, peered), "no_clustering");
        }
    }

    @Test
    void anAnswerThatListsAClusterInterfaceOrNothingKeepsTheMemberRead() {
        assertFalse(read(NO_CLUSTER, "Virtual cluster interfaces: 1\neth0        192.0.2.1\n", noClusterKnown()).sentGetifs());
        assertFalse(read(NO_CLUSTER, "", noClusterKnown()).sentGetifs(), "an unanswered read proves nothing");
    }

    @Test
    void theKindsOfAnswerAreAClosedSet() {
        assertEquals(CheckPointClusteringAnswer.NO_CLUSTERING,
                CheckPointClusteringAnswer.of("HA is not applicable, not enabled on this machine\n"));
        assertEquals(CheckPointClusteringAnswer.CLUSTERING_STOPPED,
                CheckPointClusteringAnswer.of("HA module not started.\n" + NO_CLUSTER), "stopped wins");
        assertEquals(CheckPointClusteringAnswer.CLUSTER_STATE,
                CheckPointClusteringAnswer.of("Cluster Mode:   High Availability (Active Up)\n"));
        assertEquals(CheckPointClusteringAnswer.EMPTY, CheckPointClusteringAnswer.of(null));
    }
}
