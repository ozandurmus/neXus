package com.securityexpert.nexus.ui2.worker.inventory;

import com.securityexpert.nexus.ui2.capability.CheckPointCommand;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.jobs.JobState;
import com.securityexpert.nexus.ui2.jobs.executor.JobOutcome;
import com.securityexpert.nexus.ui2.jobs.transport.ApiTarget;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectionTarget;
import com.securityexpert.nexus.ui2.jobs.transport.XmlApiSpec;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryAddress;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryContext;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryInterface;
import com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRun;

/**
 * <b>AC-4, the decisive test.</b> An admitted {@code inventory_collect} job
 * is claimed and, over a fake transport (never a real device), records one
 * complete {@link InventoryRun} with the expected per-context interfaces,
 * addresses (roles) and routes -- for a Check Point cluster member with two
 * VSIDs, and separately for a Palo Alto firewall with two vsys.
 */
class InventoryJobExecutorEndToEndTest {

    private static final String JOB_ID = "job-inventory-1";
    private static final long LEASE_EPOCH = 4L;
    private static final String DEVICE_ID = "device-enrolled-1";
    /** Synthetic type=version values (PO 2026-10-21); built at runtime so no literal looks like a real serial. */
    private static final String TV_SERIAL = "TESTSER" + "0001";
    private static final String TV_MODEL = "PA-" + "TESTMODEL";
    private static final String TV_VERSION = "9." + "9." + "9-test";

    private static String typeVersionXml() {
        return typeVersionXml(TV_SERIAL, TV_MODEL, TV_VERSION);
    }

    private static String typeVersionXml(String serial, String model, String version) {
        return "<response status=\"success\"><result>"
                + (version == null ? "" : "<sw-version>" + version + "</sw-version>") + "<multi-vsys>off</multi-vsys>"
                + (model == null ? "" : "<model>" + model + "</model>")
                + (serial == null ? "" : "<serial>" + serial + "</serial>") + "</result></response>";
    }

    @Test
    void checkPointVsxHostWithTwoVsidsRecordsOneRunWithThreeContexts() {
        Map<String, String> outputByCommand = Map.ofEntries(
                Map.entry(InventoryReadPlan.CP_VSX_STAT,
                        "ID | Type | Name\n0 | S | VS0\n2 | S | vs-finance\n5 | S | vs-hr\n"),
                Map.entry(vsenvZero(InventoryReadPlan.CP_FW_GETIFS), "localhost eth0 192.0.2.10 255.255.255.0\n"),
                Map.entry(vsenvZero(InventoryReadPlan.CP_IP_ROUTE_SHOW), "default via 192.0.2.1 dev eth0 proto 7\n"),
                Map.entry(vsenvZero(InventoryReadPlan.CP_CPHAPROB_STAT), "1 (local) 192.0.2.10 100% ACTIVE gw-a\n"),
                Map.entry(vsenvZeroFaultTolerant(InventoryReadPlan.CP_CPHAPROB_CLUSTER_IF),
                        "Virtual cluster interfaces: 1\neth0        192.0.2.1\n"),
                Map.entry(vsenvZero(InventoryReadPlan.CP_IP_ADDR_SHOW_STATE_ONLY),
                        "1: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n    inet 198.51.100.99/24 scope global eth0\n"),
                Map.entry(CheckPointCommand.PREFIX + "vsenv 2 && ip -4 route show table all",
                        "default via 203.0.113.1 dev eth0 proto 7\n"
                                + "default via 203.0.113.9 dev eth0 table vs2pbr proto 7\n"
                                + "local 203.0.113.2 dev eth0 table local proto kernel scope host src 203.0.113.2\n"),
                Map.entry(CheckPointCommand.PREFIX + "vsenv 2 && cphaprob -a if",
                        "Interface Name:  Status:\neth0        UP\n\nVirtual cluster interfaces: 1\neth0        203.0.113.2\n"),
                Map.entry(CheckPointCommand.PREFIX + "vsenv 2 && ip -4 addr show",
                        "1: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n    inet 198.51.100.99/24 scope global eth0\n"),
                Map.entry(CheckPointCommand.PREFIX + "vsenv 2 && cphaprob stat", "1 (local) 203.0.113.2 100% ACTIVE gw-a\n"),
                Map.entry(CheckPointCommand.PREFIX + "vsenv 5 && ip -4 route show table all",
                        "198.51.100.0/29 dev eth0 proto kernel scope link src 198.51.100.2\n"),
                Map.entry(CheckPointCommand.PREFIX + "vsenv 5 && cphaprob -a if",
                        "Virtual cluster interfaces: 1\neth0        198.51.100.2\n"),
                // vsid 5's cphaprob -a if carries no "Interface Name: Status:" table at all (unlike
                // vsid 2's), proving state still comes through via ip -4 addr show alone.
                Map.entry(CheckPointCommand.PREFIX + "vsenv 5 && ip -4 addr show",
                        "1: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n    inet 198.51.100.99/24 scope global eth0\n"),
                Map.entry(CheckPointCommand.PREFIX + "vsenv 5 && cphaprob stat", "1 (local) 198.51.100.2 100% ACTIVE gw-a\n"),
                // GI-1: each virtual system's own policy read; VSID 5 answers without any policy line.
                Map.entry(InventoryReadPlan.checkPointVsidPolicyRead("2"),
                        "Policy name: PKG-TANGO\nInstall time: Tue Sep 22 23:05:11 2026\n"),
                Map.entry(InventoryReadPlan.checkPointVsidPolicyRead("5"), "Num. connections: 3\n"),
                Map.entry(InventoryReadPlan.CP_CPSTAT_POLICY, "Policy name: PKG-VSZERO\nInstall time: Mon Sep 21 10:00:00 2026\n"));

        ScriptedCheckPointInventoryTransport transport = new ScriptedCheckPointInventoryTransport(outputByCommand);
        // cp_cluster_vip_never_observed_in_fleet: the cluster-VIP read ("cphaprob -a if", physical and
        // per-VSID) starts on the interactive shell for every Check Point device (measured live,
        // 2026-09-22: 0 VIPs over pty exec, 4 over the interactive shell), so this double answers it.
        transport.allowExecInteractiveWithoutRejection();
        InventoryJobExecutorFakes.FakeLeaseRepository leaseRepo =
                new InventoryJobExecutorFakes.FakeLeaseRepository(JOB_ID, LEASE_EPOCH, JobState.CLAIMED);
        InventoryJobExecutorFakes.FakeStepAttemptRepository attemptRepo = new InventoryJobExecutorFakes.FakeStepAttemptRepository();
        InventoryJobExecutorFakes.FakeDeviceEnrollmentReadPort devicePort = new InventoryJobExecutorFakes.FakeDeviceEnrollmentReadPort();
        InventoryJobExecutorFakes.FakeDeviceRepository deviceRepository = new InventoryJobExecutorFakes.FakeDeviceRepository();
        InventoryJobExecutorFakes.FakeDeviceInventoryRepository inventoryRepository =
                new InventoryJobExecutorFakes.FakeDeviceInventoryRepository();

        InventoryCapabilityExecutor capabilityExecutor =
                new InventoryCapabilityExecutor(transport, ref -> { throw new IllegalStateException("not used"); });
        CapturingPolicyInstalls policyInstalls = new CapturingPolicyInstalls();
        InventoryJobExecutor executor = new InventoryJobExecutor(leaseRepo, attemptRepo, devicePort, deviceRepository,
                inventoryRepository, capabilityExecutor).withPolicyInstallRepository(policyInstalls);

        InventoryRequest request =
                InventoryRequest.checkPoint(new ConnectionTarget("ep-1", "gw-a-host", 22), "cred-1", "trust-1");

        JobOutcome outcome = executor.execute(JOB_ID, LEASE_EPOCH, DEVICE_ID, request, false);

        assertTrue(outcome instanceof JobOutcome.Completed, "expected Completed, got " + outcome);
        // GI-1: one read per virtual system, in the same session, in order, with its gated 30 s; VS 0's value is never used.
        List<String> policyReads = transport.commands.stream().filter(c -> c.contains("cpstat -f policy fw") && c.contains("vsenv ")).toList();
        assertEquals(List.of(InventoryReadPlan.checkPointVsidPolicyRead("2"), InventoryReadPlan.checkPointVsidPolicyRead("5")),
                policyReads);
        assertEquals(java.time.Duration.ofSeconds(30), transport.timeoutByCommand.get(InventoryReadPlan.checkPointVsidPolicyRead("2")));
        assertEquals(List.of("2", "5"), policyInstalls.virtualSystems.get(DEVICE_ID).stream().map(v -> v.context()).toList());
        var vs2 = policyInstalls.virtualSystems.get(DEVICE_ID).get(0);
        assertEquals(Optional.of("PKG-TANGO"), vs2.policyName());
        assertTrue(vs2.installedAt().isPresent() && vs2.unknownReason().isEmpty());
        var vs5 = policyInstalls.virtualSystems.get(DEVICE_ID).get(1);
        assertEquals(Optional.empty(), vs5.policyName());
        assertEquals(Optional.empty(), vs5.installedAt());
        assertEquals(Optional.of(VirtualSystemPolicyReader.REASON_NO_NAME), vs5.unknownReason());
        // 2026-11-06: cpinfo is sent with its gated 60 s (V47); every other identity read keeps 30 s.
        assertEquals(java.time.Duration.ofSeconds(60), transport.timeoutByCommand.get(InventoryReadPlan.CP_CPINFO_HOTFIXES));
        assertTrue(transport.commands.stream().noneMatch(c -> c.contains("show-ha-status")), "a gateway is never sent the MDS HA read");
        assertEquals(java.time.Duration.ofSeconds(30), transport.timeoutByCommand.get(InventoryReadPlan.CP_SHOW_ASSET_SYSTEM));
        assertEquals(3, transport.execInteractiveCallCount(),
                "physical cphaprob -a if plus one per VSID (2 and 5) go over the interactive shell; nothing else does");
        assertTrue(leaseRepo.transitions.contains("CLAIMED->EXECUTING"));
        assertTrue(leaseRepo.transitions.contains("EXECUTING->COMPLETED"));
        assertTrue(inventoryRepository.recordRunCalled);

        InventoryRun run = inventoryRepository.lastRecordedRun;
        assertEquals(DEVICE_ID, run.deviceId());
        assertEquals(JOB_ID, run.jobId());
        assertEquals(3, run.contexts().size(), "physical + VSID 2 + VSID 5, VS0 never re-entered");
        assertEquals(3, run.contextCount());

        InventoryContext physical = contextNamed(run, InventoryContext.PHYSICAL);
        assertEquals(1, physical.interfaces().size());
        assertEquals(2, physical.interfaces().get(0).addresses().size(), "member address plus the cluster VIP");
        assertTrue(physical.interfaces().get(0).addresses().stream()
                .anyMatch(a -> a.role().equals(InventoryAddress.ROLE_CLUSTER_VIRTUAL) && a.address().equals("192.0.2.1")));
        assertTrue(physical.interfaces().get(0).addresses().stream()
                .anyMatch(a -> a.role().equals(InventoryAddress.ROLE_MEMBER) && a.address().equals("192.0.2.10/24")));
        assertEquals(1, physical.routes().size());

        // physical state: cphaprob -a if's own status table (via faultTolerant vsenv 0) has no row
        // for eth0 in this fixture, so state comes through "ip -4 addr show"'s own UP/LOWER_UP flag
        // instead of falling to unknown.
        assertEquals(InventoryInterface.STATE_UP, physical.interfaces().get(0).state());

        // cp_vsx_interfaces_identical_to_physical: on a genuine cluster member (role != STANDALONE),
        // a VS context's interfaces come from "cphaprob -a if"'s own "Virtual cluster interfaces"
        // section, not "fw getifs" (measured live to return an internal VSX addressing scheme on a
        // cluster member) -- bare address, no netmask. State comes from that same output's earlier
        // "Interface Name: Status:" table when present (vsid 2), or from "ip -4 addr show"'s own
        // flag when it is not (vsid 5's cphaprob -a if fixture carries no status table at all).
        InventoryContext vsid2 = contextNamed(run, "2");
        assertEquals(1, vsid2.interfaces().size());
        assertEquals(1, vsid2.interfaces().get(0).addresses().size(), "this VS's own cluster-interface address only");
        assertEquals("203.0.113.2", vsid2.interfaces().get(0).addresses().get(0).address(),
                "V184 (G5): no connected route in this VS contains the address, so it stays bare (UNKNOWN prefix)");
        assertEquals(InventoryAddress.ROLE_CLUSTER_VIRTUAL, vsid2.interfaces().get(0).addresses().get(0).role(),
                "G5 (2026-11-04): a cluster-member VS's cphaprob -a if address is the cluster address, never a member address");
        assertEquals(InventoryInterface.STATE_UP, vsid2.interfaces().get(0).state());
        assertEquals(2, vsid2.routes().size(), "G6: the main default and the vs2pbr default; the local-table row is dropped");
        assertEquals(List.of(Optional.<String>empty(), Optional.of("vs2pbr")),
                vsid2.routes().stream().map(r -> r.routeTable()).toList());

        InventoryContext vsid5 = contextNamed(run, "5");
        assertEquals(1, vsid5.interfaces().get(0).addresses().size(), "this VS's own cluster-interface address only");
        assertEquals("198.51.100.2/29", vsid5.interfaces().get(0).addresses().get(0).address(),
                "V184 (G5): the prefix comes from this VS's own connected route on the same interface");
        assertEquals(InventoryAddress.ROLE_CLUSTER_VIRTUAL, vsid5.interfaces().get(0).addresses().get(0).role());
        for (InventoryContext vs : List.of(vsid2, vsid5)) {
            assertTrue(vs.interfaces().stream().flatMap(i -> i.addresses().stream())
                    .noneMatch(x -> InventoryAddress.ROLE_MEMBER.equals(x.role())),
                    "no member-specific address evidence on a cluster-member VS, so none is recorded: " + vs.context());
        }
        assertEquals(InventoryInterface.STATE_UP, vsid5.interfaces().get(0).state(),
                "no cphaprob status row for this VS -- state still comes through via ip -4 addr show");
        assertEquals(1, vsid5.routes().size());

        // V184: every Check Point interface is from a runtime read; no virtual-router context is inferred for them.
        for (InventoryContext context : run.contexts()) {
            assertTrue(context.interfaces().stream().allMatch(i -> i.evidenceGrade().equals(Optional.of(InventoryInterface.GRADE_RUNTIME))
                    && i.routingContext().isEmpty()), context.context());
        }
    }

    private static final class CapturingPolicyInstalls
            implements com.securityexpert.nexus.ui2.persistence.device.DevicePolicyInstallRepository {
        final Map<String, List<com.securityexpert.nexus.ui2.persistence.device.VirtualSystemPolicyInstall>> virtualSystems =
                new java.util.HashMap<>();

        @Override
        public void record(com.securityexpert.nexus.ui2.persistence.device.DevicePolicyInstall install) {
        }

        @Override
        public Optional<com.securityexpert.nexus.ui2.persistence.device.DevicePolicyInstall> find(String deviceId) {
            return Optional.empty();
        }

        @Override
        public Map<String, com.securityexpert.nexus.ui2.persistence.device.DevicePolicyInstall> findAll() {
            return Map.of();
        }

        @Override
        public void recordVirtualSystems(String deviceId,
                List<com.securityexpert.nexus.ui2.persistence.device.VirtualSystemPolicyInstall> reads) {
            virtualSystems.put(deviceId, reads);
        }
    }

    /** cp_vsx_interfaces_identical_to_physical: a standalone (non-clustered) VSX gateway has no
     * ClusterXL, so it keeps using "fw getifs" per VSID -- "cphaprob -a if" is never issued at that
     * level (the fake transport throws on any command outside its scripted set, so this also proves
     * the executor does not call it here). */
    @Test
    void aCheckPointManagementServerIsNeverSentTheVsxOrClusterProbes() {
        // Measured 2026-09-25 on the MDS: vsx stat, cphaprob and the batched read hang until their 30 s timeout there.
        // An MDS: fw getifs answers nothing (no firewall kernel); the interfaces come from ip -4 addr show.
        Map<String, String> outputByCommand = Map.ofEntries(
                Map.entry(InventoryReadPlan.CP_FW_GETIFS, ""),
                Map.entry("show interfaces all", ""),
                Map.entry("show interfaces table", ""),
                Map.entry("clish -c 'show interfaces all'", ""),
                Map.entry(InventoryReadPlan.CP_IP_ROUTE_SHOW, "default via 192.0.2.1 dev Mgmt proto 7\n192.0.2.0/24 dev Mgmt proto kernel scope link src 192.0.2.30\n"),
                // V194 (PO 2026-11-07): the management server's own HA role from show-ha-status, matched by its address.
                Map.entry(InventoryReadPlan.CP_MDS_HA_STATUS, "{ \"domain-type\" : \"mds\", \"servers\" : [ { \"name\" : \"MDS-SYNTH-01\", "
                        + "\"ip-address\" : \"192.0.2.30\", \"ha-state\" : \"standby\" }, { \"name\" : \"MDS-SYNTH-02\", "
                        + "\"ip-address\" : \"192.0.2.31\", \"ha-state\" : \"active\" } ] }"),
                Map.entry(InventoryReadPlan.CP_IP_ADDR_SHOW_STATE_ONLY,
                        "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN\n    inet 127.0.0.1/8 scope host lo\n"
                        + "2: Mgmt: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n    inet 192.0.2.30/24 brd 192.0.2.255 scope global Mgmt\n"));
        ScriptedCheckPointInventoryTransport transport = new ScriptedCheckPointInventoryTransport(outputByCommand);
        transport.allowExecInteractiveWithoutRejection();
        InventoryJobExecutorFakes.FakeLeaseRepository leaseRepo =
                new InventoryJobExecutorFakes.FakeLeaseRepository(JOB_ID, LEASE_EPOCH, JobState.CLAIMED);
        InventoryJobExecutorFakes.FakeStepAttemptRepository attemptRepo = new InventoryJobExecutorFakes.FakeStepAttemptRepository();
        InventoryJobExecutorFakes.FakeDeviceEnrollmentReadPort devicePort = new InventoryJobExecutorFakes.FakeDeviceEnrollmentReadPort();
        InventoryJobExecutorFakes.FakeDeviceRepository deviceRepository = new InventoryJobExecutorFakes.FakeDeviceRepository();
        InventoryJobExecutorFakes.FakeDeviceInventoryRepository inventoryRepository =
                new InventoryJobExecutorFakes.FakeDeviceInventoryRepository();
        InventoryCapabilityExecutor capabilityExecutor =
                new InventoryCapabilityExecutor(transport, ref -> { throw new IllegalStateException("not used"); });
        InventoryJobExecutor executor = new InventoryJobExecutor(leaseRepo, attemptRepo, devicePort, deviceRepository,
                inventoryRepository, capabilityExecutor);
        InventoryRequest request = InventoryRequest.checkPointManagementServer(new ConnectionTarget("ep-1", "192.0.2.30", 22), "cred-1",
                "trust-1", Optional.empty());

        JobOutcome outcome = executor.execute(JOB_ID, LEASE_EPOCH, DEVICE_ID, request, false);

        assertTrue(outcome instanceof JobOutcome.Completed, "expected Completed, got " + outcome);
        assertTrue(transport.commands.stream().noneMatch(c -> c.contains("vsx stat") || c.contains("cphaprob") || c.contains("NEXUS_SECTION")),
                "no VSX probe, cluster read or batched read on a management server: " + transport.commands);
        assertTrue(transport.commands.stream().anyMatch(c -> c.contains("fw getifs")), transport.commands.toString());
        assertTrue(transport.commands.stream().noneMatch(c -> c.contains("cpstat -f policy")), "a management server holds no policy");
        assertTrue(transport.commands.contains("(interactive) " + InventoryReadPlan.CP_MDS_HA_STATUS), transport.commands.toString());
        // V195: the management server's cpinfo goes direct in the interactive shell, never through the login shell.
        assertTrue(transport.commands.contains("(interactive) " + InventoryReadPlan.CP_CPINFO_HOTFIXES_MDS), transport.commands.toString());
        assertTrue(transport.commands.stream().noneMatch(c -> c.contains(CheckPointCommand.PREFIX + "cpinfo")), transport.commands.toString());
        assertEquals(java.time.Duration.ofSeconds(60), transport.timeoutByCommand.get(InventoryReadPlan.CP_CPINFO_HOTFIXES_MDS));
        assertEquals(java.time.Duration.ofSeconds(60), transport.timeoutByCommand.get(InventoryReadPlan.CP_MDS_HA_STATUS));
        assertEquals(java.util.List.of("STANDBY"), deviceRepository.observedHaRoles);
        assertTrue(transport.commands.stream().noneMatch(c -> c.contains("--unsafe-auto-accept")),
                "the V196 one-off flag is never sent unless the worker runs with UI2_CP_MDS_FINGERPRINT_ACCEPT_ONCE=1");
        InventoryRun run = inventoryRepository.lastRecordedRun;
        assertEquals(java.util.List.of("Mgmt"), run.contexts().get(0).interfaces().stream().map(i -> i.name()).toList(),
                "interfaces from ip -4 addr show when fw getifs and clish give none; lo skipped");
        assertEquals("192.0.2.30/24", run.contexts().get(0).interfaces().get(0).addresses().get(0).address());
    }

    @Test
    void theOneOffFingerprintAcceptReadIsSentOnlyWhenSwitchedOn() {
        // Measured 2026-09-25 on the MDS: vsx stat, cphaprob and the batched read hang until their 30 s timeout there.
        // An MDS: fw getifs answers nothing (no firewall kernel); the interfaces come from ip -4 addr show.
        Map<String, String> outputByCommand = Map.ofEntries(
                Map.entry(InventoryReadPlan.CP_FW_GETIFS, ""),
                Map.entry("show interfaces all", ""),
                Map.entry("show interfaces table", ""),
                Map.entry("clish -c 'show interfaces all'", ""),
                Map.entry(InventoryReadPlan.CP_IP_ROUTE_SHOW, "default via 192.0.2.1 dev Mgmt proto 7\n192.0.2.0/24 dev Mgmt proto kernel scope link src 192.0.2.30\n"),
                // V194 (PO 2026-11-07): the management server's own HA role from show-ha-status, matched by its address.
                Map.entry(InventoryReadPlan.CP_MDS_HA_STATUS_ACCEPT_ONCE, "{ \"domain-type\" : \"mds\", \"servers\" : [ { \"name\" : \"MDS-SYNTH-01\", "
                        + "\"ip-address\" : \"192.0.2.30\", \"ha-state\" : \"standby\" }, { \"name\" : \"MDS-SYNTH-02\", "
                        + "\"ip-address\" : \"192.0.2.31\", \"ha-state\" : \"active\" } ] }"),
                Map.entry(InventoryReadPlan.CP_IP_ADDR_SHOW_STATE_ONLY,
                        "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN\n    inet 127.0.0.1/8 scope host lo\n"
                        + "2: Mgmt: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n    inet 192.0.2.30/24 brd 192.0.2.255 scope global Mgmt\n"));
        ScriptedCheckPointInventoryTransport transport = new ScriptedCheckPointInventoryTransport(outputByCommand);
        transport.allowExecInteractiveWithoutRejection();
        InventoryJobExecutorFakes.FakeLeaseRepository leaseRepo =
                new InventoryJobExecutorFakes.FakeLeaseRepository(JOB_ID, LEASE_EPOCH, JobState.CLAIMED);
        InventoryJobExecutorFakes.FakeStepAttemptRepository attemptRepo = new InventoryJobExecutorFakes.FakeStepAttemptRepository();
        InventoryJobExecutorFakes.FakeDeviceEnrollmentReadPort devicePort = new InventoryJobExecutorFakes.FakeDeviceEnrollmentReadPort();
        InventoryJobExecutorFakes.FakeDeviceRepository deviceRepository = new InventoryJobExecutorFakes.FakeDeviceRepository();
        InventoryJobExecutorFakes.FakeDeviceInventoryRepository inventoryRepository =
                new InventoryJobExecutorFakes.FakeDeviceInventoryRepository();
        InventoryCapabilityExecutor capabilityExecutor =
                new InventoryCapabilityExecutor(transport, ref -> { throw new IllegalStateException("not used"); });
        InventoryJobExecutor executor = new InventoryJobExecutor(leaseRepo, attemptRepo, devicePort, deviceRepository,
                inventoryRepository, capabilityExecutor);
        InventoryRequest request = InventoryRequest.checkPointManagementServer(new ConnectionTarget("ep-1", "192.0.2.30", 22), "cred-1",
                "trust-1", Optional.empty());

        System.setProperty("ui2.cp.mds.fingerprint.accept-once", "1");
        JobOutcome outcome;
        try {
            outcome = executor.execute(JOB_ID, LEASE_EPOCH, DEVICE_ID, request, false);
        } finally {
            System.clearProperty("ui2.cp.mds.fingerprint.accept-once");
        }

        assertTrue(outcome instanceof JobOutcome.Completed, "expected Completed, got " + outcome);
        // V196 (PO 2026-11-09): with the switch on, the HA read goes once with --unsafe-auto-accept, never the plain one.
        assertTrue(transport.commands.contains("(interactive) " + InventoryReadPlan.CP_MDS_HA_STATUS_ACCEPT_ONCE), transport.commands.toString());
        assertTrue(transport.commands.stream().noneMatch(c -> c.equals("(interactive) " + InventoryReadPlan.CP_MDS_HA_STATUS)));
        assertEquals(java.util.List.of("STANDBY"), deviceRepository.observedHaRoles);
    }

    @Test
    void checkPointStandaloneVsxHostUsesFwGetifsPerVsidNeverCphaprob() {
        Map<String, String> outputByCommand = Map.ofEntries(
                Map.entry(InventoryReadPlan.CP_VSX_STAT, "ID | Type | Name\n0 | S | VS0\n3 | S | vs-lab\n"),
                Map.entry(vsenvZero(InventoryReadPlan.CP_FW_GETIFS), "localhost eth0 192.0.2.20 255.255.255.0\n"),
                Map.entry(vsenvZero(InventoryReadPlan.CP_IP_ROUTE_SHOW), "default via 192.0.2.1 dev eth0 proto 7\n"),
                Map.entry(vsenvZero(InventoryReadPlan.CP_CPHAPROB_STAT), "Cluster is not enabled\n"),
                Map.entry(vsenvZeroFaultTolerant(InventoryReadPlan.CP_CPHAPROB_CLUSTER_IF), ""),
                Map.entry(CheckPointCommand.PREFIX + "vsenv 3 && fw getifs", "localhost eth1 203.0.113.5 255.255.255.0\n"),
                Map.entry(CheckPointCommand.PREFIX + "vsenv 3 && ip -4 route show table all",
                        "default via 203.0.113.1 dev eth1 proto 7\n"),
                Map.entry(CheckPointCommand.PREFIX + "vsenv 3 && cphaprob stat", "Cluster is not enabled\n"));

        ScriptedCheckPointInventoryTransport transport = new ScriptedCheckPointInventoryTransport(outputByCommand);
        InventoryJobExecutorFakes.FakeLeaseRepository leaseRepo =
                new InventoryJobExecutorFakes.FakeLeaseRepository(JOB_ID, LEASE_EPOCH, JobState.CLAIMED);
        InventoryJobExecutorFakes.FakeStepAttemptRepository attemptRepo = new InventoryJobExecutorFakes.FakeStepAttemptRepository();
        InventoryJobExecutorFakes.FakeDeviceEnrollmentReadPort devicePort = new InventoryJobExecutorFakes.FakeDeviceEnrollmentReadPort();
        InventoryJobExecutorFakes.FakeDeviceRepository deviceRepository = new InventoryJobExecutorFakes.FakeDeviceRepository();
        InventoryJobExecutorFakes.FakeDeviceInventoryRepository inventoryRepository =
                new InventoryJobExecutorFakes.FakeDeviceInventoryRepository();

        InventoryCapabilityExecutor capabilityExecutor =
                new InventoryCapabilityExecutor(transport, ref -> { throw new IllegalStateException("not used"); });
        InventoryJobExecutor executor = new InventoryJobExecutor(leaseRepo, attemptRepo, devicePort, deviceRepository,
                inventoryRepository, capabilityExecutor);

        InventoryRequest request =
                InventoryRequest.checkPoint(new ConnectionTarget("ep-1", "gw-a-host", 22), "cred-1", "trust-1");

        JobOutcome outcome = executor.execute(JOB_ID, LEASE_EPOCH, DEVICE_ID, request, false);

        assertTrue(outcome instanceof JobOutcome.Completed, "expected Completed, got " + outcome);
        InventoryRun run = inventoryRepository.lastRecordedRun;
        InventoryContext vsid3 = contextNamed(run, "3");
        assertEquals(1, vsid3.interfaces().size());
        assertEquals("203.0.113.5/24", vsid3.interfaces().get(0).addresses().get(0).address());
        assertEquals(InventoryAddress.ROLE_MEMBER, vsid3.interfaces().get(0).addresses().get(0).role());
    }

    @Test
    void theVsxStatTableGivesAVirtualSystemsPolicyAndInstallTimeWithoutACpstatRead() {
        Map<String, String> outputByCommand = Map.ofEntries(
                Map.entry(InventoryReadPlan.CP_VSX_STAT,
                        "ID  | Type & Name | Access Control Policy | Installed at    | Threat Prevention Policy | SIC Stat\n"
                                + "----+-------------+-----------------------+-----------------+--------------------------+-----\n"
                                + "  3 | S VS-TANGO  | Policy-A              | 20Sep2019 22:07 | <No Policy>              | Trust\n"),
                Map.entry(vsenvZero(InventoryReadPlan.CP_FW_GETIFS), "localhost eth0 192.0.2.20 255.255.255.0\n"),
                Map.entry(vsenvZero(InventoryReadPlan.CP_IP_ROUTE_SHOW), "default via 192.0.2.1 dev eth0 proto 7\n"),
                Map.entry(vsenvZero(InventoryReadPlan.CP_CPHAPROB_STAT), "Cluster is not enabled\n"),
                Map.entry(vsenvZeroFaultTolerant(InventoryReadPlan.CP_CPHAPROB_CLUSTER_IF), ""),
                Map.entry(CheckPointCommand.PREFIX + "vsenv 3 && fw getifs", "localhost eth1 203.0.113.5 255.255.255.0\n"),
                Map.entry(CheckPointCommand.PREFIX + "vsenv 3 && ip -4 route show table all",
                        "default via 203.0.113.1 dev eth1 proto 7\n"),
                Map.entry(CheckPointCommand.PREFIX + "vsenv 3 && cphaprob stat", "Cluster is not enabled\n"));
        ScriptedCheckPointInventoryTransport transport = new ScriptedCheckPointInventoryTransport(outputByCommand);
        CapturingPolicyInstalls policyInstalls = new CapturingPolicyInstalls();
        InventoryJobExecutor executor = new InventoryJobExecutor(
                new InventoryJobExecutorFakes.FakeLeaseRepository(JOB_ID, LEASE_EPOCH, JobState.CLAIMED),
                new InventoryJobExecutorFakes.FakeStepAttemptRepository(),
                new InventoryJobExecutorFakes.FakeDeviceEnrollmentReadPort(),
                new InventoryJobExecutorFakes.FakeDeviceRepository(),
                new InventoryJobExecutorFakes.FakeDeviceInventoryRepository(),
                new InventoryCapabilityExecutor(transport, ref -> { throw new IllegalStateException("not used"); }))
                .withPolicyInstallRepository(policyInstalls);

        JobOutcome outcome = executor.execute(JOB_ID, LEASE_EPOCH, DEVICE_ID,
                InventoryRequest.checkPoint(new ConnectionTarget("ep-1", "gw-a-host", 22), "cred-1", "trust-1"), false);

        assertTrue(outcome instanceof JobOutcome.Completed, "expected Completed, got " + outcome);
        var vs = policyInstalls.virtualSystems.get(DEVICE_ID).get(0);
        assertEquals("3", vs.context());
        assertEquals(Optional.of("Policy-A"), vs.policyName());
        assertEquals(Optional.of("20Sep2019 22:07"), vs.installedAtText());
        assertEquals(Optional.of(java.time.Instant.parse("2019-09-20T19:07:00Z")), vs.installedAt());
        assertEquals(Optional.empty(), vs.unknownReason());
        assertTrue(transport.commands.stream().noneMatch(c -> c.contains("vsenv 3") && c.contains("cpstat")));
    }

    /** Product Owner, 2026-09-22: "Live gözüküyor ama cihazdan veri çekemiyorum" -- a Gaia
     * Embedded/Quantum Spark device rejects the exec channel outright for every command, so
     * inventory collection produced zero interface/route evidence despite a successful confirm
     * (the confirm's own identity read already carries this same interactive-shell fallback,
     * ConfirmCapabilityExecutorTest's own {@code fallsBackToAnInteractiveShellWhenTheExecChannelIsRejectedOutright}).
     * Reuses the standalone-VSX-gateway command set above, unchanged, to prove the whole run still
     * completes once every one of those commands only ever answers over the interactive shell. */
    @Test
    void aDeviceThatRejectsTheExecChannelOutrightStillCompletesInventoryOverTheInteractiveShell() {
        Map<String, String> outputByCommand = Map.ofEntries(
                Map.entry(InventoryReadPlan.CP_VSX_STAT, "ID | Type | Name\n0 | S | VS0\n3 | S | vs-lab\n"),
                Map.entry(vsenvZero(InventoryReadPlan.CP_FW_GETIFS), "localhost eth0 192.0.2.20 255.255.255.0\n"),
                Map.entry(vsenvZero(InventoryReadPlan.CP_IP_ROUTE_SHOW), "default via 192.0.2.1 dev eth0 proto 7\n"),
                Map.entry(vsenvZero(InventoryReadPlan.CP_CPHAPROB_STAT), "Cluster is not enabled\n"),
                Map.entry(vsenvZeroFaultTolerant(InventoryReadPlan.CP_CPHAPROB_CLUSTER_IF), ""),
                Map.entry(CheckPointCommand.PREFIX + "vsenv 3 && fw getifs", "localhost eth1 203.0.113.5 255.255.255.0\n"),
                Map.entry(CheckPointCommand.PREFIX + "vsenv 3 && ip -4 route show table all",
                        "default via 203.0.113.1 dev eth1 proto 7\n"),
                Map.entry(CheckPointCommand.PREFIX + "vsenv 3 && cphaprob stat", "Cluster is not enabled\n"));

        ScriptedCheckPointInventoryTransport transport = new ScriptedCheckPointInventoryTransport(outputByCommand);
        transport.rejectExecChannelEntirely();
        InventoryJobExecutorFakes.FakeLeaseRepository leaseRepo =
                new InventoryJobExecutorFakes.FakeLeaseRepository(JOB_ID, LEASE_EPOCH, JobState.CLAIMED);
        InventoryJobExecutorFakes.FakeStepAttemptRepository attemptRepo = new InventoryJobExecutorFakes.FakeStepAttemptRepository();
        InventoryJobExecutorFakes.FakeDeviceEnrollmentReadPort devicePort = new InventoryJobExecutorFakes.FakeDeviceEnrollmentReadPort();
        InventoryJobExecutorFakes.FakeDeviceRepository deviceRepository = new InventoryJobExecutorFakes.FakeDeviceRepository();
        InventoryJobExecutorFakes.FakeDeviceInventoryRepository inventoryRepository =
                new InventoryJobExecutorFakes.FakeDeviceInventoryRepository();

        InventoryCapabilityExecutor capabilityExecutor =
                new InventoryCapabilityExecutor(transport, ref -> { throw new IllegalStateException("not used"); });
        InventoryJobExecutor executor = new InventoryJobExecutor(leaseRepo, attemptRepo, devicePort, deviceRepository,
                inventoryRepository, capabilityExecutor);

        InventoryRequest request =
                InventoryRequest.checkPoint(new ConnectionTarget("ep-1", "gw-a-host", 22), "cred-1", "trust-1");

        JobOutcome outcome = executor.execute(JOB_ID, LEASE_EPOCH, DEVICE_ID, request, false);

        assertTrue(outcome instanceof JobOutcome.Completed,
                "an exec-rejecting device must still complete inventory over the interactive shell, got " + outcome);
        InventoryRun run = inventoryRepository.lastRecordedRun;
        InventoryContext vsid3 = contextNamed(run, "3");
        assertEquals(1, vsid3.interfaces().size());
        assertEquals("203.0.113.5/24", vsid3.interfaces().get(0).addresses().get(0).address());
    }

    /** Product Owner, 2026-09-22, second real device: the first fix (gated on {@code
     * ExecResult.ChannelFailed} only) never triggered here because this appliance's exec channel
     * never returns a clean rejection at all -- every exec attempt instead runs out its full
     * read timeout ({@code ExecResult.TimedOut}), so the job just spun ("dönüp duruyor"). Same
     * fixture and assertions as the ChannelFailed test above, proving both failure shapes now
     * reach the interactive shell. */
    @Test
    void aDeviceWhoseExecChannelTimesOutInsteadOfFailingCleanlyStillCompletesInventory() {
        Map<String, String> outputByCommand = Map.ofEntries(
                Map.entry(InventoryReadPlan.CP_VSX_STAT, "ID | Type | Name\n0 | S | VS0\n3 | S | vs-lab\n"),
                Map.entry(vsenvZero(InventoryReadPlan.CP_FW_GETIFS), "localhost eth0 192.0.2.20 255.255.255.0\n"),
                Map.entry(vsenvZero(InventoryReadPlan.CP_IP_ROUTE_SHOW), "default via 192.0.2.1 dev eth0 proto 7\n"),
                Map.entry(vsenvZero(InventoryReadPlan.CP_CPHAPROB_STAT), "Cluster is not enabled\n"),
                Map.entry(vsenvZeroFaultTolerant(InventoryReadPlan.CP_CPHAPROB_CLUSTER_IF), ""),
                Map.entry(CheckPointCommand.PREFIX + "vsenv 3 && fw getifs", "localhost eth1 203.0.113.5 255.255.255.0\n"),
                Map.entry(CheckPointCommand.PREFIX + "vsenv 3 && ip -4 route show table all",
                        "default via 203.0.113.1 dev eth1 proto 7\n"),
                Map.entry(CheckPointCommand.PREFIX + "vsenv 3 && cphaprob stat", "Cluster is not enabled\n"));

        ScriptedCheckPointInventoryTransport transport = new ScriptedCheckPointInventoryTransport(outputByCommand);
        transport.timeOutExecChannelEntirely();
        InventoryJobExecutorFakes.FakeLeaseRepository leaseRepo =
                new InventoryJobExecutorFakes.FakeLeaseRepository(JOB_ID, LEASE_EPOCH, JobState.CLAIMED);
        InventoryJobExecutorFakes.FakeStepAttemptRepository attemptRepo = new InventoryJobExecutorFakes.FakeStepAttemptRepository();
        InventoryJobExecutorFakes.FakeDeviceEnrollmentReadPort devicePort = new InventoryJobExecutorFakes.FakeDeviceEnrollmentReadPort();
        InventoryJobExecutorFakes.FakeDeviceRepository deviceRepository = new InventoryJobExecutorFakes.FakeDeviceRepository();
        InventoryJobExecutorFakes.FakeDeviceInventoryRepository inventoryRepository =
                new InventoryJobExecutorFakes.FakeDeviceInventoryRepository();

        InventoryCapabilityExecutor capabilityExecutor =
                new InventoryCapabilityExecutor(transport, ref -> { throw new IllegalStateException("not used"); });
        InventoryJobExecutor executor = new InventoryJobExecutor(leaseRepo, attemptRepo, devicePort, deviceRepository,
                inventoryRepository, capabilityExecutor);

        InventoryRequest request =
                InventoryRequest.checkPoint(new ConnectionTarget("ep-1", "gw-a-host", 22), "cred-1", "trust-1");

        JobOutcome outcome = executor.execute(JOB_ID, LEASE_EPOCH, DEVICE_ID, request, false);

        assertTrue(outcome instanceof JobOutcome.Completed,
                "a device whose exec channel times out (never a clean ChannelFailed) must still complete inventory "
                        + "over the interactive shell, got " + outcome);
        InventoryRun run = inventoryRepository.lastRecordedRun;
        InventoryContext vsid3 = contextNamed(run, "3");
        assertEquals(1, vsid3.interfaces().size());
        assertEquals("203.0.113.5/24", vsid3.interfaces().get(0).addresses().get(0).address());
    }

    /** Product Owner, 2026-09-22: "discovery'den sonra inventory pull bir metod değil mi. Cihaz
     * tipini biliyorsak neden en başta doğru yöntemle çekemiyoruz?" -- once a device's discovery
     * candidate already names a Spark/Gaia Embedded model (the same {@code
     * JooqDeviceRepository.DEVICE_SUMMARY_SELECT} join confirm's own model-hint routing uses),
     * inventory collection must try the interactive shell FIRST and skip the exec attempts
     * entirely, rather than discovering the same rejection the slow way on every single command. */
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(booleans = {true, false})
    void aDiscoveryKnownSparkModelTriesTheInteractiveShellFirstSkippingExecEntirely(boolean versionAvailable) {
        // A Spark/Gaia Embedded appliance is never VSX (measured live, 2026-09-22: its Clish answers
        // "vsx stat -v" with a CLI error), so the executor skips that probe outright for a known
        // Spark model and issues every physical read bare -- no vsenv wrap, no per-VSID pass. Every
        // read below has real, non-blank scripted output: a blank result is treated as "no answer"
        // on either channel and legitimately falls back to the other, so a clean zero-exec-calls
        // run needs a device that never produces a blank read. "vsx stat -v" is deliberately NOT
        // scripted: had it been sent, it would have fallen through to exec() and been counted.
        Map<String, String> outputByCommand = Map.ofEntries(
                Map.entry(InventoryReadPlan.CP_FW_GETIFS, "localhost LAN1 192.0.2.10 255.255.255.0\n"),
                Map.entry(InventoryReadPlan.CP_IP_ROUTE_SHOW, "default via 192.0.2.1 dev LAN1 proto 7\n"),
                Map.entry(InventoryReadPlan.CP_CPHAPROB_STAT, "Cluster is not enabled\n"),
                Map.entry(InventoryReadPlan.CP_CPHAPROB_CLUSTER_IF, "Cluster is not enabled\n"),
                Map.entry(InventoryReadPlan.CP_IP_ADDR_SHOW_STATE_ONLY,
                        "1: LAN1: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n    inet 192.0.2.10/24 scope global LAN1\n"),
                Map.entry("show software-version", versionAvailable
                        ? "This is Check Point's Synthetic Appliance R81.10.10 - Build 123" : "unrecognized"),
                Map.entry("show diag", (versionAvailable ? "Current image version: R81.10.10\n" : "")
                        + "HW version : H2\nUnit model: V0"),
                // The bare (non-VSX) batch command; its scripted output carries no BATCH_TAG, so the
                // code falls back to the individual reads above, still over the interactive shell.
                Map.entry(InventoryCapabilityExecutor.buildCheckPointBatchCommand(false),
                        "batch format not scripted here on purpose"));

        ScriptedCheckPointInventoryTransport transport = new ScriptedCheckPointInventoryTransport(outputByCommand);
        transport.allowExecInteractiveWithoutRejection();
        InventoryJobExecutorFakes.FakeLeaseRepository leaseRepo =
                new InventoryJobExecutorFakes.FakeLeaseRepository(JOB_ID, LEASE_EPOCH, JobState.CLAIMED);
        InventoryJobExecutorFakes.FakeStepAttemptRepository attemptRepo = new InventoryJobExecutorFakes.FakeStepAttemptRepository();
        InventoryJobExecutorFakes.FakeDeviceEnrollmentReadPort devicePort = new InventoryJobExecutorFakes.FakeDeviceEnrollmentReadPort();
        InventoryJobExecutorFakes.FakeDeviceRepository deviceRepository = new InventoryJobExecutorFakes.FakeDeviceRepository();
        InventoryJobExecutorFakes.FakeDeviceInventoryRepository inventoryRepository =
                new InventoryJobExecutorFakes.FakeDeviceInventoryRepository();

        InventoryCapabilityExecutor capabilityExecutor =
                new InventoryCapabilityExecutor(transport, ref -> { throw new IllegalStateException("not used"); });
        var platformFacts = org.mockito.Mockito.mock(
                com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFactsRepository.class);
        InventoryJobExecutor executor = new InventoryJobExecutor(leaseRepo, attemptRepo, devicePort, deviceRepository,
                inventoryRepository, capabilityExecutor, platformFacts);

        InventoryRequest request = InventoryRequest.checkPoint(new ConnectionTarget("ep-1", "gw-a-host", 22), "cred-1",
                "trust-1", Optional.of(versionAvailable ? "Check Point 1570/1590 Appliances" : "gaia_embedded"));

        JobOutcome outcome = executor.execute(JOB_ID, LEASE_EPOCH, DEVICE_ID, request, false);

        assertTrue(outcome instanceof JobOutcome.Completed, "expected Completed, got " + outcome);
        assertEquals(0, transport.execCallCount(),
                "a discovery-known Spark model must skip the exec channel entirely (and never send vsx stat -v)");
        InventoryRun run = inventoryRepository.lastRecordedRun;
        assertEquals(1, run.contexts().size(), "physical only -- a Spark appliance has no virtual systems");
        InventoryContext physical = contextNamed(run, InventoryContext.PHYSICAL);
        assertEquals(1, physical.interfaces().size());
        assertEquals("192.0.2.10/24", physical.interfaces().get(0).addresses().get(0).address());
        assertEquals(InventoryInterface.STATE_UP, physical.interfaces().get(0).state());
        assertEquals(1, physical.routes().size());
        assertEquals(List.of("gw-a||" + (versionAvailable ? "R81.10.10" : "")), deviceRepository.observedFactRefreshes);
        org.mockito.Mockito.verify(platformFacts).record(org.mockito.ArgumentMatchers.argThat(
                facts -> facts.platformFamily().filter("gaia_embedded"::equals).isPresent()));
    }

    private static String vsenvZero(String read) {
        return CheckPointCommand.PREFIX + "vsenv 0 && " + read;
    }

    /** cp_cluster_vip_never_observed_in_fleet: the cluster-VIP read alone uses the fault-tolerant
     * vsenv shape (vsenv 0 >/dev/null 2>&1 || true; <read>), matching InventoryCapabilityExecutor's own
     * faultTolerantVsenv0 -- a misdetected-VSX device's failing vsenv 0 no longer short-circuits it via &&. */
    private static String vsenvZeroFaultTolerant(String read) {
        return CheckPointCommand.PREFIX + "vsenv 0 >/dev/null 2>&1 || true; " + read;
    }

    /**
     * 14E PM-3: {@code default} spans both vsys1 and vsys2 (each has an interface
     * forwarding through it) and its route is shown under both; {@code VR-DMZ} has
     * an interface only in vsys2, so its own route is attributed there only.
     */
    @Test
    void paloAltoFirewallWithTwoVsysAndASpanningVirtualRouterRecordsOneRunWithTwoContexts() {
        String interfaceXml = "<response><result><ifnet>"
                + "<entry><name>ethernet1/1</name><ip>192.0.2.1/24</ip><vsys>1</vsys><fwd>vr:default</fwd><state>up</state></entry>"
                + "<entry><name>ethernet1/2.100</name><ip>198.51.100.10/27</ip><vsys>2</vsys><fwd>vr:default</fwd><state>up</state></entry>"
                + "<entry><name>ethernet1/3</name><ip>203.0.113.10/24</ip><vsys>2</vsys><fwd>vr:VR-DMZ</fwd><state>up</state></entry>"
                + "</ifnet></result></response>";
        String routeXml = "<response><result>"
                + "<entry><destination>0.0.0.0/0</destination><nexthop>192.0.2.254</nexthop>"
                + "<interface>ethernet1/1</interface><virtual-router>default</virtual-router><flags>A S</flags></entry>"
                + "<entry><destination>203.0.113.0/24</destination><nexthop>0.0.0.0</nexthop>"
                + "<interface>ethernet1/3</interface><virtual-router>VR-DMZ</virtual-router><flags>A C</flags></entry>"
                + "</result></response>";
        // No show system info is scripted: retired for firewalls by the PO on 2026-10-21 -- sending it would throw.
        // The identity read is type=version (PO 2026-10-21): serial, model and PAN-OS version, synthetic values.
        Map<String, String> outputByCmd = Map.of(
                InventoryReadPlan.PAN_TYPE_VERSION, typeVersionXml(),
                InventoryReadPlan.PAN_SHOW_HA_STATE, "<response><result><enabled>no</enabled></result></response>",
                InventoryReadPlan.PAN_SHOW_INTERFACE_ALL, interfaceXml,
                InventoryReadPlan.PAN_SHOW_ROUTING_ROUTE, routeXml);

        ScriptedPaloAltoInventoryTransport transport = new ScriptedPaloAltoInventoryTransport(outputByCmd);
        InventoryJobExecutorFakes.FakeLeaseRepository leaseRepo =
                new InventoryJobExecutorFakes.FakeLeaseRepository(JOB_ID, LEASE_EPOCH, JobState.CLAIMED);
        InventoryJobExecutorFakes.FakeStepAttemptRepository attemptRepo = new InventoryJobExecutorFakes.FakeStepAttemptRepository();
        InventoryJobExecutorFakes.FakeDeviceEnrollmentReadPort devicePort = new InventoryJobExecutorFakes.FakeDeviceEnrollmentReadPort();
        InventoryJobExecutorFakes.FakeDeviceRepository deviceRepository = new InventoryJobExecutorFakes.FakeDeviceRepository();
        InventoryJobExecutorFakes.FakeDeviceInventoryRepository inventoryRepository =
                new InventoryJobExecutorFakes.FakeDeviceInventoryRepository();

        InventoryCapabilityExecutor capabilityExecutor = new InventoryCapabilityExecutor(transport, ref ->
                new com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialMaterial("user", "pw".toCharArray()));
        java.util.List<com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFacts> recordedFacts = new java.util.ArrayList<>();
        InventoryJobExecutor executor = new InventoryJobExecutor(leaseRepo, attemptRepo, devicePort, deviceRepository,
                inventoryRepository, capabilityExecutor, recordingPlatformFacts(recordedFacts));

        InventoryRequest request = InventoryRequest.paloAlto(new ApiTarget("ep-2", "https://fw.example"), "cred-2");

        JobOutcome outcome = executor.execute(JOB_ID, LEASE_EPOCH, DEVICE_ID, request, false);

        assertTrue(outcome instanceof JobOutcome.Completed, "expected Completed, got " + outcome);
        assertTrue(inventoryRepository.recordRunCalled);
        assertFalse(transport.sentCmds.contains("<show><system><info/></system></show>"),
                "PO 2026-10-21: a firewall's inventory never sends show system info");
        assertTrue(transport.sentCmds.containsAll(java.util.List.of(InventoryReadPlan.PAN_TYPE_VERSION,
                InventoryReadPlan.PAN_SHOW_HA_STATE, InventoryReadPlan.PAN_SHOW_INTERFACE_ALL,
                InventoryReadPlan.PAN_SHOW_ROUTING_ROUTE)),
                "type=version, HA state, interfaces and routes are collected");
        assertEquals(InventoryReadPlan.PAN_TYPE_VERSION, transport.sentCmds.get(0), "the identity read comes first");
        // The request is the documented form request: type=version, no cmd, the key in the header only.
        XmlApiSpec versionRequest = transport.sentSpecs.get(0);
        assertEquals("version", versionRequest.type());
        assertTrue(versionRequest.formParams().isEmpty(), "no cmd and no other form field");
        assertEquals(Map.of("X-PAN-KEY", "test-api-key"), versionRequest.headers());

        InventoryRun run = inventoryRepository.lastRecordedRun;
        assertEquals(3, run.contexts().size(), "physical (no hw ports in this scripted response) + vsys 1 + vsys 2");
        assertEquals(1, run.haFacts().size(), "the HA state is still collected");
        assertEquals(java.util.List.of("|" + TV_MODEL + "|" + TV_VERSION), deviceRepository.observedFactRefreshes,
                "model and PAN-OS version come from type=version; type=version carries no hostname, so none is refreshed");
        assertTrue(deviceRepository.observedFactClears.isEmpty(), "both fields were read, so nothing stale is cleared");
        assertEquals(1, recordedFacts.size());
        var facts = recordedFacts.get(0);
        assertEquals(com.securityexpert.nexus.ui2.persistence.device.PanTypeVersion.SOURCE_READ, facts.sourceRead());
        assertEquals(Optional.of(TV_SERIAL), facts.serialNumber());
        assertTrue(facts.uptimeText().isEmpty() && facts.contentVersions().isEmpty() && facts.platformFamily().isEmpty()
                && facts.hotfixLevel().isEmpty(), "uptime, content versions and family are not in type=version: UNKNOWN, never 0");

        InventoryContext physical = contextNamed(run, InventoryContext.PHYSICAL);
        assertTrue(physical.interfaces().isEmpty(), "no <hw> block in this scripted response");
        assertTrue(physical.routes().isEmpty(), "every route here attributes to a vsys through its virtual router");

        InventoryContext vsys1 = contextNamed(run, "1");
        assertEquals(1, vsys1.interfaces().size());
        assertEquals("192.0.2.1/24", vsys1.interfaces().get(0).addresses().get(0).address());
        assertEquals(1, vsys1.routes().size(), "the default virtual router's route, spanning into vsys1");
        assertEquals("default", vsys1.routes().get(0).routeTable().orElseThrow());

        InventoryContext vsys2 = contextNamed(run, "2");
        assertEquals(2, vsys2.interfaces().size(), "ethernet1/2.100 and ethernet1/3");
        assertTrue(vsys2.interfaces().stream().anyMatch(i -> i.name().equals("ethernet1/2.100")
                && i.parent().equals(Optional.of("ethernet1/2"))));
        assertEquals(2, vsys2.routes().size(), "the spanning default route plus VR-DMZ's own route");
        assertTrue(vsys2.routes().stream().anyMatch(r -> r.routeTable().equals(Optional.of("default"))),
                "the default virtual router's route spans into vsys2 too (PM-3)");
        assertTrue(vsys2.routes().stream().anyMatch(r -> r.routeTable().equals(Optional.of("VR-DMZ"))));

        // V184 (G2): the interface's virtual router is persisted and matches its routes' route table; RUNTIME grade.
        assertEquals(Optional.of("default"), vsys1.interfaces().get(0).routingContext());
        assertEquals(Optional.of(InventoryInterface.GRADE_RUNTIME), vsys1.interfaces().get(0).evidenceGrade());
        assertEquals(Optional.of("VR-DMZ"), vsys2.interfaces().stream().filter(i -> i.name().equals("ethernet1/3"))
                .findFirst().orElseThrow().routingContext());
        // V184 (G1): the A flag is kept; the scripted response has no legend, so ECMP stays UNKNOWN.
        assertTrue(vsys2.routes().stream().allMatch(r -> r.active().equals(Optional.of(true)) && r.ecmp().isEmpty()));
        assertEquals(Optional.of(com.securityexpert.nexus.ui2.persistence.device.inventory.InventoryRoute.NEXT_HOP_CONNECTED),
                vsys2.routes().stream().filter(r -> r.routeTable().equals(Optional.of("VR-DMZ"))).findFirst().orElseThrow()
                        .nextHopKind());
    }

    /** A virtual router whose interfaces belong to no vsys (vsys 0) keeps its routes, under physical. */
    @Test
    void paloAltoVirtualRouterWithOnlyUnassignedInterfacesKeepsItsRoutesUnderPhysical() {
        PanRun r = panRun(typeVersionXml(), Optional.empty(), false,
                "<response><result><ifnet>"
                        + "<entry><name>ethernet1/1</name><ip>192.0.2.1/24</ip><vsys>0</vsys><fwd>vr:edge</fwd></entry>"
                        + "<entry><name>ethernet1/2</name><ip>198.51.100.1/24</ip><vsys>1</vsys><fwd>vr:default</fwd></entry>"
                        + "</ifnet></result></response>",
                "<response><result>"
                        + "<entry><destination>0.0.0.0/0</destination><nexthop>192.0.2.254</nexthop>"
                        + "<interface>ethernet1/1</interface><virtual-router>edge</virtual-router><flags>A S</flags></entry>"
                        + "<entry><destination>203.0.113.0/24</destination><nexthop>198.51.100.254</nexthop>"
                        + "<interface>ethernet1/2</interface><virtual-router>default</virtual-router><flags>A S</flags></entry>"
                        + "</result></response>");
        InventoryRun run = r.inventoryRepository().lastRecordedRun;
        InventoryContext physical = contextNamed(run, InventoryContext.PHYSICAL);
        assertEquals(1, physical.routes().size());
        assertEquals("edge", physical.routes().get(0).routeTable().orElseThrow());
        assertEquals(1, contextNamed(run, "1").routes().size());
        assertEquals(2, run.contexts().size(), "no context of its own for vsys 0");
    }

    /** PO 2026-10-21 scope update: show interface all switched off -> never sent; interfaces UNKNOWN, routes and HA still read. */
    @Test
    void paloAltoFirewallWithShowInterfaceAllSwitchedOffRecordsItAsNotCollected() {
        String routeXml = "<response><result>"
                + "<entry><destination>0.0.0.0/0</destination><nexthop>192.0.2.254</nexthop>"
                + "<interface>ethernet1/1</interface><virtual-router>default</virtual-router><flags>A S</flags></entry>"
                + "</result></response>";
        ScriptedPaloAltoInventoryTransport transport = new ScriptedPaloAltoInventoryTransport(Map.of(
                InventoryReadPlan.PAN_TYPE_VERSION, typeVersionXml(),
                InventoryReadPlan.PAN_SHOW_HA_STATE, "<response><result><enabled>no</enabled></result></response>",
                InventoryReadPlan.PAN_SHOW_ROUTING_ROUTE, routeXml));
        InventoryJobExecutorFakes.FakeDeviceInventoryRepository inventoryRepository =
                new InventoryJobExecutorFakes.FakeDeviceInventoryRepository();
        InventoryCapabilityExecutor capabilityExecutor = new InventoryCapabilityExecutor(transport, ref ->
                new com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialMaterial("user", "pw".toCharArray()),
                com.securityexpert.nexus.ui2.jobs.pan.PanFirewallCommandSwitches.from(Map.of(
                        com.securityexpert.nexus.ui2.jobs.pan.PanFirewallCommandSwitches.SHOW_INTERFACE_ALL_VARIABLE, "retired")));
        InventoryJobExecutor executor = new InventoryJobExecutor(
                new InventoryJobExecutorFakes.FakeLeaseRepository(JOB_ID, LEASE_EPOCH, JobState.CLAIMED),
                new InventoryJobExecutorFakes.FakeStepAttemptRepository(), new InventoryJobExecutorFakes.FakeDeviceEnrollmentReadPort(),
                new InventoryJobExecutorFakes.FakeDeviceRepository(), inventoryRepository, capabilityExecutor);

        JobOutcome outcome = executor.execute(JOB_ID, LEASE_EPOCH, DEVICE_ID,
                InventoryRequest.paloAlto(new ApiTarget("ep-2", "https://fw.example"), "cred-2"), false);

        assertTrue(outcome instanceof JobOutcome.Completed, "expected Completed, got " + outcome);
        assertFalse(transport.sentCmds.contains(InventoryReadPlan.PAN_SHOW_INTERFACE_ALL), "switched off: never sent");
        InventoryRun run = inventoryRepository.lastRecordedRun;
        assertEquals(java.util.List.of("pan_show_interface_all"), run.notCollected());
        assertEquals(1, run.contexts().stream().mapToInt(c -> c.routes().size()).sum(), "routes are still read");
        assertEquals(1, run.haFacts().size(), "HA state is still read");
    }

    /** PO 2026-10-21: below_12 -- the interface read is decided from the sw-version of the type=version read in this run. */
    private record BelowTwelveRun(ScriptedPaloAltoInventoryTransport transport, InventoryRun run) {
    }

    private BelowTwelveRun belowTwelveRun(String swVersion) {
        String routeXml = "<response><result>"
                + "<entry><destination>0.0.0.0/0</destination><nexthop>192.0.2.254</nexthop>"
                + "<interface>ethernet1/1</interface><virtual-router>default</virtual-router><flags>A S</flags></entry>"
                + "</result></response>";
        ScriptedPaloAltoInventoryTransport transport = new ScriptedPaloAltoInventoryTransport(Map.of(
                InventoryReadPlan.PAN_TYPE_VERSION, typeVersionXml(TV_SERIAL, TV_MODEL, swVersion),
                InventoryReadPlan.PAN_SHOW_HA_STATE, "<response><result><enabled>no</enabled></result></response>",
                InventoryReadPlan.PAN_SHOW_INTERFACE_ALL, "<response><result><ifnet><entry><name>ethernet1/1</name>"
                        + "<ip>192.0.2.1/24</ip><vsys>1</vsys><fwd>vr:default</fwd><state>up</state></entry></ifnet></result></response>",
                InventoryReadPlan.PAN_SHOW_ROUTING_ROUTE, routeXml));
        InventoryJobExecutorFakes.FakeDeviceInventoryRepository inventoryRepository =
                new InventoryJobExecutorFakes.FakeDeviceInventoryRepository();
        InventoryCapabilityExecutor capabilityExecutor = new InventoryCapabilityExecutor(transport, ref ->
                new com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialMaterial("user", "pw".toCharArray()),
                com.securityexpert.nexus.ui2.jobs.pan.PanFirewallCommandSwitches.from(Map.of(
                        com.securityexpert.nexus.ui2.jobs.pan.PanFirewallCommandSwitches.SHOW_INTERFACE_ALL_VARIABLE, "below_12")));
        InventoryJobExecutor executor = new InventoryJobExecutor(
                new InventoryJobExecutorFakes.FakeLeaseRepository(JOB_ID, LEASE_EPOCH, JobState.CLAIMED),
                new InventoryJobExecutorFakes.FakeStepAttemptRepository(), new InventoryJobExecutorFakes.FakeDeviceEnrollmentReadPort(),
                new InventoryJobExecutorFakes.FakeDeviceRepository(), inventoryRepository, capabilityExecutor);
        JobOutcome outcome = executor.execute(JOB_ID, LEASE_EPOCH, DEVICE_ID,
                InventoryRequest.paloAlto(new ApiTarget("ep-2", "https://fw.example"), "cred-2"), false);
        assertTrue(outcome instanceof JobOutcome.Completed, "expected Completed, got " + outcome);
        return new BelowTwelveRun(transport, inventoryRepository.lastRecordedRun);
    }

    @Test
    void below12SendsShowInterfaceAllOnPanOsBelowTwelve() {
        for (String v : new String[] {"10.2.9", "11.1.4-h7"}) {
            BelowTwelveRun r = belowTwelveRun(v);
            assertTrue(r.transport().sentCmds.contains(InventoryReadPlan.PAN_SHOW_INTERFACE_ALL), v);
            assertEquals(java.util.List.of(), r.run().notCollected(), v);
        }
    }

    @Test
    void below12SkipsShowInterfaceAllOnPanOsTwelveAndRecordsTheReason() {
        BelowTwelveRun r = belowTwelveRun("12.1.2");
        assertFalse(r.transport().sentCmds.contains(InventoryReadPlan.PAN_SHOW_INTERFACE_ALL));
        assertEquals(java.util.List.of("pan_show_interface_all", "pan_os_12_or_later"), r.run().notCollected());
    }

    @Test
    void below12SkipsShowInterfaceAllWhenThePanOsVersionIsUnknown() {
        BelowTwelveRun r = belowTwelveRun(null);
        assertFalse(r.transport().sentCmds.contains(InventoryReadPlan.PAN_SHOW_INTERFACE_ALL));
        assertEquals(java.util.List.of("pan_show_interface_all", "pan_os_version_unknown"), r.run().notCollected());
    }

    /** One firewall inventory run against a scripted type=version answer; returns the pieces a test asserts on. */
    private record PanRun(JobOutcome outcome, ScriptedPaloAltoInventoryTransport transport,
            InventoryJobExecutorFakes.FakeDeviceRepository deviceRepository,
            InventoryJobExecutorFakes.FakeDeviceInventoryRepository inventoryRepository,
            java.util.List<com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFacts> facts) {
    }

    private static PanRun panRun(String typeVersionAnswer, Optional<String> recordedSerial, boolean strict) {
        return panRun(typeVersionAnswer, recordedSerial, strict,
                "<response><result><ifnet><entry><name>ethernet1/1</name>"
                        + "<ip>192.0.2.1/24</ip><vsys>1</vsys><fwd>vr:default</fwd><state>up</state></entry></ifnet></result></response>",
                "<response><result>"
                        + "<entry><destination>0.0.0.0/0</destination><nexthop>192.0.2.254</nexthop>"
                        + "<interface>ethernet1/1</interface><virtual-router>default</virtual-router><flags>A S</flags></entry>"
                        + "</result></response>");
    }

    private static PanRun panRun(String typeVersionAnswer, Optional<String> recordedSerial, boolean strict,
            String interfaceXml, String routeXml) {
        Map<String, String> script = new java.util.HashMap<>(Map.of(
                InventoryReadPlan.PAN_SHOW_HA_STATE, "<response><result><enabled>no</enabled></result></response>",
                InventoryReadPlan.PAN_SHOW_INTERFACE_ALL, interfaceXml,
                InventoryReadPlan.PAN_SHOW_ROUTING_ROUTE, routeXml));
        if (typeVersionAnswer != null) {
            script.put(InventoryReadPlan.PAN_TYPE_VERSION, typeVersionAnswer);
        }
        ScriptedPaloAltoInventoryTransport transport = new ScriptedPaloAltoInventoryTransport(script);
        InventoryJobExecutorFakes.FakeDeviceInventoryRepository inventoryRepository =
                new InventoryJobExecutorFakes.FakeDeviceInventoryRepository();
        InventoryJobExecutorFakes.FakeDeviceRepository deviceRepository = new InventoryJobExecutorFakes.FakeDeviceRepository();
        recordedSerial.ifPresent(serial -> deviceRepository.confirmFacts = Optional.of(
                new com.securityexpert.nexus.ui2.persistence.device.DeviceConfirmFacts(Optional.empty(), Optional.empty(),
                        Optional.empty(), Optional.empty(), Optional.of(serial), Optional.empty(),
                        com.securityexpert.nexus.ui2.persistence.device.DeviceConfirmFacts.IDENTITY_MISMATCH_NONE,
                        Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                        com.securityexpert.nexus.ui2.persistence.device.DeviceConfirmFacts.PEER_FOLLOW_CORROBORATED,
                        Optional.empty())));
        java.util.List<com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFacts> facts = new java.util.ArrayList<>();
        InventoryCapabilityExecutor capabilityExecutor = new InventoryCapabilityExecutor(transport, ref ->
                new com.securityexpert.nexus.ui2.worker.transport.xmlapi.PanCredentialMaterial("user", "pw".toCharArray()));
        InventoryJobExecutor executor = new InventoryJobExecutor(
                new InventoryJobExecutorFakes.FakeLeaseRepository(JOB_ID, LEASE_EPOCH, JobState.CLAIMED),
                new InventoryJobExecutorFakes.FakeStepAttemptRepository(), new InventoryJobExecutorFakes.FakeDeviceEnrollmentReadPort(),
                deviceRepository, inventoryRepository, capabilityExecutor, recordingPlatformFacts(facts));
        JobOutcome outcome = executor.execute(JOB_ID, LEASE_EPOCH, DEVICE_ID,
                InventoryRequest.paloAlto(new ApiTarget("ep-2", "https://fw.example"), "cred-2"), strict);
        return new PanRun(outcome, transport, deviceRepository, inventoryRepository, facts);
    }

    /** PO 2026-10-21: the type=version serial is compared exactly with the recorded baseline -- a match completes. */
    @Test
    void paloAltoFirewallWithAMatchingSerialCompletesUnderTheStrictPosture() {
        PanRun run = panRun(typeVersionXml(), Optional.of(TV_SERIAL), true);
        assertTrue(run.outcome() instanceof JobOutcome.Completed, "expected Completed, got " + run.outcome());
        assertEquals(Optional.of(TV_SERIAL), run.facts().get(0).serialNumber());
    }

    /** A different serial is a mismatch: refused under the strict posture before any further read, a warning otherwise. */
    @Test
    void paloAltoFirewallWithADifferentSerialIsRefusedUnderTheStrictPostureAndWarnsOtherwise() {
        PanRun strict = panRun(typeVersionXml(), Optional.of("OTHER" + "SER0002"), true);
        assertTrue(strict.outcome() instanceof JobOutcome.Failed failed && failed.terminalReason().contains("does not match"),
                "expected a mismatch refusal, got " + strict.outcome());
        assertEquals(java.util.List.of(InventoryReadPlan.PAN_TYPE_VERSION), strict.transport().sentCmds,
                "nothing but type=version was sent");
        assertFalse(strict.inventoryRepository().recordRunCalled);
        PanRun warn = panRun(typeVersionXml(), Optional.of("OTHER" + "SER0002"), false);
        assertTrue(warn.outcome() instanceof JobOutcome.Completed, "the default posture warns and continues: " + warn.outcome());
    }

    /**
     * An unusable type=version answer (error envelope) is never a guessed identity: NOT_EVALUABLE. The strict posture
     * refuses before any read; the default posture continues and records the empty "not collected" record, which
     * clears the previous model and version.
     */
    @Test
    void paloAltoFirewallWithAnUnusableTypeVersionAnswerIsNotEvaluable() {
        PanRun strict = panRun(null, Optional.of(TV_SERIAL), true);
        assertTrue(strict.outcome() instanceof JobOutcome.Failed failed && failed.terminalReason().contains("NOT_EVALUABLE"),
                "expected a NOT_EVALUABLE refusal, got " + strict.outcome());
        assertEquals(java.util.List.of(InventoryReadPlan.PAN_TYPE_VERSION), strict.transport().sentCmds);
        assertFalse(strict.inventoryRepository().recordRunCalled);

        PanRun lenient = panRun("not xml at all", Optional.of(TV_SERIAL), false);
        assertTrue(lenient.outcome() instanceof JobOutcome.Completed, "expected Completed, got " + lenient.outcome());
        assertTrue(lenient.deviceRepository().observedFactRefreshes.isEmpty(), "no guessed model or version");
        assertEquals(java.util.List.of(DEVICE_ID), lenient.deviceRepository().observedFactClears,
                "the previous model and version are cleared, never left standing as current");
        var facts = lenient.facts().get(0);
        assertEquals(com.securityexpert.nexus.ui2.persistence.device.PanSystemInfoRetirement.SOURCE_READ, facts.sourceRead());
        assertTrue(facts.serialNumber().isEmpty(), "UNKNOWN, never a stale or guessed serial");
    }

    /** A field the answer does not carry is UNKNOWN: the others are kept, and the stale model/version are cleared first. */
    @Test
    void paloAltoFirewallWithAMissingModelKeepsTheSerialAndClearsTheStaleFacts() {
        PanRun run = panRun(typeVersionXml(TV_SERIAL, null, TV_VERSION), Optional.empty(), false);
        assertTrue(run.outcome() instanceof JobOutcome.Completed, "expected Completed, got " + run.outcome());
        assertEquals(java.util.List.of(DEVICE_ID), run.deviceRepository().observedFactClears,
                "the old model could otherwise stay as current");
        assertEquals(java.util.List.of("||" + TV_VERSION), run.deviceRepository().observedFactRefreshes,
                "only the version this run did read is written");
        assertEquals(Optional.of(TV_SERIAL), run.facts().get(0).serialNumber());
        assertEquals(com.securityexpert.nexus.ui2.persistence.device.PanTypeVersion.SOURCE_READ, run.facts().get(0).sourceRead());

        PanRun noSerial = panRun(typeVersionXml(null, TV_MODEL, TV_VERSION), Optional.of(TV_SERIAL), false);
        assertTrue(noSerial.outcome() instanceof JobOutcome.Completed, "default posture continues: " + noSerial.outcome());
        assertTrue(noSerial.facts().get(0).serialNumber().isEmpty(), "no serial in the answer: the serial is UNKNOWN");
        assertEquals(com.securityexpert.nexus.ui2.persistence.device.PanTypeVersion.SOURCE_READ, noSerial.facts().get(0).sourceRead());
        PanRun noSerialStrict = panRun(typeVersionXml(null, TV_MODEL, TV_VERSION), Optional.empty(), true);
        assertTrue(noSerialStrict.outcome() instanceof JobOutcome.Failed failed && failed.terminalReason().contains("NOT_EVALUABLE"),
                "no serial to compare: strict refuses, never a guessed match");
    }

    /** First contact (no baseline recorded) is not a mismatch: the run completes with the serial. */
    @Test
    void paloAltoFirewallWithNoBaselineCompletesUnderTheStrictPosture() {
        PanRun run = panRun(typeVersionXml(), Optional.empty(), true);
        assertTrue(run.outcome() instanceof JobOutcome.Completed, "expected Completed, got " + run.outcome());
    }

    private static com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFactsRepository recordingPlatformFacts(
            java.util.List<com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFacts> recorded) {
        return new com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFactsRepository() {
            @Override
            public void record(com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFacts facts) {
                recorded.add(facts);
            }

            @Override
            public Optional<com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFacts> find(String deviceId) {
                return Optional.empty();
            }

            @Override
            public Map<String, com.securityexpert.nexus.ui2.persistence.device.DevicePlatformFacts> findAll() {
                return Map.of();
            }
        };
    }

    private static InventoryContext contextNamed(InventoryRun run, String context) {
        return run.contexts().stream().filter(c -> c.context().equals(context)).findFirst()
                .orElseThrow(() -> new AssertionError("no recorded context named " + context));
    }
}
