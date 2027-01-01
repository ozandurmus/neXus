package com.securityexpert.nexus.ui2.worker.inventory;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.jobs.transport.ConnectionTarget;
import com.securityexpert.nexus.ui2.jobs.transport.TransportSession;
import com.securityexpert.nexus.ui2.persistence.device.VirtualSystemPolicyInstall;
import com.securityexpert.nexus.ui2.worker.inventory.cp.CheckPointVsxStatParser.VsxDevice;

/** GI-1: the per-virtual-system policy read -- its exact literal, what it keeps, and when it stops asking a device. */
class VirtualSystemPolicyReaderTest {

    private static final String ANSWER = "Policy name: PKG-TANGO\nInstall time: Tue Sep 22 23:05:11 2026\n";

    @Test
    void theCommandIsTheP1ContractsNonLoginLiteralWithAnOpaqueDecimalVsid() {
        assertEquals(". /etc/profile.d/CP.sh >/dev/null 2>&1; unset BASH_ENV ENV; vsenv 007 >/dev/null && cpstat -f policy fw",
                InventoryReadPlan.checkPointVsidPolicyRead("007"));
        for (String bad : new String[] {"", "2; reboot", "a", "-1", "2 ", null}) {
            assertThrows(IllegalArgumentException.class, () -> InventoryReadPlan.checkPointVsidPolicyRead(bad), String.valueOf(bad));
        }
    }

    @Test
    void aFullAnswerIsKeptAndAPartialOneSaysWhatIsMissing() {
        ScriptedCheckPointInventoryTransport transport = new ScriptedCheckPointInventoryTransport(Map.of(
                InventoryReadPlan.checkPointVsidPolicyRead("1"), ANSWER,
                InventoryReadPlan.checkPointVsidPolicyRead("2"), "Policy name: PKG-BRAVO\nInstall time:\n",
                InventoryReadPlan.checkPointVsidPolicyRead("3"), "Policy name: PKG-BRAVO\nInstall time: yesterday\n",
                InventoryReadPlan.checkPointVsidPolicyRead("4"), ""));
        VirtualSystemPolicyReader reader = reader(transport);
        List.of("1", "2", "3", "4").forEach(reader::read);

        List<VirtualSystemPolicyInstall> reads = reader.reads();
        assertEquals(Optional.of("PKG-TANGO"), reads.get(0).policyName());
        assertEquals(Optional.of(Instant.parse("2026-09-22T20:05:11Z")), reads.get(0).installedAt());
        assertEquals(Optional.empty(), reads.get(0).unknownReason());
        assertEquals(Optional.of(VirtualSystemPolicyReader.REASON_NO_TIME), reads.get(1).unknownReason());
        assertEquals(Optional.of(VirtualSystemPolicyReader.REASON_TIME_UNPARSED), reads.get(2).unknownReason());
        assertEquals(Optional.of(VirtualSystemPolicyReader.REASON_EMPTY), reads.get(3).unknownReason());
        assertEquals(4, transport.execCallCount(), "every virtual system is asked");
    }

    @Test
    void afterThreeFailedReadsInARowTheDeviceIsNotAskedAgainAndEveryRemainingVirtualSystemSaysSo() {
        ScriptedCheckPointInventoryTransport transport = new ScriptedCheckPointInventoryTransport(Map.of());
        transport.timeOutExecChannelEntirely();
        VirtualSystemPolicyReader reader = reader(transport);
        List.of("1", "2", "3", "4", "5").forEach(reader::read);

        assertEquals(3, transport.execCallCount());
        assertEquals(0, transport.execInteractiveCallCount(), "no retry over a second channel");
        assertEquals(2, reader.notAsked());
        assertEquals(List.of("1", "2", "3", "4", "5"), reader.reads().stream().map(VirtualSystemPolicyInstall::context).toList());
        assertEquals(Optional.of(VirtualSystemPolicyReader.REASON_TIMED_OUT), reader.reads().get(2).unknownReason());
        assertEquals(Optional.of(VirtualSystemPolicyReader.REASON_NOT_ASKED), reader.reads().get(3).unknownReason());
        assertTrue(reader.reads().stream().allMatch(r -> r.policyName().isEmpty() && r.installedAt().isEmpty()));
    }

    @Test
    void aSuccessfulReadResetsTheFailureCount() {
        // Unscripted commands throw in the double, which the reader takes as a read that could not be run.
        ScriptedCheckPointInventoryTransport transport = new ScriptedCheckPointInventoryTransport(
                Map.of(InventoryReadPlan.checkPointVsidPolicyRead("3"), ANSWER));
        VirtualSystemPolicyReader reader = reader(transport);
        List.of("1", "2", "3", "4", "5").forEach(reader::read);

        assertEquals(5, transport.execCallCount());
        assertEquals(0, reader.notAsked());
        assertEquals(Optional.of(VirtualSystemPolicyReader.REASON_NOT_RUN), reader.reads().get(0).unknownReason());
        assertFalse(reader.reads().get(2).unknownReason().isPresent());
    }

    @Test
    void aTableRowWithAValueIsUsedAndNothingIsSent() {
        ScriptedCheckPointInventoryTransport transport = new ScriptedCheckPointInventoryTransport(Map.of());
        VirtualSystemPolicyReader reader = reader(transport);
        reader.read(row("1", "Policy-A", "5Sep2019 22:07"));
        reader.read(row("2", "Policy-A", "20Sep2019 22:07:33"));
        reader.read(row("3", "<No Policy>", ""));
        reader.read(row("4", "-", "-"));
        reader.read(row("5", "", ""));

        assertEquals(0, transport.execCallCount());
        List<VirtualSystemPolicyInstall> reads = reader.reads();
        assertEquals(Optional.of("Policy-A"), reads.get(0).policyName());
        assertEquals(Optional.of("5Sep2019 22:07"), reads.get(0).installedAtText());
        assertEquals(Optional.of(Instant.parse("2019-09-05T19:07:00Z")), reads.get(0).installedAt());
        assertEquals(Optional.of(Instant.parse("2019-09-20T19:07:33Z")), reads.get(1).installedAt());
        for (VirtualSystemPolicyInstall none : reads.subList(2, 5)) {
            assertEquals(Optional.of(VirtualSystemPolicyReader.NO_POLICY), none.policyName());
            assertEquals(Optional.empty(), none.installedAt());
        }
        assertTrue(reads.stream().allMatch(r -> r.unknownReason().isEmpty()));
    }

    @Test
    void aRowThatGivesNoValueFallsBackToTheCpstatRead() {
        List<VsxDevice> rows = List.of(
                new VsxDevice("1", "S", "VS-TANGO"),
                row("2", "Policy-A", "yesterday"),
                row("3", "Policy-A", ""),
                row("4", "-", "20Sep2019 22:07"),
                row("5", "Policy-Long-Na...", "20Sep2019 22:07"),
                row("6", "Policy-Long-Na\u2026", "20Sep2019 22:07"));
        ScriptedCheckPointInventoryTransport transport = new ScriptedCheckPointInventoryTransport(rows.stream()
                .collect(java.util.stream.Collectors.toMap(r -> InventoryReadPlan.checkPointVsidPolicyRead(r.vsid()),
                        r -> "6".equals(r.vsid()) ? "Num. connections: 3\n" : ANSWER)));
        VirtualSystemPolicyReader reader = reader(transport);
        rows.forEach(reader::read);

        assertEquals(6, transport.execCallCount());
        assertTrue(reader.reads().subList(0, 5).stream().allMatch(r -> r.policyName().equals(Optional.of("PKG-TANGO"))));
        VirtualSystemPolicyInstall cut = reader.reads().get(5);
        assertEquals(Optional.empty(), cut.policyName());
        assertEquals(Optional.of(VirtualSystemPolicyReader.REASON_NAME_CUT + "; " + VirtualSystemPolicyReader.REASON_NO_NAME),
                cut.unknownReason());
    }

    @Test
    void emptyAnswersAreFailedReadsAndStopTheDeviceAfterThreeWhileTableValuesAreStillUsed() {
        ScriptedCheckPointInventoryTransport transport = new ScriptedCheckPointInventoryTransport(Map.of(
                InventoryReadPlan.checkPointVsidPolicyRead("1"), "",
                InventoryReadPlan.checkPointVsidPolicyRead("2"), "\n",
                InventoryReadPlan.checkPointVsidPolicyRead("3"), ""));
        VirtualSystemPolicyReader reader = reader(transport);
        List.of("1", "2", "3", "4").forEach(reader::read);
        reader.read(row("5", "Policy-A", "20Sep2019 22:07"));

        assertEquals(3, transport.execCallCount());
        assertEquals(1, reader.notAsked());
        assertEquals(Optional.of(VirtualSystemPolicyReader.REASON_EMPTY), reader.reads().get(2).unknownReason());
        assertEquals(Optional.of(VirtualSystemPolicyReader.REASON_NOT_ASKED), reader.reads().get(3).unknownReason());
        assertEquals(Optional.of("Policy-A"), reader.reads().get(4).policyName());
    }

    @Test
    void aCutNameWithoutACpstatValueKeepsItsVisibleStartAndTimeApartFromThePolicyName() {
        ScriptedCheckPointInventoryTransport transport = new ScriptedCheckPointInventoryTransport(Map.of(
                InventoryReadPlan.checkPointVsidPolicyRead("1"), "",
                InventoryReadPlan.checkPointVsidPolicyRead("2"), "Num. connections: 3\n",
                InventoryReadPlan.checkPointVsidPolicyRead("3"), ANSWER,
                InventoryReadPlan.checkPointVsidPolicyRead("4"), "",
                InventoryReadPlan.checkPointVsidPolicyRead("5"), ""));
        VirtualSystemPolicyReader reader = reader(transport);
        reader.read(row("1", "Policy-Long-Na...", "20Sep2019 22:07"));
        reader.read(row("2", "Policy-Long-Na\u2026", "20Sep2019 22:07"));
        reader.read(row("3", "Policy-Long-Na...", "20Sep2019 22:07"));
        reader.read(row("4", "Policy-Long-Na...", "yesterday"));
        reader.read(row("5", "...", "20Sep2019 22:07"));

        for (VirtualSystemPolicyInstall cut : reader.reads().subList(0, 2)) {
            assertEquals(Optional.empty(), cut.policyName(), "a cut name is never the policy name");
            assertEquals(Optional.of("Policy-Long-Na"), cut.cutPolicyName());
            assertEquals(Optional.of("20Sep2019 22:07"), cut.installedAtText());
            assertEquals(Optional.of(Instant.parse("2019-09-20T19:07:00Z")), cut.installedAt());
            assertTrue(cut.unknownReason().orElseThrow().startsWith(VirtualSystemPolicyReader.REASON_NAME_CUT));
        }
        assertEquals(Optional.of("PKG-TANGO"), reader.reads().get(2).policyName(), "a full name from cpstat wins");
        assertEquals(Optional.empty(), reader.reads().get(2).cutPolicyName());
        for (VirtualSystemPolicyInstall nothing : reader.reads().subList(3, 5)) {
            assertEquals(Optional.empty(), nothing.cutPolicyName());
            assertEquals(Optional.empty(), nothing.installedAt());
        }
    }

    @Test
    void aCutNameIsKeptWhenTheDeviceIsNoLongerAsked() {
        ScriptedCheckPointInventoryTransport transport = new ScriptedCheckPointInventoryTransport(Map.of());
        transport.timeOutExecChannelEntirely();
        VirtualSystemPolicyReader reader = reader(transport);
        List.of("1", "2", "3").forEach(reader::read);
        reader.read(row("4", "Policy-Long-Na...", "20Sep2019 22:07"));

        assertEquals(3, transport.execCallCount());
        assertEquals(Optional.of("Policy-Long-Na"), reader.reads().get(3).cutPolicyName());
        assertTrue(reader.reads().get(3).installedAt().isPresent());
    }

    private static VsxDevice row(String vsid, String policy, String installedAt) {
        return new VsxDevice(vsid, "S", "VS-TANGO", Optional.of(policy), Optional.of(installedAt));
    }

    private static VirtualSystemPolicyReader reader(ScriptedCheckPointInventoryTransport transport) {
        TransportSession session = ((com.securityexpert.nexus.ui2.jobs.transport.ConnectResult.Authenticated) transport.connect(
                new ConnectionTarget("ep-1", "gw-a-host", 22), null, java.time.Duration.ofSeconds(1))).session();
        return new VirtualSystemPolicyReader(transport, session);
    }
}
