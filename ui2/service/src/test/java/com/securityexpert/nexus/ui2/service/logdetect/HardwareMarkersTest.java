package com.securityexpert.nexus.ui2.service.logdetect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.service.logdetect.HardwareMarkers.Hit;

/** The closed marker list of layer A on masked synthetic lines (FW-TANGO-04 style names only). */
class HardwareMarkersTest {
    private final HardwareMarkers markers = new HardwareMarkers(new LogKeyToken("synthetic-test-key-synthetic-test-key".getBytes()));

    private static final String SLOT = "CPU_SrcID#1_MC#0_Chan#2_DIMM#0";

    private List<Hit> hits(String line) {
        return markers.match(line);
    }

    @Test
    void edacCorrectedErrorCarriesTheClosedSlotLabelAsItsKey() {
        var hits = hits("Nov 24 01:02:03 2026 FW-TANGO-04 kernel: EDAC MC0: 1 CE memory read error on " + SLOT
                + " (channel:2 slot:0 page:0x1 offset:0x0 grain:32 syndrome:0x0 - area:DRAM err_code:0001:0090)");
        assertEquals(1, hits.size());
        assertEquals("hw.edac.ce", hits.get(0).marker().id());
        assertEquals(SLOT, hits.get(0).keyToken());
        assertEquals(0.8, hits.get(0).marker().weight());
    }

    @Test
    void uncorrectedErrorIsAnotherMarkerWithWeightOne() {
        var hits = hits("Nov 24 01:02:03 2026 FW-TANGO-04 kernel: EDAC MC0: 1 UE memory read error on " + SLOT + " (channel:2)");
        assertEquals("hw.edac.ue", hits.get(0).marker().id());
        assertEquals(1.0, hits.get(0).marker().weight());
        assertFalse(hits.get(0).marker().suppressible(), "an S = 1.0 marker cannot be suppressed by rule");
    }

    @Test
    void anUnknownSlotWordBecomesAKeyedOpaqueTokenNeverTheWord() {
        var hits = hits("Nov 24 01:02:03 2026 FW-TANGO-04 kernel: EDAC MC0: 1 CE memory read error on some-label-with-name (x)");
        String key = hits.get(0).keyToken();
        assertTrue(key.matches("k-[0-9a-f]{12}"), key);
        assertEquals(key, hits("Nov 24 05:00:00 2026 FW-TANGO-04 kernel: EDAC MC0: 3 CE memory read error on some-label-with-name (y)")
                .get(0).keyToken(), "equality only: the same word gives the same token");
    }

    @Test
    void machineCheckPanicOopsOomIoAndReadOnlyAreRecognised() {
        assertEquals("hw.mce", hits("Nov 24 01:00:00 2026 FW-TANGO-04 kernel: [Hardware Error]: Machine check events logged").get(0).marker().id());
        assertEquals("kern.panic", hits("Nov 24 01:00:00 2026 FW-TANGO-04 kernel: Kernel panic - not syncing: Fatal exception").get(0).marker().id());
        assertEquals("kern.oops", hits("Nov 24 01:00:00 2026 FW-TANGO-04 kernel: BUG: unable to handle kernel paging request at 0x0").get(0).marker().id());
        var oom = hits("Nov 24 01:00:00 2026 FW-TANGO-04 kernel: Out of memory: Kill process 4242 (fwk_wd) score 900 or sacrifice child").get(0);
        assertEquals("kern.oom", oom.marker().id());
        assertTrue(oom.keyToken().matches("k-[0-9a-f]{12}"), "the process name is always a keyed opaque token: " + oom.keyToken());
        assertFalse(oom.keyToken().contains("fwk_wd"), "never the name itself");
        var io = hits("Nov 24 01:00:00 2026 FW-TANGO-04 kernel: blk_update_request: I/O error, dev sda, sector 123").get(0);
        assertEquals("io.error", io.marker().id());
        assertEquals("sda", io.keyToken());
        assertEquals("fs.readonly", hits("Nov 24 01:00:00 2026 FW-TANGO-04 kernel: EXT4-fs (dm-0): Remounting filesystem read-only").get(0).marker().id());
    }

    @Test
    void everyKeyFitsTheStoredCharacterSetWhateverTheProcessOrDeviceWord() {
        java.util.regex.Pattern stored = java.util.regex.Pattern.compile("[A-Za-z0-9#_.:-]{0,64}"); // the V272 key_token CHECK
        for (String process : new String[] {"g++", "c++filt", "a:b", "naïve", "weird'name", "a".repeat(64), "{}[]", "-", "k-0123456789ab"}) {
            var hits = hits("Nov 24 01:00:00 2026 FW-TANGO-04 kernel: Out of memory: Killed process 4242 (" + process + ") score 900");
            assertEquals("kern.oom", hits.get(0).marker().id(), process);
            assertTrue(stored.matcher(hits.get(0).keyToken()).matches(), "process word breaks the stored character set: " + process.length());
            assertTrue(hits.get(0).keyToken().matches("k-[0-9a-f]{12}"), process);
        }
        for (String slot : new String[] {"a+b", "some label", "ü", "x".repeat(80)}) {
            var hits = hits("Nov 24 01:00:00 2026 FW-TANGO-04 kernel: EDAC MC0: 1 CE memory read error on " + slot + " (x)");
            assertTrue(stored.matcher(hits.get(0).keyToken()).matches(), "slot word breaks the stored character set");
        }
        assertEquals("", hits("Nov 24 01:00:00 2026 FW-TANGO-04 kernel: Out of memory: Killed process 4242 and no name").get(0).keyToken());
    }

    @Test
    void aProcessNameWithoutAKeyedTokenCollapsesToOtherNeverToTheName() {
        var plain = new HardwareMarkers(null);
        var hits = plain.match("Nov 24 01:00:00 2026 FW-TANGO-04 kernel: Out of memory: Killed process 4242 (g++) score 900");
        assertEquals("OTHER", hits.get(0).keyToken());
    }

    @Test
    void theBootBannerIsAnAnchorNotASeverityMarker() {
        var hit = hits("Nov 24 01:00:05 2026 FW-TANGO-04 kernel: Linux version 3.10.0 (builder@host) (gcc version 4.8.5) #1 SMP").get(0);
        assertEquals("kern.boot", hit.marker().id());
        assertTrue(hit.marker().anchor());
        assertEquals(0.15, hit.marker().weight());
    }

    @Test
    void ordinaryLinesAndNearMissesMatchNothing() {
        assertTrue(hits("Nov 24 01:00:00 2026 FW-TANGO-04 sshd[123]: Accepted publickey for USR-0123456789 from 192.0.2.7").isEmpty());
        assertTrue(hits("Nov 24 01:00:00 2026 FW-TANGO-04 kernel: EDAC MC0: initialised, no errors").isEmpty());
        assertTrue(hits("Nov 24 01:00:00 2026 FW-TANGO-04 cpd[55]: certificate error rate low").isEmpty());
        assertTrue(hits("").isEmpty());
        assertTrue(hits(null).isEmpty());
    }

    @Test
    void everyMarkerStartsProvisionalAndTheListIsVersioned() {
        for (var m : HardwareMarkers.LIST) assertEquals(LogProvenance.PROVISIONAL, m.provenance(), m.id());
        assertEquals(15, HardwareMarkers.LIST.size());
        assertEquals("markers-p1-2", HardwareMarkers.LIST_VERSION);
        assertFalse(HardwareMarkers.LIST_VERSION.isBlank());
    }

    @Test
    void storageMarkersOfListVersionTwoRecogniseKernelSmartdMdadmAndControllerForms() {
        String h = "Nov 24 01:00:00 2026 FW-TANGO-04 ";
        assertEquals("disk.medium", only(h + "kernel: sd 0:0:0:0: [sda] Sense Key : Medium Error [current] [descriptor]"));
        assertEquals("disk.medium", only(h + "kernel: sd 0:0:0:0: [sda]  Add. Sense: Unrecovered read error - auto reallocate failed"));
        assertEquals("disk.medium", only(h + "kernel: ata1.00: error: { UNC }"));
        assertEquals("disk.ata", only(h + "kernel: ata1.00: exception Emask 0x0 SAct 0x0 SErr 0x0 action 0x0"));
        assertEquals("disk.ata", only(h + "kernel: ata3.00: failed command: WRITE DMA"));
        assertEquals("disk.offline", only(h + "kernel: sd 2:0:1:0: rejecting I/O to offline device"));
        assertEquals("disk.offline", only(h + "kernel: sd 2:0:1:0: Device h-6c71da6d4b - not ready after error recovery"));
        assertEquals("disk.smart", only(h + "smartd[1234]: Device: /dev/sda [SAT], FAILED SMART self-check. BACK UP DATA NOW!"));
        assertEquals("disk.smart", only(h + "smartd[1234]: Device: /dev/sdb [SAT], 2 Offline uncorrectable sectors"));
        assertEquals("raid.degraded", only(h + "kernel: raid1: Disk failure on sdb2, disabling device."));
        assertEquals("raid.degraded", only(h + "kernel: md/raid1:md0: Operation continuing on 1 devices."));
        assertEquals("raid.degraded", only(h + "kernel: md: kicking non-fresh sdb1 from array!"));
        assertEquals("raid.degraded", only(h + "mdadm[2211]: DegradedArray event detected on md device /dev/md1"));
        assertEquals("raid.ctrl", only(h + "kernel: megaraid_sas 0000:03:00.0: FW in FAULT state!!"));
        assertEquals("raid.ctrl", only(h + "kernel: mpt2sas0: fault_state(0x2622)!"));
        assertEquals("sda", hits(h + "kernel: sd 0:0:0:0: [sda] Sense Key : Medium Error [current]").get(0).keyToken());
        assertEquals("ata3.00", hits(h + "kernel: ata3.00: failed command: WRITE DMA").get(0).keyToken());
        assertEquals("sdb", hits(h + "smartd[1]: Device: /dev/sdb [SAT], 2 Offline uncorrectable sectors").get(0).keyToken());
        assertEquals("md1", hits(h + "mdadm[2211]: DegradedArray event detected on md device /dev/md1").get(0).keyToken());
        assertEquals("", hits(h + "kernel: raid1: Disk failure on sdb2, disabling device.").get(0).keyToken());
    }

    @Test
    void storageNearMissesMatchNothing() {
        String h = "Nov 24 01:00:00 2026 FW-TANGO-04 ";
        assertTrue(hits(h + "kernel: md: md0 stopped.").isEmpty());
        assertTrue(hits(h + "kernel: md/raid1:md0: active with 2 out of 2 mirrors").isEmpty());
        assertTrue(hits(h + "kernel: ata1: SATA link up 6.0 Gbps (SStatus 133 SControl 300)").isEmpty());
        assertTrue(hits(h + "smartd[1234]: Device: /dev/sda [SAT], opened").isEmpty());
        assertTrue(hits(h + "kernel: sd 0:0:0:0: [sda] 937703088 512-byte logical blocks").isEmpty());
        assertTrue(hits(h + "kernel: megaraid_sas 0000:03:00.0: FW now in Ready state").isEmpty());
    }

    @Test
    void storageMarkersAreProvisionalBelowWeightOneAndExemptFromFleetBackgroundOnly() {
        for (String id : new String[] {"disk.medium", "disk.ata", "disk.offline", "disk.smart", "raid.degraded", "raid.ctrl"}) {
            var m = HardwareMarkers.byId(id).orElseThrow();
            assertTrue(m.weight() < 1.0, id + ": no S = 1.0 storage marker, so none can ever be CRITICAL or unsuppressible");
            assertTrue(m.weight() >= LogSeverity.EVIDENCE_FLOOR, id);
            assertTrue(m.exemptFromFleetBackground(), id);
            assertFalse(m.exemptFromChronic(), id);
        }
    }

    private String only(String line) {
        var h = hits(line);
        assertEquals(1, h.size(), line);
        return h.get(0).marker().id();
    }

    @Test
    void hardwareExemptionFollowsDesignSection34() {
        assertTrue(HardwareMarkers.byId("hw.edac.ue").orElseThrow().exemptFromChronic());
        assertFalse(HardwareMarkers.byId("hw.edac.ce").orElseThrow().exemptFromChronic());
        assertTrue(HardwareMarkers.byId("hw.edac.ce").orElseThrow().exemptFromFleetBackground());
        assertFalse(HardwareMarkers.byId("kern.oops").orElseThrow().exemptFromFleetBackground());
    }
}
