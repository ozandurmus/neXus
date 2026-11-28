package com.securityexpert.nexus.ui2.service.logdetect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.time.Duration;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.PendingChunk;
import com.securityexpert.nexus.ui2.service.logdetect.LogDetectionService.PassSummary;
import com.securityexpert.nexus.ui2.service.systemlog.SystemLogReadFixture;

/**
 * Root cause G980 (2026-11-28), end to end through the real masked read path: a {@code cp_messages} chunk is masked by
 * {@code LogMasking}, matched, counted and evaluated. Hardware markers ({@code hw.mce}, {@code hw.edac.ce}) are layer A
 * findings (rule {@code layer-a-severity}, kind {@code MARKER}), never layer B; the storage markers of list version
 * {@code markers-p1-2} and a Gaia syslog severity ({@code sev.cp.*}) become findings too. Nothing reaches CRITICAL: every
 * marker and severity value is PROVISIONAL. Synthetic lines; the inventory name maps to the masked {@code FW-TANGO-04}.
 */
class LogDetectionStorageAndSyslogSeverityTest {
    private static final LocalDate DAY = LocalDate.of(2026, 11, 24);
    private static final DateTimeFormatter GAIA = DateTimeFormatter.ofPattern("MMM d HH:mm:ss yyyy", Locale.ENGLISH);

    private static String line(int minute, String text) {
        LocalDateTime t = DAY.atStartOfDay().plusHours(3).plusMinutes(minute);
        return GAIA.format(t) + " edge-fw-01 " + text + "\n";
    }

    private static PassSummary run(InMemoryLogDetectionRepository repo, SystemLogReadFixture fixture) {
        return new LogDetectionService(repo, fixture.service(), new HardwareMarkers(new LogKeyToken(SystemLogReadFixture.PRIVACY_KEY)))
                .runOnce(10, Duration.ofMinutes(1));
    }

    @Test
    void hardwareStorageAndSyslogSeverityLinesBecomeLayerAFindingsCappedAtAttention(@TempDir Path dir) throws Exception {
        var fixture = new SystemLogReadFixture(dir);
        fixture.chunk("c-hw", SystemLogReadFixture.bytes(String.join("",
                line(0, "kernel: [Hardware Error]: Machine check events logged"),
                line(1, "kernel: EDAC MC0: 1 CE memory read error on CPU_SrcID#0_MC#0_Chan#1_DIMM#0 (channel:1 slot:0 page:0x1)"),
                line(2, "kernel: ata1.00: exception Emask 0x0 SAct 0x0 SErr 0x0 action 0x0"),
                line(2, "kernel: ata1.00: failed command: READ FPDMA QUEUED"),
                line(2, "kernel: ata1.00: error: { UNC }"),
                line(3, "kernel: sd 0:0:0:0: [sda] Sense Key : Medium Error [current] [descriptor]"),
                line(3, "kernel: sd 0:0:0:0: [sda]  Add. Sense: Unrecovered read error - auto reallocate failed"),
                line(4, "kernel: end_request: I/O error, dev sda, sector 123456"),
                line(5, "kernel: md/raid1:md0: Disk failure on sdb1, disabling device."),
                line(5, "kernel: md/raid1:md0: Operation continuing on 1 devices."),
                line(6, "mdadm[2211]: Fail event detected on md device /dev/md0, component device /dev/sdb1"),
                line(7, "smartd[1234]: Device: /dev/sda [SAT], 8 Currently unreadable (pending) sectors"),
                line(8, "kernel: megaraid_sas 0000:03:00.0: FW in FAULT state!!"),
                line(9, "kernel: sd 2:0:1:0: Device offlined - not ready after error recovery"),
                line(10, "xpand[4321]: [ERROR] failed to apply configuration"),
                line(11, "sshd[123]: error: kex_exchange_identification: Connection closed by remote host 192.0.2.7"),
                line(12, "routed[77]: CRIT: synthetic critical line"),
                line(13, "sshd[123]: Accepted publickey for synthetic from 192.0.2.7 port 22 ssh2"),
                line(14, "cpd[55]: certificate error rate low"))));
        var repo = new InMemoryLogDetectionRepository();
        repo.pending.add(new PendingChunk("c-hw", "dev-1", "cp_messages", "job-c-hw", DAY));

        PassSummary pass = run(repo, fixture);

        assertEquals(1, pass.chunksIndexed());
        Set<String> markers = repo.findings.values().stream().map(FindingRow::markerId).collect(Collectors.toCollection(java.util.TreeSet::new));
        assertEquals(new java.util.TreeSet<>(List.of("hw.mce", "hw.edac.ce", "disk.ata", "disk.medium", "io.error", "raid.degraded",
                "disk.smart", "raid.ctrl", "disk.offline", "sev.cp.err", "sev.cp.crit")), markers);
        for (FindingRow f : repo.findings.values()) {
            assertEquals(LogFindingEvaluator.RULE_ID, f.ruleId(), "hardware and severity evidence is layer A: " + f.markerId());
            assertEquals("ATTENTION", f.severity(), f.markerId() + " is PROVISIONAL: never CRITICAL, never below ATTENTION here");
            assertEquals(f.markerId().startsWith("sev.") ? "VENDOR_SEVERITY" : "MARKER", f.kind(), f.markerId());
            assertEquals(HardwareMarkers.LIST_VERSION, f.markerListVersion());
        }
        FindingRow crit = finding(repo, "sev.cp.crit");
        assertEquals("WEIGHT_1_PROVISIONAL_CAPPED", crit.severityRule());
        assertTrue(crit.labels().contains("PROVISIONAL_CAP"));
        assertEquals("routed", crit.keyToken());
        Set<String> errKeys = repo.findings.values().stream().filter(f -> f.markerId().equals("sev.cp.err")).map(FindingRow::keyToken)
                .collect(Collectors.toSet());
        assertEquals(Set.of("xpand", "sshd"), errKeys, "one finding per program tag");
        assertEquals("md0", finding(repo, "raid.degraded").keyToken());
        assertEquals(3, finding(repo, "raid.degraded").eventCount(), "the two kernel lines and the mdadm line of md0 share one finding");
        assertEquals(Set.of("sda", "ata1.00"), repo.findings.values().stream().filter(f -> f.markerId().equals("disk.medium"))
                .map(FindingRow::keyToken).collect(Collectors.toSet()), "SCSI sense lines key on the disk, the libata UNC line on its port");
        assertEquals("sda", finding(repo, "disk.smart").keyToken());
        assertEquals("ata1.00", finding(repo, "disk.ata").keyToken());
        assertFalse(repo.events.toString().contains("edge-fw-01"), "the raw host name never reaches a stored row");
    }

    @Test
    void aLineWithALeadingSyslogPriorityIsParsedAndItsSeverityIsRead(@TempDir Path dir) throws Exception {
        var fixture = new SystemLogReadFixture(dir);
        fixture.chunk("c-pri", SystemLogReadFixture.bytes(String.join("",
                "<11>" + line(0, "cpd[55]: synthetic line with an error priority").trim() + "\n",
                "<14>" + line(1, "cpd[55]: synthetic informational line").trim() + "\n",
                "<10>" + line(2, "kernel: [Hardware Error]: Machine check events logged").trim() + "\n")));
        var repo = new InMemoryLogDetectionRepository();
        repo.pending.add(new PendingChunk("c-pri", "dev-1", "cp_messages", "job-c-pri", DAY));

        run(repo, fixture);

        assertEquals(0, repo.states.get("c-pri").unparsed(), "a PRI before the Gaia time is not an unparsed line");
        assertEquals(Set.of("sev.cp.err", "sev.cp.crit", "hw.mce"),
                repo.findings.values().stream().map(FindingRow::markerId).collect(Collectors.toSet()),
                "PRI 11 = user.err; PRI 14 = user.info (S 0.15, below the evidence floor); PRI 10 = user.crit");
    }

    private static FindingRow finding(InMemoryLogDetectionRepository repo, String marker) {
        return repo.findings.values().stream().filter(f -> f.markerId().equals(marker)).findFirst()
                .orElseThrow(() -> new AssertionError("missing " + marker));
    }
}
