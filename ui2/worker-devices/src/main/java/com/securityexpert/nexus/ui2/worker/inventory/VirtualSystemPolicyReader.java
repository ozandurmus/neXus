package com.securityexpert.nexus.ui2.worker.inventory;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import com.securityexpert.nexus.ui2.jobs.transport.ExecResult;
import com.securityexpert.nexus.ui2.jobs.transport.ExecSpec;
import com.securityexpert.nexus.ui2.jobs.transport.TransportSession;
import com.securityexpert.nexus.ui2.persistence.device.VirtualSystemPolicyInstall;
import com.securityexpert.nexus.ui2.worker.inventory.cp.CheckPointVsxStatParser.VsxDevice;
import com.securityexpert.nexus.ui2.worker.inventory.policy.CheckPointPolicyParser;
import com.securityexpert.nexus.ui2.worker.inventory.policy.PolicyInstallRead;
import com.securityexpert.nexus.ui2.jobs.transport.DeviceTransport;

/**
 * GI-1 (PO 2026-12-30): the installed policy of one virtual system after the other, in the inventory run's own session.
 * The {@code vsx stat -v} row the run already read is used when it gives a value; only otherwise is the device asked.
 * One exec per virtual system, 30 s, no retry and no second channel. After {@link #STOP_AFTER_FAILURES} reads in a row
 * that did not run successfully the device is not asked again in this run, and every remaining virtual system says so.
 * One instance per device per run. Raw output is parsed in memory and dropped.
 * When the row's policy name is cut off and the {@code cpstat} read gives none, the row's visible start and its parsed
 * time are kept as a cut name, never as the policy name.
 */
final class VirtualSystemPolicyReader {

    static final int STOP_AFTER_FAILURES = 3;
    static final Duration TIMEOUT = Duration.ofSeconds(30);
    static final String REASON_NOT_ASKED = "not asked: the read failed " + STOP_AFTER_FAILURES
            + " times in a row on this device in this run";
    static final String REASON_NOT_RUN = "the read could not be run";
    static final String REASON_TIMED_OUT = "the read timed out";
    static final String REASON_EXIT = "the read ended with an error";
    static final String REASON_EMPTY = "the answer is empty";
    static final String REASON_NAME_CUT = "the policy name in the virtual system table is cut off";
    static final String REASON_NO_NAME = "the answer has no policy name line";
    static final String REASON_NO_TIME = "the answer has no install time line";
    static final String REASON_TIME_UNPARSED = "the install time in the answer could not be parsed";

    /** The stored name of "no policy installed", as the monitoring service already reads it. */
    static final String NO_POLICY = "-";

    private static final System.Logger LOG = System.getLogger(VirtualSystemPolicyReader.class.getName());

    private final DeviceTransport transport;
    private final TransportSession session;
    private final List<VirtualSystemPolicyInstall> reads = new ArrayList<>();
    private int failuresInARow;
    private int notAsked;

    VirtualSystemPolicyReader(DeviceTransport transport, TransportSession session) {
        this.transport = transport;
        this.session = session;
    }

    /** The row's own value when it has one (no command is sent), else the {@code cpstat} read. */
    void read(VsxDevice device) {
        long start = System.currentTimeMillis();
        Optional<VirtualSystemPolicyInstall> row = fromRow(device);
        if (row.isPresent()) {
            keep(row.get(), "VSX_STAT", start);
            return;
        }
        read(device.vsid(), device.policyName().filter(VirtualSystemPolicyReader::cutOff).isPresent(), cutRow(device));
    }

    void read(String vsid) {
        read(vsid, false, Optional.empty());
    }

    /** What a row with a cut name still says: the visible start of the name and the install time. */
    private record CutRow(String visibleName, String installedAtText, Instant installedAt) {
    }

    private void read(String vsid, boolean nameCutInTable, Optional<CutRow> cutRow) {
        if (failuresInARow >= STOP_AFTER_FAILURES) {
            notAsked++;
            reads.add(withCutRow(unknown(vsid, nameCutInTable ? REASON_NAME_CUT + "; " + REASON_NOT_ASKED : REASON_NOT_ASKED),
                    cutRow));
            return;
        }
        long start = System.currentTimeMillis();
        ExecResult result = null;
        try {
            result = transport.exec(session, new ExecSpec(InventoryReadPlan.checkPointVsidPolicyRead(vsid)), TIMEOUT);
        } catch (RuntimeException e) {
            com.securityexpert.nexus.ui2.worker.transport.EndpointRuntime.rethrow(e);
        }
        String failure = null;
        String output = "";
        if (result instanceof ExecResult.Completed completed) {
            if (completed.exitStatus() == 0) {
                output = completed.output();
                failure = output.isBlank() ? REASON_EMPTY : null;
            } else {
                failure = REASON_EXIT;
            }
        } else {
            failure = result instanceof ExecResult.TimedOut ? REASON_TIMED_OUT : REASON_NOT_RUN;
        }
        VirtualSystemPolicyInstall read;
        if (failure != null) {
            failuresInARow++;
            read = unknown(vsid, failure);
        } else {
            failuresInARow = 0;
            read = parsed(vsid, CheckPointPolicyParser.parse(output));
        }
        if (nameCutInTable && read.policyName().isEmpty()) {
            read = withCutRow(unknown(vsid, REASON_NAME_CUT + "; " + read.unknownReason().orElse(REASON_NO_NAME)), cutRow);
        }
        keep(read, "CPSTAT", start);
        if (failuresInARow == STOP_AFTER_FAILURES) {
            LOG.log(System.Logger.Level.WARNING,
                    "[CP_VS_POLICY_READ_STOPPED] {0} failed reads in a row; no further virtual system of this device is asked in this run",
                    STOP_AFTER_FAILURES);
        }
    }

    private void keep(VirtualSystemPolicyInstall read, String source, long start) {
        reads.add(read);
        LOG.log(System.Logger.Level.INFO, "[CP_VS_POLICY_READ] vsId={0} outcome={1} source={2} elapsedMs={3}",
                read.context(), read.unknownReason().orElse("READ"), source, System.currentTimeMillis() - start);
    }

    /**
     * The table row's value: a policy name with a parsed time, or no policy. Anything else (no columns, a cut name, a
     * time in another form, no policy but a time) gives nothing. The table prints minutes only; the time text is kept
     * as reported and the parsed instant has zero seconds.
     */
    private static Optional<VirtualSystemPolicyInstall> fromRow(VsxDevice device) {
        if (device.policyName().isEmpty()) {
            return Optional.empty();
        }
        String name = device.policyName().get();
        Optional<String> text = device.installedAtText().filter(t -> !t.isEmpty());
        Optional<Instant> installedAt = text.flatMap(CheckPointPolicyParser::toInstant);
        if (name.isEmpty() || NO_POLICY.equals(name) || "<No Policy>".equalsIgnoreCase(name)) {
            return installedAt.isPresent() ? Optional.empty() : Optional.of(new VirtualSystemPolicyInstall(device.vsid(),
                    Optional.of(NO_POLICY), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty()));
        }
        if (cutOff(name) || installedAt.isEmpty()) {
            return Optional.empty();
        }
        return Optional.of(new VirtualSystemPolicyInstall(device.vsid(), Optional.of(name), text, installedAt,
                Optional.empty(), Optional.empty()));
    }

    /** Empty unless the name is cut, something of it is visible and the row's time parses. */
    private static Optional<CutRow> cutRow(VsxDevice device) {
        String name = device.policyName().orElse("");
        if (!cutOff(name)) {
            return Optional.empty();
        }
        while (cutOff(name)) {
            name = name.substring(0, name.length() - (name.endsWith("\u2026") ? 1 : 3));
        }
        String visible = name.strip();
        Optional<String> text = device.installedAtText().filter(t -> !t.isEmpty());
        Optional<Instant> installedAt = text.flatMap(CheckPointPolicyParser::toInstant);
        if (visible.isEmpty() || installedAt.isEmpty()) {
            return Optional.empty();
        }
        return Optional.of(new CutRow(visible, text.get(), installedAt.get()));
    }

    private static VirtualSystemPolicyInstall withCutRow(VirtualSystemPolicyInstall read, Optional<CutRow> cutRow) {
        return cutRow.map(row -> new VirtualSystemPolicyInstall(read.context(), Optional.empty(),
                Optional.of(row.installedAtText()), Optional.of(row.installedAt()), read.unknownReason(), Optional.empty(),
                Optional.of(row.visibleName()))).orElse(read);
    }

    private static boolean cutOff(String name) {
        return name.endsWith("...") || name.endsWith("\u2026");
    }

    /** One entry per virtual system handed to {@link #read}, in that order. */
    List<VirtualSystemPolicyInstall> reads() {
        return List.copyOf(reads);
    }

    int notAsked() {
        return notAsked;
    }

    private static VirtualSystemPolicyInstall parsed(String vsid, PolicyInstallRead read) {
        String reason = read.policyName().isEmpty() ? REASON_NO_NAME
                : read.installedAtText().isEmpty() ? REASON_NO_TIME
                : read.installedAt().isEmpty() ? REASON_TIME_UNPARSED : null;
        return new VirtualSystemPolicyInstall(vsid, read.policyName(), read.installedAtText(), read.installedAt(),
                Optional.ofNullable(reason), Optional.empty());
    }

    private static VirtualSystemPolicyInstall unknown(String vsid, String reason) {
        return new VirtualSystemPolicyInstall(vsid, Optional.empty(), Optional.empty(), Optional.empty(), Optional.of(reason),
                Optional.empty());
    }
}
