package com.securityexpert.nexus.ui2.worker.inventory;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import com.securityexpert.nexus.ui2.jobs.transport.ExecResult;
import com.securityexpert.nexus.ui2.jobs.transport.ExecSpec;
import com.securityexpert.nexus.ui2.jobs.transport.TransportSession;
import com.securityexpert.nexus.ui2.persistence.device.VirtualSystemPolicyInstall;
import com.securityexpert.nexus.ui2.worker.inventory.policy.CheckPointPolicyParser;
import com.securityexpert.nexus.ui2.worker.inventory.policy.PolicyInstallRead;
import com.securityexpert.nexus.ui2.jobs.transport.DeviceTransport;

/**
 * GI-1 (PO 2026-12-30): the installed policy of one virtual system after the other, in the inventory run's own session.
 * One exec per virtual system, 30 s, no retry and no second channel. After {@link #STOP_AFTER_FAILURES} reads in a row
 * that did not run successfully the device is not asked again in this run, and every remaining virtual system says so.
 * One instance per device per run. Raw output is parsed in memory and dropped.
 */
final class VirtualSystemPolicyReader {

    static final int STOP_AFTER_FAILURES = 3;
    static final Duration TIMEOUT = Duration.ofSeconds(30);
    static final String REASON_NOT_ASKED = "not asked: the read failed " + STOP_AFTER_FAILURES
            + " times in a row on this device in this run";
    static final String REASON_NOT_RUN = "the read could not be run";
    static final String REASON_TIMED_OUT = "the read timed out";
    static final String REASON_EXIT = "the read ended with an error";
    static final String REASON_NO_NAME = "the answer has no policy name line";
    static final String REASON_NO_TIME = "the answer has no install time line";
    static final String REASON_TIME_UNPARSED = "the install time in the answer could not be parsed";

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

    void read(String vsid) {
        if (failuresInARow >= STOP_AFTER_FAILURES) {
            notAsked++;
            reads.add(unknown(vsid, REASON_NOT_ASKED));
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
        reads.add(read);
        LOG.log(System.Logger.Level.INFO, "[CP_VS_POLICY_READ] vsId={0} outcome={1} elapsedMs={2}", vsid,
                read.unknownReason().orElse("READ"), System.currentTimeMillis() - start);
        if (failuresInARow == STOP_AFTER_FAILURES) {
            LOG.log(System.Logger.Level.WARNING,
                    "[CP_VS_POLICY_READ_STOPPED] {0} failed reads in a row; no further virtual system of this device is asked in this run",
                    STOP_AFTER_FAILURES);
        }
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
