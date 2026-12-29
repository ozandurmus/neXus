package com.securityexpert.nexus.ui2.worker.rulechange.pan;

import java.util.List;

/** A commit job's state. Only a finished job with the result {@code OK} succeeded. */
public record PanJob(PanJobId id, String status, String result, List<String> details, List<String> warnings) {

    public PanJob {
        details = List.copyOf(details);
        warnings = List.copyOf(warnings);
    }

    /** Waiting behind another commit of the manager; not yet started. */
    public boolean queued() {
        return "PEND".equals(status);
    }

    public boolean finished() {
        return "FIN".equals(status);
    }

    public boolean succeeded() {
        return finished() && "OK".equals(result);
    }

    @Override
    public String toString() {
        return "PanJob[" + status + " " + result + "]";
    }
}
