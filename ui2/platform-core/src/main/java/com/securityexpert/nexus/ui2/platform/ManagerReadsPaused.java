package com.securityexpert.nexus.ui2.platform;

/**
 * The reads of a manager are paused (V458): a job whose target or source is that manager is not created, and a queued one
 * is not started. The database guard on {@code jobs} is the one enforcement point; this is the closed reason every admission,
 * scheduler and worker answers with.
 */
public final class ManagerReadsPaused extends RuntimeException {
    public static final String CODE = "MANAGER_READS_PAUSED";
    /** The SQLSTATE the V458 guard raises. */
    public static final String SQL_STATE = "NXMRP";
    public static final String MESSAGE = "Reads of this manager are paused. Resume them on the manager's device page, then retry.";

    public ManagerReadsPaused(Throwable cause) {
        super(MESSAGE, cause);
    }

    public ManagerReadsPaused() {
        super(MESSAGE);
    }
}
