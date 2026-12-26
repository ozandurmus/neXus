package com.securityexpert.nexus.ui2.worker.rulechange.run;

/** Ends the run here: nothing more that changes is sent. The reason is a code word, never a name. */
public final class RunStop extends RuntimeException {

    private final boolean unclear;

    private RunStop(String reason, boolean unclear) {
        super(reason, null, false, false);
        this.unclear = unclear;
    }

    /** Everything sent so far is known. */
    public static RunStop stopped(String reason) {
        return new RunStop(reason, false);
    }

    /** Something may have changed and no read proves what. */
    public static RunStop unclear(String reason) {
        return new RunStop(reason, true);
    }

    public boolean unclear() {
        return unclear;
    }

    public String reason() {
        return getMessage();
    }
}
