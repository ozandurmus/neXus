package com.securityexpert.nexus.ui2.worker.rulechange.cp;

import java.util.Objects;

/** A signed-in session of one domain. The session id is used in the header {@code X-chkp-sid} and nowhere else. */
public final class CpSession {

    private final String sid;
    private final boolean readOnly;

    CpSession(String sid, boolean readOnly) {
        this.sid = Objects.requireNonNull(sid, "sid");
        this.readOnly = readOnly;
    }

    public boolean readOnly() {
        return readOnly;
    }

    String sid() {
        return sid;
    }

    @Override
    public String toString() {
        return "CpSession[readOnly=" + readOnly + "]";
    }
}
