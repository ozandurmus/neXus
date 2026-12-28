package com.securityexpert.nexus.ui2.worker.rulechange.cp;

import java.util.Objects;

/** A signed-in session of one domain. The session id is used in the header {@code X-chkp-sid} and nowhere else. */
public final class CpSession {

    private final String sid;
    private final boolean readOnly;
    private final String uid;

    CpSession(String sid, boolean readOnly, String uid) {
        this.sid = Objects.requireNonNull(sid, "sid");
        this.readOnly = readOnly;
        this.uid = uid;
    }

    public boolean readOnly() {
        return readOnly;
    }

    String sid() {
        return sid;
    }

    /** What the manager calls this session in {@code show-sessions}; {@code null} when the sign-in did not say. */
    String uid() {
        return uid;
    }

    @Override
    public String toString() {
        return "CpSession[readOnly=" + readOnly + "]";
    }
}
