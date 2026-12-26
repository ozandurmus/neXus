package com.securityexpert.nexus.ui2.worker.rulechange.pan;

/** One sign-in: the account and its API key, which leaves only in the {@code X-PAN-KEY} header of the client that made it. */
public final class PanSession {

    private final PanRuleChangeClient owner;
    private final String account;
    private final String key;

    PanSession(PanRuleChangeClient owner, String account, String key) {
        this.owner = owner;
        this.account = account;
        this.key = key;
    }

    /** The account a partial commit is limited to. */
    public String account() {
        return account;
    }

    /** A key of one manager is never sent to another. */
    String keyFor(PanRuleChangeClient client) {
        if (client != owner) {
            throw new IllegalArgumentException("the session belongs to another manager client");
        }
        return key;
    }

    @Override
    public String toString() {
        return "PanSession[redacted]";
    }
}
