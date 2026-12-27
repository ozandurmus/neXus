package com.securityexpert.nexus.ui2.platform.policyedit;

/** A refusal with its closed reason code. {@link #refused()} names what was refused; it is never a shortened form of it. */
public final class EditRefusedException extends IllegalArgumentException {

    private static final long serialVersionUID = 1L;

    private final EditRefusal reason;
    private final String refused;

    public EditRefusedException(EditRefusal reason, String refused) {
        super(reason.name());
        this.reason = reason;
        this.refused = refused;
    }

    public EditRefusal reason() {
        return reason;
    }

    /** The field name, or for {@link EditRefusal#DOES_NOT_FIT} the whole text that does not fit. */
    public String refused() {
        return refused;
    }
}
