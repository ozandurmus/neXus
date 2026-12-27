package com.securityexpert.nexus.ui2.platform.policyedit;

/** Why an edit order or a rendered text was refused; the name is the closed reason code. */
public enum EditRefusal {
    UNKNOWN_WORD,
    MISSING_VALUE,
    BAD_ID,
    BAD_DIGEST,
    BAD_REQUEST_NUMBER,
    BAD_LABEL,
    BAD_ADDRESS,
    BAD_PREFIX,
    NOT_A_NETWORK,
    BAD_RANGE,
    BAD_PORT,
    EMPTY_CELL,
    SAME_NOT_ALONE,
    TERM_IN_WRONG_CELL,
    NO_OPERATIONS,
    TOO_MANY_OPERATIONS,
    SECOND_COMMENT,
    COMMENT_NOT_ON_ANCHOR,
    ANCHOR_DIGEST_CONFLICT,
    BAD_FORMAT,
    DOES_NOT_FIT
}
