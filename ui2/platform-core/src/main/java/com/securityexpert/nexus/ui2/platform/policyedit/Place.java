package com.securityexpert.nexus.ui2.platform.policyedit;

/** Directly above the anchor rule, named by its UID and the digest of the content it had. Never a position number. */
public record Place(String anchorUid, String anchorDigest) {

    public Place {
        Checks.matching(anchorUid, Checks.ID, EditRefusal.BAD_ID, "anchorUid");
        Checks.matching(anchorDigest, Checks.DIGEST, EditRefusal.BAD_DIGEST, "anchorDigest");
    }
}
