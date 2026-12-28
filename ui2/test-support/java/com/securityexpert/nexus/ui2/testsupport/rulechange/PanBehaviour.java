package com.securityexpert.nexus.ui2.testsupport.rulechange;

import java.util.ArrayList;
import java.util.List;

/**
 * What nobody has measured on a real Panorama yet (contract section 10 item 4). The simulator has no default: a test says
 * which answer it wants, and a client is tested against every one ({@link #everyVariant}).
 *
 * @param lockStops        what our configuration lock on a device group stops
 * @param commitCarries    what a partial commit for our account and one device group takes with it
 * @param recreatedUuid    the UUID of a rule set again after its deletion (P8)
 * @param changeSummary    the shape of {@code show config list change-summary}: elements, with or without the
 *                         administrators, or the plain text a real Panorama answered (2026-12-28), which names none
 * @param candidateMarks   whether changed entries of the candidate carry {@code admin}, {@code dirtyId} and {@code time}
 * @param descriptionLimit longest rule description Panorama accepts
 */
public record PanBehaviour(LockStops lockStops, CommitCarries commitCarries, RecreatedUuid recreatedUuid,
        ChangeSummary changeSummary, CandidateMarks candidateMarks, int descriptionLimit) {

    public enum LockStops {
        OTHER_ACCOUNTS_EDITS, NOTHING
    }

    public enum CommitCarries {
        OWN_CHANGES_ONLY, ALSO_OTHERS_MOVES_AND_DELETES
    }

    public enum RecreatedUuid {
        NEW, THE_STORED_ONE
    }

    public enum ChangeSummary {
        DEVICE_GROUPS_ONLY, DEVICE_GROUPS_AND_ADMINISTRATORS, DEVICE_GROUPS_AS_TEXT
    }

    public enum CandidateMarks {
        CHANGE_ATTRIBUTES, NONE
    }

    public static List<PanBehaviour> everyVariant(int descriptionLimit) {
        List<PanBehaviour> all = new ArrayList<>();
        for (LockStops lock : LockStops.values()) {
            for (CommitCarries commit : CommitCarries.values()) {
                for (RecreatedUuid uuid : RecreatedUuid.values()) {
                    for (ChangeSummary summary : ChangeSummary.values()) {
                        for (CandidateMarks marks : CandidateMarks.values()) {
                            all.add(new PanBehaviour(lock, commit, uuid, summary, marks, descriptionLimit));
                        }
                    }
                }
            }
        }
        return all;
    }
}
