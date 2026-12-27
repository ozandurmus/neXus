package com.securityexpert.nexus.ui2.platform.policyedit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

class EditOrderTest {

    private static final CellTerm SAME = new CellTerm.Same();
    private static final CellTerm HOST = new CellTerm.Address("192.0.2.10");
    private static final CellTerm PORT = new CellTerm.Port(CellTerm.Protocol.TCP, 443);
    private static final Place PLACE = new Place("uid-1", "digest-1");

    private static void refused(EditRefusal reason, Executable executable) {
        assertEquals(reason, assertThrows(EditRefusedException.class, executable).reason());
    }

    private static EditOperation.AddRule add(Place place) {
        return new EditOperation.AddRule(place, List.of(HOST), List.of(SAME), List.of(PORT), Optional.empty());
    }

    private static EditOperation.SetComment label(String uid, String digest) {
        return new EditOperation.SetComment(uid, digest, EditOperation.CommentKind.LABEL, "narrowed");
    }

    private static EditOrder.Origin origin(String requestNumber) {
        return new EditOrder.Origin("order-1", requestNumber, "person-1", Optional.empty());
    }

    private static EditOrder order(List<EditOperation> operations) {
        return new EditOrder("manager-1", "policy-1", EditOrder.Basis.NARROWING, origin("REQ-1"), operations);
    }

    @Test
    void aNarrowingOrderIsAccepted() {
        EditOperation.AddRule dated = new EditOperation.AddRule(PLACE, List.of(HOST,
                new CellTerm.Network("192.0.2.0", 24), new CellTerm.Range("192.0.2.1", "192.0.2.9")), List.of(SAME),
                List.of(PORT), Optional.of(LocalDate.of(2027, 6, 30)));

        assertEquals(3, order(List.of(dated, add(PLACE), label("uid-1", "digest-1"))).operations().size());
    }

    @Test
    void unknownWordsAreRefused() {
        refused(EditRefusal.UNKNOWN_WORD, () -> EditOrder.Basis.of("REQUEST"));
        refused(EditRefusal.UNKNOWN_WORD, () -> EditOperation.Kind.of("EXTEND_RULE"));
        refused(EditRefusal.UNKNOWN_WORD, () -> EditOperation.CommentKind.of("REQUEST_NUMBER"));
        refused(EditRefusal.UNKNOWN_WORD, () -> CellTerm.Word.of("GROUP"));
        refused(EditRefusal.UNKNOWN_WORD, () -> CellTerm.Word.of(null));
        refused(EditRefusal.UNKNOWN_WORD, () -> CellTerm.Protocol.of("tcp"));
        assertEquals(CellTerm.Word.PORT, CellTerm.Word.of("PORT"));
    }

    @Test
    void emptyCellsAndWrongCombinationsAreRefused() {
        List<CellTerm> same = List.of(SAME);
        Optional<LocalDate> noEnd = Optional.empty();
        refused(EditRefusal.EMPTY_CELL, () -> new EditOperation.AddRule(PLACE, List.of(), same, same, noEnd));
        refused(EditRefusal.EMPTY_CELL, () -> new EditOperation.AddRule(PLACE, same, null, same, noEnd));
        refused(EditRefusal.EMPTY_CELL, () -> new EditOperation.AddRule(PLACE, same, same, List.of(), noEnd));
        refused(EditRefusal.SAME_NOT_ALONE,
                () -> new EditOperation.AddRule(PLACE, List.of(SAME, HOST), same, same, noEnd));
        refused(EditRefusal.TERM_IN_WRONG_CELL,
                () -> new EditOperation.AddRule(PLACE, List.of(PORT), same, same, noEnd));
        refused(EditRefusal.TERM_IN_WRONG_CELL,
                () -> new EditOperation.AddRule(PLACE, same, same, List.of(HOST), noEnd));
        refused(EditRefusal.MISSING_VALUE, () -> new EditOperation.AddRule(null, same, same, same, noEnd));
        refused(EditRefusal.MISSING_VALUE,
                () -> new EditOperation.AddRule(PLACE, Collections.singletonList(null), same, same, noEnd));
    }

    @Test
    void badTermValuesAreRefused() {
        for (String address : new String[] {"192.0.2", "192.0.2.256", "192.0.2.010", "host.example", "192.0.2.1 "}) {
            refused(EditRefusal.BAD_ADDRESS, () -> new CellTerm.Address(address));
        }
        refused(EditRefusal.BAD_PREFIX, () -> new CellTerm.Network("192.0.2.0", 0));
        refused(EditRefusal.BAD_PREFIX, () -> new CellTerm.Network("192.0.2.0", 33));
        refused(EditRefusal.NOT_A_NETWORK, () -> new CellTerm.Network("192.0.2.1", 24));
        refused(EditRefusal.BAD_RANGE, () -> new CellTerm.Range("192.0.2.9", "192.0.2.9"));
        refused(EditRefusal.BAD_PORT, () -> new CellTerm.Port(CellTerm.Protocol.TCP, 0));
        refused(EditRefusal.BAD_PORT, () -> new CellTerm.Port(CellTerm.Protocol.TCP, 65536));
        refused(EditRefusal.BAD_PORT, () -> new CellTerm.Port(CellTerm.Protocol.UDP, 90, 80));
    }

    @Test
    void idsDigestsRequestNumberAndLabelArePatternChecked() {
        refused(EditRefusal.BAD_ID, () -> new Place("uid 1", "digest-1"));
        refused(EditRefusal.BAD_DIGEST, () -> new Place("uid-1", ""));
        refused(EditRefusal.MISSING_VALUE, () -> new Place(null, "digest-1"));
        refused(EditRefusal.BAD_LABEL, () -> new EditOperation.SetComment("uid-1", "digest-1",
                EditOperation.CommentKind.LABEL, "two words"));
        for (String number : new String[] {"", "REQ 1", "a".repeat(41), "REQ;1", "REQ-1\n"}) {
            refused(EditRefusal.BAD_REQUEST_NUMBER, () -> origin(number));
        }
        origin("Ab-1_/.:" + "x".repeat(32));
        refused(EditRefusal.BAD_ID, () -> new EditOrder("", "policy-1", EditOrder.Basis.NARROWING, origin("REQ-1"),
                List.of(add(PLACE))));
    }

    @Test
    void operationCountIsBounded() {
        refused(EditRefusal.NO_OPERATIONS, () -> order(List.of()));
        order(new ArrayList<>(Collections.nCopies(500, add(PLACE))));
        refused(EditRefusal.TOO_MANY_OPERATIONS, () -> order(new ArrayList<>(Collections.nCopies(501, add(PLACE)))));
    }

    @Test
    void commentsAndAnchorsMustAgree() {
        refused(EditRefusal.SECOND_COMMENT,
                () -> order(List.of(add(PLACE), label("uid-1", "digest-1"), label("uid-1", "digest-1"))));
        refused(EditRefusal.COMMENT_NOT_ON_ANCHOR, () -> order(List.of(add(PLACE), label("uid-2", "digest-1"))));
        refused(EditRefusal.ANCHOR_DIGEST_CONFLICT, () -> order(List.of(add(PLACE), label("uid-1", "digest-2"))));
        refused(EditRefusal.ANCHOR_DIGEST_CONFLICT,
                () -> order(List.of(add(PLACE), add(new Place("uid-1", "digest-2")))));
    }
}
