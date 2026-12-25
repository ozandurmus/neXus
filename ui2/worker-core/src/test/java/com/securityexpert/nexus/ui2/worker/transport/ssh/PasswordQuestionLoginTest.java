package com.securityexpert.nexus.ui2.worker.transport.ssh;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.UUID;

import org.junit.jupiter.api.Test;

/** The answering rules on their own: the sequences a test server cannot produce. */
class PasswordQuestionLoginTest {
    private final String password = UUID.randomUUID().toString();
    private final PasswordQuestionLogin login = new PasswordQuestionLogin(password.toCharArray());

    private String[] ask(String instruction, String... prompts) {
        return login.promptKeyboardInteractive("destination", "", instruction, prompts, new boolean[prompts.length]);
    }

    @Test
    void theQuestionIsAnsweredOnceAndASecondOneIsNot() {
        assertArrayEquals(new String[0], ask(""));
        assertArrayEquals(new String[] {password}, ask("", "Password: "));
        assertArrayEquals(new String[0], ask(""));
        assertThrows(PasswordQuestionLogin.Refused.class, () -> ask("", "Password: "));
        assertNull(login.getPassword());
        assertFalse(login.promptPassword("again"));
    }

    @Test
    void afterThePasswordMethodTheQuestionIsNotAnswered() {
        assertTrue(login.promptPassword("first"));
        assertEquals(password, login.getPassword());
        assertThrows(PasswordQuestionLogin.Refused.class, () -> ask("", "Password: "));
    }

    @Test
    void aPasswordChangeIsNeverAnswered() {
        for (String prompt : new String[] {"New password: ", "Retype new password: ", "(current) UNIX password: ",
                "Old Password:", "Confirm password:"}) {
            assertThrows(PasswordQuestionLogin.Refused.class, () -> ask("", prompt), prompt);
        }
        assertThrows(PasswordQuestionLogin.Refused.class,
                () -> ask("Your password has expired.", "Password: "));
        assertThrows(PasswordQuestionLogin.Refused.class,
                () -> ask("You are required to change your password immediately", "Password: "));
        assertEquals(password, login.getPassword(), "nothing was submitted by any of them");
    }

    @Test
    void aRefusalClassHoldsOnlyNamesOfTheClosedList() {
        assertEquals("AUTH_FAILED", login.refusalClass());
        login.offered("keyboard-interactive,synthetic-method@example,password,publickey,password");
        assertEquals("AUTH_FAILED offered=publickey,password,keyboard-interactive other=1", login.refusalClass());
        assertTrue(SshExecTransport.isLoginRefusalClass(login.refusalClass()));
        login.offered("synthetic-method");
        assertEquals("AUTH_FAILED other=1", login.refusalClass());
        assertTrue(SshExecTransport.isLoginRefusalClass("NEGOTIATION"));
        for (String other : new String[] {null, "NOT_EVALUABLE", "Auth fail for methods 'password'",
                "AUTH_FAILED offered=synthetic-method"}) {
            assertFalse(SshExecTransport.isLoginRefusalClass(other), String.valueOf(other));
        }
    }
}
