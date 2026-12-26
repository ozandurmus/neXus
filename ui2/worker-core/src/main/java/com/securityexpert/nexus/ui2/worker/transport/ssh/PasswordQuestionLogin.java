package com.securityexpert.nexus.ui2.worker.transport.ssh;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import com.jcraft.jsch.UIKeyboardInteractive;
import com.jcraft.jsch.UserInfo;

/**
 * The login of one connect that may answer the SSH {@code keyboard-interactive} password question
 * ({@link SshExecTransport#withPasswordQuestionAnswer()}). The credential leaves this object once per connect, whichever
 * method asks first ({@code keyboard-interactive} or {@code password}).
 *
 * <ul>
 *   <li>Answered: a request with exactly one prompt, echo off, that does not ask for a password change.</li>
 *   <li>A request with no prompt gets the empty reply the protocol asks for.</li>
 *   <li>Anything else (two or more prompts, echo on, a password change, a second question) ends the login with
 *       {@link Refused}: nothing is sent back.</li>
 * </ul>
 *
 * <p>Why it ended is kept as one word of a closed set ({@code prompts=<count>}, {@code echo}, {@code change_question},
 * {@code change_text}, {@code second_question}) with whether the credential had been submitted by then. Ended before the
 * submission, {@link #refusalClass()} says {@value #NOT_ANSWERED} and the word: no password was sent, so it is not a
 * refused login. After it, the login stays {@code AUTH_FAILED} and gets {@code second_question}.
 *
 * <p>The transport must not hand the password to the session ({@code setPassword}): the library would then answer any
 * one-prompt question containing "password:" itself, a new-password question included. No name, instruction or prompt
 * text of the device is kept, logged or stored.
 */
final class PasswordQuestionLogin implements UserInfo, UIKeyboardInteractive {

    /** The closed list of method names a refusal may carry; anything else the server offers is only counted. */
    private static final List<String> METHODS = List.of(
            "publickey", "password", "keyboard-interactive", "gssapi-with-mic", "hostbased");
    private static final String METHOD = "(?:" + String.join("|", METHODS) + ")";
    static final String NEGOTIATION = "NEGOTIATION";
    static final String NOT_ANSWERED = "LOGIN_QUESTION_NOT_ANSWERED";
    private static final String SECOND_QUESTION = "second_question";
    /** The largest question count a class states; a device asking more is reported with this one. */
    private static final int MAX_STATED_PROMPTS = 999;
    private static final Pattern REFUSAL_CLASS = Pattern.compile(
            "AUTH_FAILED(?: offered=" + METHOD + "(?:," + METHOD + ")*)?(?: other=[0-9]{1,6})?(?: " + SECOND_QUESTION + ")?"
                    + "|" + NOT_ANSWERED + " (?:prompts=(?:[2-9]|[1-9][0-9]{1,2})|echo|change_question|change_text|"
                    + SECOND_QUESTION + ")");

    private static final Pattern CHANGE_PROMPT = Pattern.compile(
            "\\b(?:new|old|current|retype|re-type|re-?enter|confirm|change|expired)\\b");
    private static final Pattern CHANGE_TEXT = Pattern.compile(
            "new password|change (?:your |the )?password|password[^\\n]{0,40}(?:expired|change)");

    /** The login ends here: thrown out of the library, which disconnects without sending an answer. */
    static final class Refused extends RuntimeException {
        private static final long serialVersionUID = 1L;

        Refused() {
            super(null, null, false, false);
        }

        /** The library puts this into its disconnect message to the server. */
        @Override
        public String toString() {
            return "login ended";
        }
    }

    private final char[] password;
    private boolean submitted;
    private String offered;
    /** The closed word of the question that ended the login; null while none has. Never device text. */
    private String endedBy;
    private boolean endedAfterSubmission;

    PasswordQuestionLogin(char[] password) {
        this.password = password;
    }

    /** Whether the credential has left this object, by either method. */
    boolean submitted() {
        return submitted;
    }

    /** The server's method list, as it answered the {@code none} request. */
    void offered(String serverMethods) {
        this.offered = serverMethods;
    }

    /**
     * {@value #NOT_ANSWERED} and the word when a question ended the login before the credential was submitted; otherwise
     * {@code AUTH_FAILED} plus the offered method names of the closed list. Never the server's own text.
     */
    String refusalClass() {
        if (endedBy == null) return refused();
        return endedAfterSubmission ? refused() + " " + SECOND_QUESTION : NOT_ANSWERED + " " + endedBy;
    }

    private String refused() {
        if (offered == null) return "AUTH_FAILED";
        List<String> seen = Arrays.stream(offered.toLowerCase(Locale.ROOT).split(","))
                .map(String::strip).filter(name -> !name.isEmpty()).distinct().toList();
        String known = METHODS.stream().filter(seen::contains).collect(Collectors.joining(","));
        long other = seen.stream().filter(name -> !METHODS.contains(name)).count();
        return "AUTH_FAILED" + (known.isEmpty() ? "" : " offered=" + known) + (other == 0 ? "" : " other=" + other);
    }

    static boolean isRefusalClass(String reason) {
        return NEGOTIATION.equals(reason) || reason != null && REFUSAL_CLASS.matcher(reason).matches();
    }

    @Override
    public String[] promptKeyboardInteractive(String destination, String name, String instruction, String[] prompt,
            boolean[] echo) {
        if (prompt.length == 0) return new String[0];
        if (prompt.length != 1) throw end("prompts=" + Math.min(prompt.length, MAX_STATED_PROMPTS));
        if (echo[0]) throw end("echo");
        if (CHANGE_PROMPT.matcher(prompt[0].toLowerCase(Locale.ROOT)).find()) throw end("change_question");
        if (CHANGE_TEXT.matcher((name + "\n" + instruction).toLowerCase(Locale.ROOT)).find()) throw end("change_text");
        if (submitted) throw end(SECOND_QUESTION);
        String answer = getPassword();
        // There is no credential to send: not one of the question words.
        if (answer == null) throw new Refused();
        return new String[] {answer};
    }

    private Refused end(String word) {
        endedBy = word;
        endedAfterSubmission = submitted;
        return new Refused();
    }

    /** The credential, the first time only. */
    @Override
    public String getPassword() {
        if (submitted || password == null) return null;
        submitted = true;
        return new String(password);
    }

    @Override
    public boolean promptPassword(String message) {
        return !submitted && password != null;
    }

    @Override
    public String getPassphrase() {
        return null;
    }

    @Override
    public boolean promptPassphrase(String message) {
        return false;
    }

    @Override
    public boolean promptYesNo(String message) {
        return false;
    }

    @Override
    public void showMessage(String message) {
        // device text is dropped
    }
}
