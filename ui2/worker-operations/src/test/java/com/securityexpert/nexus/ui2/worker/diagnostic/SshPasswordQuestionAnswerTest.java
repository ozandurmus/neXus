package com.securityexpert.nexus.ui2.worker.diagnostic;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.UnaryOperator;

import org.apache.sshd.common.compression.BuiltinCompressions;
import org.apache.sshd.server.SshServer;
import org.apache.sshd.server.auth.UserAuthFactory;
import org.apache.sshd.server.auth.keyboard.InteractiveChallenge;
import org.apache.sshd.server.auth.keyboard.KeyboardInteractiveAuthenticator;
import org.apache.sshd.server.auth.keyboard.UserAuthKeyboardInteractiveFactory;
import org.apache.sshd.server.auth.password.PasswordAuthenticator;
import org.apache.sshd.server.auth.password.PasswordChangeRequiredException;
import org.apache.sshd.server.auth.password.UserAuthPasswordFactory;
import org.apache.sshd.server.keyprovider.SimpleGeneratorHostKeyProvider;
import org.apache.sshd.server.session.ServerSession;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.securityexpert.nexus.ui2.jobs.transport.ConnectResult;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectSpec;
import com.securityexpert.nexus.ui2.jobs.transport.ConnectionTarget;
import com.securityexpert.nexus.ui2.persistence.discovery.ManagementEndpointSshTrustRepository;
import com.securityexpert.nexus.ui2.worker.transport.TestEndpointAdmission;
import com.securityexpert.nexus.ui2.worker.transport.ssh.PersistedManagementEndpointTrustResolver;
import com.securityexpert.nexus.ui2.worker.transport.ssh.SshCredentialMaterial;
import com.securityexpert.nexus.ui2.worker.transport.ssh.SshExecTransport;

/**
 * The login that answers the password question ({@code SshExecTransport.withPasswordQuestionAnswer()}), against an
 * in-process SSH server that records everything a client submits.
 */
class SshPasswordQuestionAnswerTest {
    private static final UserAuthFactory QUESTION = UserAuthKeyboardInteractiveFactory.INSTANCE;
    private static final UserAuthFactory PASSWORD = UserAuthPasswordFactory.INSTANCE;
    private static final UnaryOperator<SshExecTransport> ANSWERING = SshExecTransport::withPasswordQuestionAnswer;

    private record Prompt(String text, boolean echo) { }

    /** keyboard-interactive that answers a refused response with the same question again, inside one request. */
    private static final class AsksAgain implements UserAuthFactory {
        @Override public String getName() {
            return UserAuthKeyboardInteractiveFactory.NAME;
        }

        @Override public org.apache.sshd.server.auth.UserAuth createUserAuth(ServerSession session) {
            return new org.apache.sshd.server.auth.keyboard.UserAuthKeyboardInteractive() {
                private boolean askedAgain;

                @Override protected Boolean doAuth(org.apache.sshd.common.util.buffer.Buffer buffer, boolean init)
                        throws Exception {
                    Boolean result = super.doAuth(buffer, init);
                    if (init || Boolean.TRUE.equals(result) || askedAgain) return result;
                    askedAgain = true;
                    var question = session.createBuffer(org.apache.sshd.common.SshConstants.SSH_MSG_USERAUTH_INFO_REQUEST);
                    question.putString("");
                    question.putString("");
                    question.putString("");
                    question.putInt(1);
                    question.putString("Password: ");
                    question.putBoolean(false);
                    session.writePacket(question);
                    return null;
                }
            };
        }
    }

    private final String password = UUID.randomUUID().toString();
    private String given = password;
    private final List<Prompt> prompts = new ArrayList<>(List.of(new Prompt("Password: ", false)));
    private final List<List<String>> answers = new CopyOnWriteArrayList<>();
    private final AtomicInteger passwordRequests = new AtomicInteger();
    private final AtomicInteger changeRequests = new AtomicInteger();
    private boolean changeRequired;
    private String instruction = "";

    @TempDir Path temporary;
    private SshServer server;
    private TestEndpointAdmission admission;

    @BeforeEach
    void start() throws IOException {
        server = SshServer.setUpDefaultServer();
        server.setHost("127.0.0.1");
        server.setPort(0);
        server.setKeyPairProvider(new SimpleGeneratorHostKeyProvider(temporary.resolve("hostkey.ser")));
        server.setKeyboardInteractiveAuthenticator(new KeyboardInteractiveAuthenticator() {
            @Override public InteractiveChallenge generateChallenge(ServerSession session, String username, String lang,
                    String subMethods) {
                var challenge = new InteractiveChallenge();
                challenge.setInteractionName("");
                challenge.setInteractionInstruction(instruction);
                challenge.setLanguageTag("");
                prompts.forEach(prompt -> challenge.addPrompt(prompt.text(), prompt.echo()));
                return challenge;
            }

            @Override public boolean authenticate(ServerSession session, String username, List<String> responses) {
                answers.add(List.copyOf(responses));
                return responses.equals(List.of(password));
            }
        });
        server.setPasswordAuthenticator(new PasswordAuthenticator() {
            @Override public boolean authenticate(String username, String submitted, ServerSession session) {
                passwordRequests.incrementAndGet();
                if (changeRequired) throw new PasswordChangeRequiredException("synthetic-change", "synthetic-prompt", "");
                return password.equals(submitted);
            }

            @Override public boolean handleClientPasswordChangeRequest(ServerSession session, String username,
                    String oldPassword, String newPassword) {
                changeRequests.incrementAndGet();
                return false;
            }
        });
        server.start();
        admission = new TestEndpointAdmission();
    }

    @AfterEach
    void stop() throws IOException {
        admission.close();
        server.stop(true);
    }

    private void offer(UserAuthFactory... factories) {
        server.setUserAuthFactories(List.of(factories));
    }

    private ConnectResult connect(UnaryOperator<SshExecTransport> optIn) {
        var trust = mock(ManagementEndpointSshTrustRepository.class);
        when(trust.findActiveFingerprint(anyString(), anyInt(), anyString())).thenReturn(Optional.empty());
        when(trust.findActiveAlgorithms(anyString(), anyInt())).thenReturn(List.of());
        when(trust.enroll(anyString(), anyInt(), anyString(), anyString(), anyString(), any(), anyBoolean())).thenReturn(true);
        var transport = optIn.apply(new SshExecTransport(
                ref -> new SshCredentialMaterial("synthetic", given.toCharArray(), null),
                new PersistedManagementEndpointTrustResolver(trust, ref -> Optional.empty(), true), true));
        ConnectResult result = transport.connect(new ConnectionTarget("endpoint-fixture", "127.0.0.1", server.getPort()),
                new ConnectSpec("credential-ref",
                        PersistedManagementEndpointTrustResolver.scopeRef("127.0.0.1", server.getPort()), Optional.empty()),
                Duration.ofSeconds(20));
        if (result instanceof ConnectResult.Authenticated authenticated) transport.disconnect(authenticated.session());
        return result;
    }

    private static String refusal(ConnectResult result) {
        return assertInstanceOf(ConnectResult.AuthenticationFailed.class, result).reason();
    }

    private int submissions() {
        return passwordRequests.get() + (int) answers.stream().filter(answer -> !answer.isEmpty()).count();
    }

    @Test
    void theOnlyMethodIsTheQuestionAndTheRightPasswordLogsIn() {
        offer(QUESTION);
        assertInstanceOf(ConnectResult.Authenticated.class, connect(ANSWERING));
        assertEquals(List.of(List.of(password)), answers);
    }

    @Test
    void aWrongPasswordAnswersTheQuestionOnceAndNamesTheOfferedMethod() {
        offer(QUESTION);
        given = UUID.randomUUID().toString();
        assertEquals("AUTH_FAILED offered=keyboard-interactive", refusal(connect(ANSWERING)));
        assertEquals(1, answers.size());
    }

    @Test
    void withBothMethodsARefusedPasswordIsNotSentAgainByTheOther() {
        offer(PASSWORD, QUESTION);
        given = UUID.randomUUID().toString();
        assertEquals("AUTH_FAILED offered=password,keyboard-interactive", refusal(connect(ANSWERING)));
        assertEquals(1, submissions());
    }

    @Test
    void withPasswordOnlyItIsSentOnce() {
        offer(PASSWORD);
        assertInstanceOf(ConnectResult.Authenticated.class, connect(ANSWERING));
        given = UUID.randomUUID().toString();
        assertEquals("AUTH_FAILED offered=password", refusal(connect(ANSWERING)));
        assertEquals(2, passwordRequests.get(), "one per connect");
    }

    @Test
    void twoPromptsAreNotAnswered() {
        offer(PASSWORD, QUESTION);
        prompts.add(new Prompt("Token: ", false));
        assertEquals("LOGIN_QUESTION_NOT_ANSWERED prompts=2", refusal(connect(ANSWERING)));
        assertEquals(List.of(), answers);
        assertEquals(0, passwordRequests.get());
    }

    @Test
    void aPromptWithEchoOnIsNotAnswered() {
        offer(QUESTION);
        prompts.set(0, new Prompt("Password: ", true));
        assertEquals("LOGIN_QUESTION_NOT_ANSWERED echo", refusal(connect(ANSWERING)));
        assertEquals(List.of(), answers);
    }

    @Test
    void aNewPasswordQuestionIsNotAnswered() {
        offer(QUESTION);
        prompts.set(0, new Prompt("New password: ", false));
        assertEquals("LOGIN_QUESTION_NOT_ANSWERED change_question", refusal(connect(ANSWERING)));
        assertEquals(List.of(), answers);
    }

    @Test
    void aPasswordChangeSaidInTheInstructionIsNotAnswered() {
        offer(PASSWORD, QUESTION);
        instruction = "Your password has expired.";
        assertEquals("LOGIN_QUESTION_NOT_ANSWERED change_text", refusal(connect(ANSWERING)));
        assertEquals(List.of(), answers);
        assertEquals(0, passwordRequests.get());
    }

    @Test
    void aSecondQuestionAfterAWrongPasswordStaysARefusedLogin() {
        offer(new AsksAgain());
        given = UUID.randomUUID().toString();
        assertEquals("AUTH_FAILED offered=keyboard-interactive second_question", refusal(connect(ANSWERING)));
        assertEquals(1, answers.size(), "the second question is not answered");
    }

    @Test
    void aPasswordChangeRequestOfThePasswordMethodIsNotAnswered() {
        offer(PASSWORD);
        changeRequired = true;
        // The library asks for the new password as a question, after the password was sent.
        assertEquals("AUTH_FAILED offered=password second_question", refusal(connect(ANSWERING)));
        assertEquals(1, passwordRequests.get());
        assertEquals(0, changeRequests.get());
    }

    @Test
    void zeroPromptsGetAnEmptyReply() {
        offer(QUESTION);
        prompts.clear();
        assertEquals("AUTH_FAILED offered=keyboard-interactive", refusal(connect(ANSWERING)));
        assertEquals(List.of(List.of()), answers);
    }

    @Test
    void aFailedNegotiationIsNamedAsOne() {
        offer(QUESTION);
        // The client proposes no compression.
        server.setCompressionFactories(List.of(BuiltinCompressions.delayedZlib));
        assertEquals("NEGOTIATION", refusal(connect(ANSWERING)));
        assertEquals(List.of(), answers);
    }

    @Test
    void withoutTheOptInTheQuestionIsNeverAnswered() {
        offer(QUESTION);
        assertEquals("AUTH_FAILED", refusal(connect(UnaryOperator.identity())));
        assertEquals("AUTH_FAILED", refusal(connect(SshExecTransport::withSingleLoginAttempt)));
        assertEquals(List.of(), answers);

        prompts.add(new Prompt("Token: ", false));
        assertEquals("AUTH_FAILED", refusal(connect(UnaryOperator.identity())), "no question word without the opt-in");
        assertEquals(List.of(), answers);
    }

    @Test
    void withoutTheOptInARefusedPasswordIsRepeatedAsBefore() {
        offer(PASSWORD, QUESTION);
        given = UUID.randomUUID().toString();
        assertEquals("AUTH_FAILED", refusal(connect(UnaryOperator.identity())));
        assertTrue(passwordRequests.get() > 1, "the library's own repeats: " + passwordRequests.get());
        assertEquals(List.of(), answers);

        passwordRequests.set(0);
        assertEquals("AUTH_FAILED", refusal(connect(SshExecTransport::withSingleLoginAttempt)));
        assertEquals(1, passwordRequests.get());
        assertEquals(List.of(), answers);
    }
}
