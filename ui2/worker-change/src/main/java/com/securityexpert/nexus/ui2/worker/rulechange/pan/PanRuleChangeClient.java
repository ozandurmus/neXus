package com.securityexpert.nexus.ui2.worker.rulechange.pan;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.cert.CertificateException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManager;

import org.w3c.dom.Element;

import com.securityexpert.nexus.ui2.capability.GateRegistryPort;
import com.securityexpert.nexus.ui2.capability.GateRow;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.platform.ActionClass;
import com.securityexpert.nexus.ui2.persistence.https.HttpsCertificateTrustRepository.Acceptance;
import com.securityexpert.nexus.ui2.worker.rulechange.pan.PanResult.NotSentReason;
import com.securityexpert.nexus.ui2.worker.rulechange.pan.PanResult.UnclearReason;
import com.securityexpert.nexus.ui2.worker.transport.https.CertificatePinningTrustManager;
import com.securityexpert.nexus.ui2.worker.transport.https.HttpsDeviceClient;

/**
 * The closed Panorama client of the rule change jobs ({@code RULE_CHANGE_JOBS_CONTRACT} section 7, lines P1-P10, and
 * {@code RULE_WRITING_PALO_ALTO_REQUESTS} sections 3 to 5, lines Q1-Q5, A1-A7, V1 and V2). One method per request and no
 * other way to send anything: no method takes a command, a path or XML.
 *
 * <p>Before every request the switches are asked and the line's gate row is looked up (the read of a commit job asks only
 * for the gate row: a sent commit is followed to its end). The API key goes in the header {@code X-PAN-KEY}; no redirect is
 * followed; nothing is repeated, except a sign-in answered "too many logins". Nothing is logged.</p>
 */
public final class PanRuleChangeClient {

    /** Candidate ({@code action=get}) or running ({@code action=show}) configuration. */
    public enum View {
        CANDIDATE("get"),
        RUNNING("show");

        private final String action;

        View(String action) {
            this.action = action;
        }
    }

    /** Where {@link #moveRule} puts a rule, relative to its neighbour. */
    public enum Where {
        BEFORE,
        AFTER
    }

    /** The times of contract section 7. */
    record Times(Duration signIn, Duration read, Duration change, List<Duration> tooManyLogins) {
        static final Times CONTRACT = new Times(Duration.ofSeconds(60), Duration.ofSeconds(120), Duration.ofSeconds(60),
                List.of(Duration.ofSeconds(15), Duration.ofSeconds(30), Duration.ofSeconds(60)));
    }

    @FunctionalInterface
    interface Pause {
        void sleep(Duration time) throws InterruptedException;
    }

    private static final int MAX_ANSWER_BYTES = 64 * 1024 * 1024;
    private static final String DEVICE_GROUPS =
            "/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name=";

    private final URI api;
    private final GateRegistryPort gates;
    private final BooleanSupplier switchedOn;
    private final PanManagerPin pin;
    private final Times times;
    private final Pause pause;
    private volatile Consumer<String> journal = sha256 -> {
    };
    private final Map<PanRequestLine, String> shapes = new ConcurrentHashMap<>();

    /**
     * @param switchedOn every switch of contract section 3 for this run, read afresh at each call
     * @param gates      the command gate registry
     * @param pin        the accepted certificate of this manager
     */
    public PanRuleChangeClient(String host, int port, GateRegistryPort gates, BooleanSupplier switchedOn, PanManagerPin pin) {
        this(host, port, gates, switchedOn, pin, Times.CONTRACT, time -> Thread.sleep(time.toMillis()));
    }

    PanRuleChangeClient(String host, int port, GateRegistryPort gates, BooleanSupplier switchedOn, PanManagerPin pin,
            Times times, Pause pause) {
        this.api = new HttpsDeviceClient.Target(Objects.requireNonNull(host, "host"), port).uri("/api/");
        this.gates = Objects.requireNonNull(gates, "gates");
        this.switchedOn = Objects.requireNonNull(switchedOn, "switchedOn");
        this.pin = Objects.requireNonNull(pin, "pin");
        this.times = Objects.requireNonNull(times, "times");
        this.pause = Objects.requireNonNull(pause, "pause");
    }

    /**
     * Called with the SHA-256 of the body just before a changing request leaves (the body holds no secret). If it throws,
     * the request is not sent.
     */
    public void journal(Consumer<String> beforeChange) {
        this.journal = Objects.requireNonNull(beforeChange, "beforeChange");
    }

    /**
     * The element names of the last answer to this line, and no value of it: what the session log of a rule writing job
     * says about a line that is still to be proven.
     */
    String answerShape(PanRequestLine line) {
        return shapes.getOrDefault(line, "no answer was read");
    }

    // ---- P1 -----------------------------------------------------------------------------------------------------

    public PanResult<PanSession> signIn(String account, char[] password) {
        Objects.requireNonNull(account, "account");
        Objects.requireNonNull(password, "password");
        Function<Element, PanSession> parser = response -> new PanSession(this, account, PanAnswers.key(response));
        for (int attempt = 0;; attempt++) {
            Form form = new Form().add("type", "keygen").add("user", account).add("password", new String(password));
            AtomicReference<String> message = new AtomicReference<>("");
            PanResult<PanSession> result = send(PanRequestLine.P1, null, form, times.signIn(), parser, message);
            if (!(result instanceof PanResult.Refused<PanSession>) || attempt >= times.tooManyLogins().size()
                    || !message.get().toLowerCase(Locale.ROOT).contains("too many logins")) {
                return result;
            }
            try {
                pause.sleep(times.tooManyLogins().get(attempt));
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                return result;
            }
        }
    }

    // ---- P2 -----------------------------------------------------------------------------------------------------

    public PanResult<PanSystemInfo> systemInfo(PanSession session) {
        return op(session, "<show><system><info/></system></show>", PanAnswers::systemInfo);
    }

    public PanResult<Boolean> pendingChanges(PanSession session) {
        return op(session, "<check><pending-changes/></check>", PanAnswers::pendingChanges);
    }

    /** @param pendingChanges the answer of {@link #pendingChanges} read just before: it decides what a blank result is */
    public PanResult<PanChangeSummary> changeSummary(PanSession session, boolean pendingChanges) {
        return op(session, "<show><config><list><change-summary/></list></config></show>",
                response -> PanAnswers.changeSummary(response, pendingChanges));
    }

    public PanResult<List<PanLock>> configLocks(PanSession session) {
        return op(session, "<show><config-locks/></show>", response -> PanAnswers.locks(response, "config-locks"));
    }

    public PanResult<List<PanLock>> commitLocks(PanSession session) {
        return op(session, "<show><commit-locks/></show>", response -> PanAnswers.locks(response, "commit-locks"));
    }

    /** Follows a commit that was sent: a switch turned off meanwhile does not stop it, a missing gate row does. */
    public PanResult<PanJob> jobStatus(PanSession session, PanJobId job) {
        Form form = new Form().add("type", "op").add("cmd", "<show><jobs><id>" + job.value() + "</id></jobs></show>");
        return send(PanRequestLine.P2, session, form, times.read(), PanAnswers.job(job), null, false);
    }

    // ---- P3 -----------------------------------------------------------------------------------------------------

    /** The whole rulebase in its order; empty when the device group has no such section. */
    public PanResult<List<PanRule>> readRulebase(PanSession session, PanRulebase rulebase, View view) {
        return wholeRulebase(session, rulebase, view, true);
    }

    /** The running rulebase after a commit that was sent: like {@link #jobStatus}, a switch turned off does not stop it. */
    public PanResult<List<PanRule>> readRunningAfterCommit(PanSession session, PanRulebase rulebase) {
        return wholeRulebase(session, rulebase, View.RUNNING, false);
    }

    /**
     * The only two requests that read "no such section" as no rules. The candidate says it with a success of code 7, which
     * {@link PanAnswers#candidateRulebase} knows; the running view says it with an error, whose text is looked at here and
     * goes nowhere else.
     */
    private PanResult<List<PanRule>> wholeRulebase(PanSession session, PanRulebase rulebase, View view,
            boolean askSwitches) {
        Optional<String> path = rules(rulebase);
        if (path.isEmpty()) {
            return unsendable();
        }
        Form form = config(view.action, path.get());
        if (view == View.CANDIDATE) {
            return send(PanRequestLine.P3, session, form, times.read(), PanAnswers::candidateRulebase, null, askSwitches);
        }
        AtomicReference<String> message = new AtomicReference<>("");
        PanResult<List<PanRule>> result = send(PanRequestLine.P3, session, form, times.read(), PanAnswers::rulebase,
                message, askSwitches);
        return result instanceof PanResult.Refused<List<PanRule>> && PanAnswers.noSuchNode(message.get())
                ? new PanResult.Accepted<>(List.of()) : result;
    }

    /** One rule; empty when the candidate has no rule of that name (the running view answers that with an error). */
    public PanResult<Optional<PanRule>> readRule(PanSession session, PanRuleRef rule, View view) {
        Optional<String> path = entry(rule);
        if (path.isEmpty()) {
            return unsendable();
        }
        Form form = config(view.action, path.get());
        return send(PanRequestLine.P3, session, form, times.read(), PanAnswers.rule(rule.name()), null);
    }

    // ---- P4 -----------------------------------------------------------------------------------------------------

    public PanResult<Void> addConfigLock(PanSession session, String deviceGroup, String jobText) {
        Objects.requireNonNull(jobText, "jobText");
        if (!PanXml.sendable(jobText) || !plain(deviceGroup)) {
            return unsendable();
        }
        Form form = new Form().add("type", "op").add("vsys", deviceGroup).add("cmd",
                "<request><config-lock><add><comment>" + PanXml.escape(jobText)
                        + "</comment></add></config-lock></request>");
        return change(PanRequestLine.P4, session, form);
    }

    /** Removes the lock of the signed-in account. */
    public PanResult<Void> removeConfigLock(PanSession session, String deviceGroup) {
        if (!plain(deviceGroup)) {
            return unsendable();
        }
        Form form = new Form().add("type", "op").add("vsys", deviceGroup)
                .add("cmd", "<request><config-lock><remove/></config-lock></request>");
        return change(PanRequestLine.P4, session, form);
    }

    // ---- P5, P6, P7 ---------------------------------------------------------------------------------------------

    /** @param description the job's text, left out when it does not fit the field */
    public PanResult<Void> disableRule(PanSession session, PanRuleRef rule, Optional<String> description) {
        return setState(PanRequestLine.P5, session, rule, "yes", description);
    }

    /** @param oldDescription what the rule had before; a rule that had none gets {@link #removeDescription} */
    public PanResult<Void> enableRule(PanSession session, PanRuleRef rule, Optional<String> oldDescription) {
        return setState(PanRequestLine.P6, session, rule, "no", oldDescription);
    }

    public PanResult<Void> removeDescription(PanSession session, PanRuleRef rule) {
        Optional<String> path = entry(rule);
        if (path.isEmpty()) {
            return unsendable();
        }
        return change(PanRequestLine.P6, session, config("delete", path.get() + "/description"));
    }

    public PanResult<Void> deleteRule(PanSession session, PanRuleRef rule) {
        Optional<String> path = entry(rule);
        if (path.isEmpty()) {
            return unsendable();
        }
        return change(PanRequestLine.P7, session, config("delete", path.get()));
    }

    // ---- P8 -----------------------------------------------------------------------------------------------------

    /** Creates the stored rule again under its own name; {@link #moveRule} puts it back to its place. */
    public PanResult<Void> createRule(PanSession session, PanRulebase rulebase, PanRule stored) {
        Optional<String> path = entry(new PanRuleRef(rulebase, stored.name()));
        if (path.isEmpty() || stored.content().isEmpty()) {
            return unsendable();
        }
        return change(PanRequestLine.P8, session, config("set", path.get()).add("element", stored.content()));
    }

    public PanResult<Void> moveRule(PanSession session, PanRuleRef rule, Where where, String neighbour) {
        Optional<String> path = entry(rule);
        if (path.isEmpty() || !plain(neighbour)) {
            return unsendable();
        }
        return change(PanRequestLine.P8, session, config("move", path.get())
                .add("where", where.name().toLowerCase(Locale.ROOT)).add("dst", neighbour));
    }

    // ---- P9 -----------------------------------------------------------------------------------------------------

    /** The partial commit of the signed-in account's changes in one device group. */
    public PanResult<PanJobId> commitPartial(PanSession session, String deviceGroup) {
        if (!plain(deviceGroup) || !PanXml.sendable(session.account())) {
            return unsendable();
        }
        Form form = new Form().add("type", "commit").add("action", "partial").add("cmd",
                "<commit><partial><admin><member>" + PanXml.escape(session.account())
                        + "</member></admin><device-group><member>" + PanXml.escape(deviceGroup)
                        + "</member></device-group></partial></commit>");
        return job(PanRequestLine.P9, session, form);
    }

    // ---- P10 ----------------------------------------------------------------------------------------------------

    /**
     * The commit of the whole candidate to the manager, pending changes of every administrator included. Only a person's
     * decision sends it. Nothing goes to a firewall: that is {@code action=all}, which this client cannot build.
     */
    public PanResult<PanJobId> commitEverything(PanSession session) {
        return job(PanRequestLine.P10, session, new Form().add("type", "commit").add("cmd", "<commit></commit>"));
    }

    /** A request that starts a job: success without a job number is not clear. */
    private PanResult<PanJobId> job(PanRequestLine line, PanSession session, Form form) {
        PanResult<Optional<PanJobId>> sent = send(line, session, form, times.change(),
                response -> {
                    accepted(response);
                    boolean named = PanXml.child(response, "result").flatMap(r -> PanXml.child(r, "job")).isPresent();
                    return named ? Optional.of(PanAnswers.commitJob(response)) : Optional.empty();
                }, null);
        return switch (sent) {
            case PanResult.Accepted<Optional<PanJobId>> answer -> answer.value()
                    .<PanResult<PanJobId>>map(PanResult.Accepted::new)
                    .orElseGet(() -> new PanResult.Unclear<>(UnclearReason.NO_JOB_NUMBER));
            case PanResult.Refused<Optional<PanJobId>> refused -> new PanResult.Refused<>(refused.code());
            case PanResult.Unclear<Optional<PanJobId>> unclear -> new PanResult.Unclear<>(unclear.reason());
            case PanResult.NotSent<Optional<PanJobId>> notSent -> new PanResult.NotSent<>(notSent.reason());
        };
    }

    // ---- Q1-Q5 (request list section 3) -------------------------------------------------------------------------

    /** Each device group of the manager with its parent's name, empty for a group at the top. */
    public PanResult<Map<String, String>> deviceGroupHierarchy(PanSession session) {
        return send(PanRequestLine.Q1, session,
                new Form().add("type", "op").add("cmd", "<show><dg-hierarchy></dg-hierarchy></show>"), times.read(),
                PanAnswers::deviceGroupHierarchy, null);
    }

    /**
     * The whole container of one kind in one scope.
     *
     * @param deviceGroup empty: the Shared scope
     */
    public PanResult<List<PanObject>> readObjects(PanSession session, PanObjectKind kind, Optional<String> deviceGroup,
            View view) {
        Optional<String> path = container(kind, deviceGroup);
        if (path.isEmpty()) {
            return unsendable();
        }
        Form form = config(view.action, path.get());
        if (view == View.CANDIDATE) {
            return send(kind.line(), session, form, times.read(),
                    response -> PanAnswers.candidateObjects(response, kind.node()), null);
        }
        AtomicReference<String> message = new AtomicReference<>("");
        PanResult<List<PanObject>> result = send(kind.line(), session, form, times.read(),
                response -> PanAnswers.objects(response, kind.node()), message);
        return result instanceof PanResult.Refused<List<PanObject>> && PanAnswers.noSuchNode(message.get())
                ? new PanResult.Accepted<>(List.of()) : result;
    }

    // ---- A1-A7 (request list sections 4 and 5.1) ----------------------------------------------------------------

    /** A host or network object in the device group; {@code netmask} is {@code a.b.c.d/length}. */
    public PanResult<Void> createAddress(PanSession session, String deviceGroup, String name, String netmask) {
        return createObject(PanRequestLine.A1, session, PanObjectKind.ADDRESS, deviceGroup, name,
                () -> PanObject.netmaskElement(netmask));
    }

    /** An address range object in the device group; {@code range} is {@code a.b.c.d-e.f.g.h}. */
    public PanResult<Void> createRange(PanSession session, String deviceGroup, String name, String range) {
        return createObject(PanRequestLine.A2, session, PanObjectKind.ADDRESS, deviceGroup, name,
                () -> PanObject.rangeElement(range));
    }

    /** A tcp or udp service object in the device group; {@code port} is a port or {@code first-last}. */
    public PanResult<Void> createService(PanSession session, String deviceGroup, String name, boolean udp, String port) {
        return createObject(PanRequestLine.A3, session, PanObjectKind.SERVICE, deviceGroup, name,
                () -> PanObject.serviceElement(udp, port));
    }

    /** One new rule at whatever place the manager puts it; {@link #moveAbove} puts it to its own. */
    public PanResult<Void> createNewRule(PanSession session, PanRulebase rulebase, PanNewRule rule) {
        Optional<String> path = entry(new PanRuleRef(rulebase, rule.name()));
        if (path.isEmpty()) {
            return unsendable();
        }
        return change(PanRequestLine.A4, session, config("set", path.get()).add("element", rule.content()));
    }

    /** Moves a new rule directly above {@code narrowed}, which is in the same rulebase. */
    public PanResult<Void> moveAbove(PanSession session, PanRuleRef rule, String narrowed) {
        Optional<String> path = entry(rule);
        if (path.isEmpty() || !plain(narrowed)) {
            return unsendable();
        }
        return change(PanRequestLine.A5, session,
                config("move", path.get()).add("where", "before").add("dst", narrowed));
    }

    /** Writes the description of the narrowed rule, the label included. */
    public PanResult<Void> writeDescription(PanSession session, PanRuleRef rule, String text) {
        return setDescription(PanRequestLine.A6, session, rule, text);
    }

    /** Takes the label back: the description the rule had. A rule that had none gets {@link #removeDescription}. */
    public PanResult<Void> restoreDescription(PanSession session, PanRuleRef rule, String oldText) {
        return setDescription(PanRequestLine.P6, session, rule, oldText);
    }

    public PanResult<Void> deleteAddress(PanSession session, String deviceGroup, String name) {
        return deleteObject(session, PanObjectKind.ADDRESS, deviceGroup, name);
    }

    public PanResult<Void> deleteService(PanSession session, String deviceGroup, String name) {
        return deleteObject(session, PanObjectKind.SERVICE, deviceGroup, name);
    }

    // ---- V1, V2 (request list sections 5.1 and 5.3) -------------------------------------------------------------

    /** Drops every uncommitted change of the signed-in account in one device group, and nothing of anybody else. */
    public PanResult<Void> revertPartial(PanSession session, String deviceGroup) {
        if (!plain(deviceGroup) || !PanXml.sendable(session.account())) {
            return unsendable();
        }
        Form form = new Form().add("type", "op").add("cmd",
                "<revert><config><partial><admin><member>" + PanXml.escape(session.account())
                        + "</member></admin><device-group><member>" + PanXml.escape(deviceGroup)
                        + "</member></device-group><no-template/><no-template-stack/><no-log-collector-group/>"
                        + "<no-log-collector/><device-and-network>excluded</device-and-network></partial></config>"
                        + "</revert>");
        return change(PanRequestLine.V1, session, form);
    }

    /** Asks the manager to validate; it changes nothing. The job is followed with {@link #jobStatus}. */
    public PanResult<PanJobId> validatePartial(PanSession session) {
        Form form = new Form().add("type", "op").add("cmd",
                "<validate><partial><device-and-network>excluded</device-and-network></partial></validate>");
        return job(PanRequestLine.V2, session, form);
    }

    // ---- request text -------------------------------------------------------------------------------------------

    private static final class Form {
        private final List<String> fields = new ArrayList<>();

        Form add(String name, String value) {
            fields.add(name + "=" + URLEncoder.encode(value, StandardCharsets.UTF_8));
            return this;
        }

        byte[] bytes() {
            return String.join("&", fields).getBytes(StandardCharsets.US_ASCII);
        }
    }

    private static boolean plain(String value) {
        return value != null && !value.isEmpty() && PanXml.sendable(value);
    }

    private static Optional<String> rules(PanRulebase rulebase) {
        if (!PanXml.sendable(rulebase.deviceGroup())) {
            return Optional.empty();
        }
        return PanXml.xpathLiteral(rulebase.deviceGroup())
                .map(group -> DEVICE_GROUPS + group + "]/" + rulebase.position().node() + "/security/rules");
    }

    private static Optional<String> entry(PanRuleRef rule) {
        if (!PanXml.sendable(rule.name())) {
            return Optional.empty();
        }
        return rules(rule.rulebase()).flatMap(path -> PanXml.xpathLiteral(rule.name())
                .map(name -> path + "/entry[@name=" + name + "]"));
    }

    private static Form config(String action, String xpath) {
        return new Form().add("type", "config").add("action", action).add("xpath", xpath);
    }

    private static Optional<String> container(PanObjectKind kind, Optional<String> deviceGroup) {
        if (deviceGroup.isEmpty()) {
            return Optional.of("/config/shared/" + kind.node());
        }
        String group = deviceGroup.get();
        if (!plain(group)) {
            return Optional.empty();
        }
        return PanXml.xpathLiteral(group).map(literal -> DEVICE_GROUPS + literal + "]/" + kind.node());
    }

    /** The entry of an object of the device group; only a name this job can have given. */
    private static Optional<String> object(PanObjectKind kind, String deviceGroup, String name) {
        if (name == null || !PanObject.NAME.matcher(name).matches()) {
            return Optional.empty();
        }
        return container(kind, Optional.of(deviceGroup)).map(path -> path + "/entry[@name='" + name + "']");
    }

    private PanResult<Void> createObject(PanRequestLine line, PanSession session, PanObjectKind kind,
            String deviceGroup, String name, Supplier<String> element) {
        Optional<String> path = object(kind, deviceGroup, name);
        String value;
        try {
            value = element.get();
        } catch (IllegalArgumentException notAValue) {
            return unsendable();
        }
        if (path.isEmpty()) {
            return unsendable();
        }
        return change(line, session, config("set", path.get()).add("element", value));
    }

    private PanResult<Void> deleteObject(PanSession session, PanObjectKind kind, String deviceGroup, String name) {
        Optional<String> path = object(kind, deviceGroup, name);
        if (path.isEmpty()) {
            return unsendable();
        }
        return change(PanRequestLine.A7, session, config("delete", path.get()));
    }

    private PanResult<Void> setDescription(PanRequestLine line, PanSession session, PanRuleRef rule, String text) {
        Optional<String> path = entry(rule);
        if (path.isEmpty() || text == null || text.isEmpty() || !PanXml.sendable(text)) {
            return unsendable();
        }
        return change(line, session, config("set", path.get())
                .add("element", "<description>" + PanXml.escape(text) + "</description>"));
    }

    private PanResult<Void> setState(PanRequestLine line, PanSession session, PanRuleRef rule, String disabled,
            Optional<String> description) {
        Optional<String> path = entry(rule);
        if (path.isEmpty() || !description.map(PanXml::sendable).orElse(true)) {
            return unsendable();
        }
        String element = "<disabled>" + disabled + "</disabled>"
                + description.map(text -> "<description>" + PanXml.escape(text) + "</description>").orElse("");
        return change(line, session, config("set", path.get()).add("element", element));
    }

    private static <T> PanResult<T> unsendable() {
        return new PanResult.NotSent<>(NotSentReason.TEXT_NOT_SENDABLE);
    }

    // ---- sending ------------------------------------------------------------------------------------------------

    private <T> PanResult<T> op(PanSession session, String cmd, Function<Element, T> parser) {
        return send(PanRequestLine.P2, session, new Form().add("type", "op").add("cmd", cmd), times.read(), parser, null);
    }

    /** A changing request: success has no code or one of Panorama's two success codes; anything else is not proof. */
    private PanResult<Void> change(PanRequestLine line, PanSession session, Form form) {
        return send(line, session, form, times.change(), response -> {
            accepted(response);
            return null;
        }, null);
    }

    private static void accepted(Element response) {
        String code = response.getAttribute("code");
        if (!code.isEmpty() && !"19".equals(code) && !"20".equals(code)) {
            // "success" with another code, such as "object does not exist", proves nothing either way.
            throw new PanXml.Unreadable();
        }
    }

    private <T> PanResult<T> send(PanRequestLine line, PanSession session, Form form, Duration timeout,
            Function<Element, T> parser, AtomicReference<String> errorMessage) {
        return send(line, session, form, timeout, parser, errorMessage, true);
    }

    private <T> PanResult<T> send(PanRequestLine line, PanSession session, Form form, Duration timeout,
            Function<Element, T> parser, AtomicReference<String> errorMessage, boolean askSwitches) {
        // A missing session is a programming error everywhere but the sign-in.
        String key = line == PanRequestLine.P1 ? null : session.keyFor(this);
        if (askSwitches && !switchedOn()) {
            return new PanResult.NotSent<>(NotSentReason.SWITCHED_OFF);
        }
        if (!gateOpen(line)) {
            return new PanResult.NotSent<>(NotSentReason.COMMAND_GATE_UNAVAILABLE);
        }
        byte[] body = form.bytes();
        try {
            if (line.actionClass() == ActionClass.CLASS_3_CONFIGURATION_WRITE) {
                journal.accept(sha256(body));
            }
            return exchange(line, key, body, timeout, parser, errorMessage);
        } finally {
            Arrays.fill(body, (byte) 0);
        }
    }

    private static String sha256(byte[] body) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(body));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private boolean switchedOn() {
        try {
            return switchedOn.getAsBoolean();
        } catch (RuntimeException unreadable) {
            return false;
        }
    }

    private boolean gateOpen(PanRequestLine line) {
        try {
            List<GateRow> rows = gates.findByCanonicalKey(line.gateKey());
            return rows.size() == 1 && rows.get(0).signOffState() == SignOffState.SIGNED_OFF
                    && rows.get(0).gateId().equals(line.gateId()) && rows.get(0).actionClass() == line.actionClass();
        } catch (RuntimeException unreadable) {
            return false;
        }
    }

    private <T> PanResult<T> exchange(PanRequestLine line, String key, byte[] body, Duration timeout, Function<Element, T> parser,
            AtomicReference<String> errorMessage) {
        AtomicReference<NotSentReason> certificateRefusal = new AtomicReference<>();
        long started = System.nanoTime();
        byte[] answer = null;
        try {
            // TLS 1.3 and 1.2; the accepted leaf certificate is the trust, so the address may be an IP.
            SSLContext ssl = SSLContext.getInstance("TLSv1.3");
            ssl.init(null, new TrustManager[] {pinned(certificateRefusal)}, new SecureRandom());
            SSLParameters parameters = new SSLParameters();
            parameters.setProtocols(new String[] {"TLSv1.3", "TLSv1.2"});
            parameters.setEndpointIdentificationAlgorithm("");
            try (HttpClient client = HttpClient.newBuilder().sslContext(ssl).sslParameters(parameters)
                    .version(HttpClient.Version.HTTP_1_1).followRedirects(HttpClient.Redirect.NEVER)
                    .connectTimeout(Duration.ofSeconds(15)).build()) {
                HttpRequest.Builder request = HttpRequest.newBuilder(api).timeout(timeout)
                        .header("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
                        .POST(HttpRequest.BodyPublishers.ofByteArray(body));
                if (key != null) {
                    request.header("X-PAN-KEY", key);
                }
                // The request timeout ends at the answer's headers; a body that stalls is cut off by closing the client.
                CompletableFuture<Void> deadline = new CompletableFuture<>();
                deadline.orTimeout(timeout.toMillis(), TimeUnit.MILLISECONDS).whenComplete((done, expired) -> {
                    if (expired != null) {
                        client.shutdownNow();
                    }
                });
                try {
                    HttpResponse<InputStream> response =
                            client.send(request.build(), HttpResponse.BodyHandlers.ofInputStream());
                    try (InputStream in = response.body()) {
                        answer = in.readNBytes(MAX_ANSWER_BYTES + 1);
                    }
                    if (answer.length > MAX_ANSWER_BYTES) {
                        client.shutdownNow();
                        return new PanResult.Unclear<>(UnclearReason.ANSWER_TOO_LARGE);
                    }
                    note(line, answer);
                    return read(response.statusCode(), answer, parser, errorMessage);
                } finally {
                    deadline.complete(null);
                }
            }
        } catch (IOException failed) {
            if (certificateRefusal.get() != null) {
                return new PanResult.NotSent<>(certificateRefusal.get());
            }
            boolean late = failed instanceof HttpTimeoutException || System.nanoTime() - started >= timeout.toNanos();
            return new PanResult.Unclear<>(late ? UnclearReason.TIMEOUT : UnclearReason.CONNECTION);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return new PanResult.Unclear<>(UnclearReason.INTERRUPTED);
        } catch (GeneralSecurityException | RuntimeException failed) {
            // No text of the cause leaves: it may quote a header.
            return certificateRefusal.get() != null ? new PanResult.NotSent<>(certificateRefusal.get())
                    : new PanResult.Unclear<>(UnclearReason.CONNECTION);
        } finally {
            if (answer != null) {
                Arrays.fill(answer, (byte) 0);
            }
        }
    }

    private CertificatePinningTrustManager pinned(AtomicReference<NotSentReason> refusal) {
        return new CertificatePinningTrustManager(certificate -> {
            Acceptance acceptance;
            try {
                acceptance = pin.observe(certificate);
            } catch (RuntimeException unavailable) {
                refusal.set(NotSentReason.MANAGER_CERTIFICATE_UNAVAILABLE);
                throw new CertificateException("certificate trust unavailable");
            }
            if (acceptance != Acceptance.ACCEPTED) {
                refusal.set(acceptance == Acceptance.CHANGED ? NotSentReason.MANAGER_CERTIFICATE_CHANGED
                        : NotSentReason.MANAGER_CERTIFICATE_NOT_ACCEPTED);
                throw new CertificateException("certificate not accepted");
            }
        });
    }

    private void note(PanRequestLine line, byte[] answer) {
        try {
            shapes.put(line, PanAnswerShape.elements(PanXml.parse(answer)));
        } catch (PanXml.Unreadable notXml) {
            shapes.put(line, "not a readable XML answer");
        }
    }

    /** Only the manager's own error envelope is a refusal; a server failure or any other shape is unclear. */
    private static <T> PanResult<T> read(int status, byte[] answer, Function<Element, T> parser,
            AtomicReference<String> errorMessage) {
        UnclearReason unreadable = status == 200 ? UnclearReason.UNREADABLE_ANSWER : UnclearReason.HTTP_STATUS;
        try {
            Element response = PanXml.parse(answer);
            if (!"response".equals(response.getTagName())) {
                return new PanResult.Unclear<>(unreadable);
            }
            if ("error".equals(response.getAttribute("status")) && status < 500) {
                if (errorMessage != null) {
                    errorMessage.set(response.getTextContent());
                }
                String code = response.getAttribute("code");
                return new PanResult.Refused<>(code.matches("[0-9]{1,6}") ? code : "UNSPECIFIED");
            }
            if (!"success".equals(response.getAttribute("status")) || status != 200) {
                return new PanResult.Unclear<>(unreadable);
            }
            return new PanResult.Accepted<>(parser.apply(response));
        } catch (PanXml.Unreadable notUnderstood) {
            return new PanResult.Unclear<>(unreadable, notUnderstood.shape());
        }
    }
}
