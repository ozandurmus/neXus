package com.securityexpert.nexus.ui2.service.failover;

import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.jobs.failover.AsaFailoverReadinessSwitch;
import com.securityexpert.nexus.ui2.jobs.failover.FgtFailoverReadinessSwitch;
import com.securityexpert.nexus.ui2.jobs.failover.FailoverMutationSwitch;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.Collectors;

import org.springframework.stereotype.Service;

import com.securityexpert.nexus.ui2.persistence.failover.FailoverActorAuthority;
import com.securityexpert.nexus.ui2.persistence.failover.JooqCpFailoverRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceRepository;
import com.securityexpert.nexus.ui2.persistence.device.DeviceSummaryRecord;
import com.securityexpert.nexus.ui2.persistence.device.inventory.DeviceInventoryRepository;
import com.securityexpert.nexus.ui2.persistence.discovery.ManagementEndpointSshTrustRepository;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.security.RbacEvaluator;

/** Server-owned approval and admission decisions; HTTP never supplies a command or device target. */
@Service
public final class CpFailoverService {
    /**
     * One failover unit. {@code vsxChassis}: the chassis step of a VSX cluster (vsId null, id == clusterId, the identity a
     * plain ClusterXL unit has), listed before that cluster's VS units (docs/design/VSX_CHASSIS_FAILOVER_UNIT_2026_10_23.md).
     */
    public record Unit(String id, String clusterId, String label, String vsId, List<DeviceSummaryRecord> members,
            boolean vsxChassis) {
        public Unit(String id, String clusterId, String label, String vsId, List<DeviceSummaryRecord> members) {
            this(id, clusterId, label, vsId, members, false);
        }
    }
    /**
     * VSX chassis failover (PO_DECISION_RECORD_2026_11_23_VSX_VS0_INDEPENDENT.md, RATIFIED; FAILOVER_EXECUTION_CP_CONTRACT.md
     * §17 amends §10). VS0 is its own failover unit and every VS is its own unit; they are never dependent. The chassis
     * unit offers two actions: "Fail over VS0" (operation FAILOVER, one VS0 run with the VS0 writes) in VSX HA and VSLS
     * mode alike, and, optionally, "Fail over all virtual systems" (FAILOVER_ALL_VIRTUAL_SYSTEMS, one ordinary VS run after
     * another). The mode, from the VS0 check 1 of the chassis unit's latest readiness on both members, must be known for the
     * VS0 run: an unknown or split mode is refused.
     */
    public static final String CHASSIS_MODE_UNKNOWN = "VSX_CHASSIS_MODE_UNKNOWN";
    /** A VS0 run needs the chassis unit's own latest readiness READY; never a VS's. */
    public static final String CHASSIS_READINESS_NOT_READY = "VSX_CHASSIS_READINESS_NOT_READY";
    /** "Fail over all virtual systems" needs every VS unit READY at start (each VS run re-checks its own). */
    public static final String VIRTUAL_SYSTEM_NOT_READY = "VIRTUAL_SYSTEM_NOT_READY";
    /** An approval names an operation the unit does not offer (the sequence on a unit that is not a VSX chassis). */
    public static final String OPERATION_NOT_OFFERED = "OPERATION_NOT_OFFERED";
    /** "Fail over all virtual systems" is an immediate action: each VS start follows the previous VS run's end. */
    public static final String SEQUENCE_NOT_SCHEDULABLE = "SEQUENCE_SCHEDULE_NOT_SUPPORTED";
    public static final String ACTION_CHASSIS_FAILOVER = JooqCpFailoverRepository.OPERATION_FAILOVER;
    public static final String ACTION_ALL_VIRTUAL_SYSTEMS = JooqCpFailoverRepository.OPERATION_ALL_VIRTUAL_SYSTEMS;
    /**
     * What a chassis unit offers (record 2026-11-23): {@code action} FAILOVER (the VS0 run) when the mode is HA or VSLS, else
     * null with {@code modeRefusal}; {@code startRefusal} when a VS0 start would be refused now (chassis readiness only);
     * {@code sequenceStartRefusal} when "Fail over all virtual systems" would be refused now (a VS not READY). The two
     * actions are independent: neither refusal affects the other.
     */
    public record ChassisPlan(String mode, String action, String modeRefusal, String startRefusal, String sequenceStartRefusal) {}
    public record Summary(Unit unit, String vendor, boolean activeWindow, String lastRunState,
            String lastRunOutcome, Instant lastRunAt, JooqCpFailoverRepository.ReadinessStatus readiness,
            boolean canRunReadiness, boolean readinessAvailable) {
        /** Check Point and Palo Alto units: readiness is available. */
        public Summary(Unit unit, String vendor, boolean activeWindow, String lastRunState,
                String lastRunOutcome, Instant lastRunAt, JooqCpFailoverRepository.ReadinessStatus readiness,
                boolean canRunReadiness) {
            this(unit, vendor, activeWindow, lastRunState, lastRunOutcome, lastRunAt, readiness, canRunReadiness, true);
        }
    }
    /** Orchestrator decision 2026-12-01 (pilot item P1-1): an approval window lasts 30 to 120 minutes (the screen offers 30, 60, 120). */
    public static final Duration MIN_APPROVAL_WINDOW = Duration.ofMinutes(30);
    public static final Duration MAX_APPROVAL_WINDOW = Duration.ofMinutes(120);
    /** Refusal code for a vendor whose pairs are listed but have no readiness or execution yet (Cisco ASA, FortiGate). */
    public static final String VENDOR_NOT_AVAILABLE = "FAILOVER_VENDOR_NOT_AVAILABLE";
    public record ReadinessTarget(String clusterId, String unitId, String vendor) {}
    private record StatusKey(String clusterRef, String vsId, String vendor) {}
    public static final class Refusal extends RuntimeException {
        private final String code;
        private final String dispatchRef;
        public Refusal(String code) { this(code, null); }
        public Refusal(String code, String dispatchRef) { super(code); this.code=code; this.dispatchRef=dispatchRef; }
        public String dispatchRef() { return dispatchRef; }
        public String code() { return code; }
    }

    private final JobWindowPolicy windows;
    private final FailoverMutationSwitch mutationSwitch;
    private final DeviceRepository devices;
    private final DeviceInventoryRepository inventory;
    private final JooqCpFailoverRepository store;
    private final RbacEvaluator rbac;
    private final ManagementEndpointSshTrustRepository trust;
    /**
     * Cisco ASA failover readiness (docs/design/PO_DECISION_REQUEST_2026_11_13_ASA_FAILOVER_READINESS.md), read once at
     * startup. Readiness only: it never makes {@link FailoverVendor#executionAvailable()} true for ASA, and no
     * request / approval / resume entry point reads it.
     */
    private final AsaFailoverReadinessSwitch asaReadiness;
    /**
     * FortiGate (FGCP) failover readiness (docs/design/PO_DECISION_RECORD_2026_11_17_FGT_FAILOVER_READINESS_READS.md), read once
     * at startup. Readiness only: it never makes {@link FailoverVendor#executionAvailable()} true for FortiGate.
     */
    private final FgtFailoverReadinessSwitch fgtReadiness;
    /** The unit of an enrolled single-address FGCP cluster is named by its device (the secondary has no address of its own). */
    public static final String FGT_SINGLE_PREFIX = "fgt-single|";
    /**
     * FortiGate failover execution (docs/design/FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md, FROZEN): the database
     * switch, read on every call; OFF until wired and until a security_admin turns it on. The global mutation switch must
     * allow as well, and FortiGate readiness must be on (the unit exists only then).
     */
    private com.securityexpert.nexus.ui2.persistence.failover.JooqFgtFailoverExecutionSwitch fgtExecutionStore;
    private com.securityexpert.nexus.ui2.jobs.failover.FgtFailoverExecutionSwitch fgtExecution =
        com.securityexpert.nexus.ui2.jobs.failover.FgtFailoverExecutionSwitch.OFF;
    public static final String FGT_SCHEDULE_NOT_OFFERED = "FGT_SCHEDULE_NOT_OFFERED";
    public static final String FGT_SWITCH_REASON_REQUIRED = "REASON_REQUIRED";

    /** Spring wiring of the FortiGate execution switch (and tests). */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setFgtExecutionSwitch(com.securityexpert.nexus.ui2.persistence.failover.JooqFgtFailoverExecutionSwitch store) {
        this.fgtExecutionStore = store;
        this.fgtExecution = store == null ? com.securityexpert.nexus.ui2.jobs.failover.FgtFailoverExecutionSwitch.OFF : store::enabled;
    }
    /** Tests: a switch without a store (no change path). */
    void setFgtExecutionSwitch(com.securityexpert.nexus.ui2.jobs.failover.FgtFailoverExecutionSwitch value) {
        this.fgtExecutionStore = null;
        this.fgtExecution = java.util.Objects.requireNonNull(value);
    }

    /**
     * Whether failover execution is offered for the vendor right now: Check Point and Palo Alto always (their own fences
     * still apply); FortiGate only while its readiness is on AND its execution switch is ON; Cisco ASA never.
     */
    public boolean executionOffered(String vendor) {
        var v = FailoverVendor.of(vendor);
        if (v.isEmpty()) return true;
        if (v.get().executionAvailable()) return true;
        return v.get() == FailoverVendor.FORTINET && fgtReadiness.enabled() && fgtExecutionOn();
    }
    /** A FortiGate unit the execution contract covers: the one-device unit of an enrolled single cluster address. */
    public static boolean fortigateSingleUnit(Unit u) {
        return u.vsId() == null && u.members().size() == 1
            && u.members().get(0).clusterMemberRef().filter(r -> r.startsWith(FGT_SINGLE_PREFIX)).isPresent();
    }
    /** The serial-corroborated FortiGate pair reference (Amendment A1): inventory's own pair claim, never a new scheme. */
    public static final String FGT_PAIR_PREFIX = "fgt-ha|";
    /**
     * A FortiGate two-member pair unit (FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md Amendment A1 §1): no virtual
     * system, exactly two distinct FortiGate members whose listing reference is the same {@code fgt-ha|} pair reference.
     * The raw-reference rule (both device rows carry it themselves, its pair identity is recorded) is enforced again by
     * the admission in the repository and by the worker before any contact.
     */
    public static boolean fortigatePairUnit(Unit u) {
        if (u.vsId() != null || u.members().size() != 2) return false;
        var a = u.members().get(0);
        var b = u.members().get(1);
        if (a.deviceId().equals(b.deviceId()) || !"fortinet".equals(a.vendorHint()) || !"fortinet".equals(b.vendorHint())) return false;
        var ref = a.clusterMemberRef().filter(r -> r.startsWith(FGT_PAIR_PREFIX) && r.length() > FGT_PAIR_PREFIX.length());
        return ref.isPresent() && ref.equals(b.clusterMemberRef());
    }
    /** A FortiGate unit the execution contract covers: the single-address unit, or (Amendment A1) the two-member pair. */
    public static boolean fortigateExecutableUnit(Unit u) {
        return fortigateSingleUnit(u) || fortigatePairUnit(u);
    }
    private boolean fgtExecutionOn() {
        try { return fgtExecution.enabled(); }
        catch (RuntimeException unreadable) { return false; }
    }
    /** The FortiGate execution switch as stored (any reader); empty when it cannot be read or is not wired. */
    public Optional<com.securityexpert.nexus.ui2.persistence.failover.JooqFgtFailoverExecutionSwitch.Setting> fgtExecutionSetting(String actor) {
        requireReader(actor);
        return fgtExecutionStore == null ? Optional.empty() : fgtExecutionStore.read();
    }
    /** security_admin only (never the replay viewer); the reason is mandatory (8 to 500 characters); audited by the store. */
    public com.securityexpert.nexus.ui2.persistence.failover.JooqFgtFailoverExecutionSwitch.Setting setFgtExecution(String actor, boolean enabled, String reason) {
        requireAdmin(actor);
        String text = reason == null ? "" : reason.strip();
        if (text.length() < com.securityexpert.nexus.ui2.persistence.failover.JooqFgtFailoverExecutionSwitch.REASON_MIN
                || text.length() > com.securityexpert.nexus.ui2.persistence.failover.JooqFgtFailoverExecutionSwitch.REASON_MAX)
            throw new Refusal(FGT_SWITCH_REASON_REQUIRED);
        if (fgtExecutionStore == null) throw new Refusal("SETTING_UNAVAILABLE");
        return fgtExecutionStore.set(actor, enabled, text).orElseThrow(() -> new Refusal("SETTING_UNAVAILABLE"));
    }

    public CpFailoverService(DeviceRepository devices, DeviceInventoryRepository inventory,
            JooqCpFailoverRepository store, RbacEvaluator rbac, ManagementEndpointSshTrustRepository trust) {
        this(devices,inventory,store,rbac,trust,
            FailoverMutationSwitch.fromEnvironment());
    }

    public CpFailoverService(DeviceRepository devices, DeviceInventoryRepository inventory,
            JooqCpFailoverRepository store, RbacEvaluator rbac, ManagementEndpointSshTrustRepository trust,
            FailoverMutationSwitch mutationSwitch) {
        this(devices, inventory, store, rbac, trust, mutationSwitch, JobWindowPolicy.SYSTEM);
    }

    public CpFailoverService(DeviceRepository devices, DeviceInventoryRepository inventory,
            JooqCpFailoverRepository store, RbacEvaluator rbac, ManagementEndpointSshTrustRepository trust,
            FailoverMutationSwitch mutationSwitch, AsaFailoverReadinessSwitch asaReadiness) {
        this(devices, inventory, store, rbac, trust, mutationSwitch, JobWindowPolicy.SYSTEM, asaReadiness, FgtFailoverReadinessSwitch.OFF);
    }

    @org.springframework.beans.factory.annotation.Autowired
    public CpFailoverService(DeviceRepository devices, DeviceInventoryRepository inventory,
            JooqCpFailoverRepository store, RbacEvaluator rbac, ManagementEndpointSshTrustRepository trust,
            FailoverMutationSwitch mutationSwitch, AsaFailoverReadinessSwitch asaReadiness, FgtFailoverReadinessSwitch fgtReadiness) {
        this(devices, inventory, store, rbac, trust, mutationSwitch, JobWindowPolicy.SYSTEM, asaReadiness, fgtReadiness);
    }

    public CpFailoverService(DeviceRepository devices, DeviceInventoryRepository inventory,
            JooqCpFailoverRepository store, RbacEvaluator rbac, ManagementEndpointSshTrustRepository trust,
            FailoverMutationSwitch mutationSwitch, JobWindowPolicy windows) {
        this(devices, inventory, store, rbac, trust, mutationSwitch, windows, AsaFailoverReadinessSwitch.OFF);
    }

    CpFailoverService(DeviceRepository devices, DeviceInventoryRepository inventory,
            JooqCpFailoverRepository store, RbacEvaluator rbac, ManagementEndpointSshTrustRepository trust,
            FailoverMutationSwitch mutationSwitch, JobWindowPolicy windows, AsaFailoverReadinessSwitch asaReadiness) {
        this(devices, inventory, store, rbac, trust, mutationSwitch, windows, asaReadiness, FgtFailoverReadinessSwitch.OFF);
    }

    CpFailoverService(DeviceRepository devices, DeviceInventoryRepository inventory,
            JooqCpFailoverRepository store, RbacEvaluator rbac, ManagementEndpointSshTrustRepository trust,
            FailoverMutationSwitch mutationSwitch, JobWindowPolicy windows, AsaFailoverReadinessSwitch asaReadiness,
            FgtFailoverReadinessSwitch fgtReadiness) {
        this.asaReadiness = java.util.Objects.requireNonNull(asaReadiness);
        this.fgtReadiness = java.util.Objects.requireNonNull(fgtReadiness);
        this.windows = windows;
        this.mutationSwitch=java.util.Objects.requireNonNull(mutationSwitch);
        this.devices=devices; this.inventory=inventory; this.store=store; this.rbac=rbac;
        this.trust=trust;
    }

    private static String opaque(String source) {
        return UUID.nameUUIDFromBytes(source.getBytes(StandardCharsets.UTF_8)).toString();
    }
    private boolean allowed(String actor, String role) {
        return actor != null && rbac.evaluate(actor, Optional.of(role), Instant.now()).outcome() == AuthzOutcome.PERMITTED;
    }
    private void requireAdmin(String actor) {
        if (replayViewer(actor) || !allowed(actor, RoleToken.SECURITY_ADMIN)) throw new Refusal("WRONG_ROLE");
    }
    private boolean replayViewer(String actor) {
        if (actor==null) return false;
        var decision=rbac.evaluate(actor,Optional.of(RoleToken.REPLAY_VIEWER),Instant.now());
        return decision.outcome()==AuthzOutcome.PERMITTED
            && !decision.authority().filter(RbacEvaluator.ROOT_AUTHORITY::equals).isPresent();
    }
    /**
     * V260: the authority that admits {@code actor} as a failover administrator now -- security_admin first, then
     * operation_admin, the same order as {@link #approvalPolicy} -- with the role binding it matched. Recorded with the
     * request or approval so the worker can recheck, before any device contact, that this binding is still active and
     * the identity still enabled. An admission that names no recordable authority is refused (fail closed).
     */
    FailoverActorAuthority.Grant adminGrant(String actor) {
        return adminGrant(rbac,actor);
    }
    static FailoverActorAuthority.Grant adminGrant(RbacEvaluator rbac,String actor) {
        if (actor==null) throw new Refusal("WRONG_ROLE");
        for (String token:List.of(RoleToken.SECURITY_ADMIN,RoleToken.OPERATION_ADMIN)) {
            var decision=rbac.evaluate(actor,Optional.of(token),Instant.now());
            if (decision.outcome()!=AuthzOutcome.PERMITTED) continue;
            String authority=decision.authority().orElse(null);
            if (RbacEvaluator.ROOT_AUTHORITY.equals(authority))
                return new FailoverActorAuthority.Grant(FailoverActorAuthority.ROOT,null,token);
            if ((RbacEvaluator.LOCAL_AUTHORITY.equals(authority) || RbacEvaluator.AUTHORITY.equals(authority))
                    && decision.bindingId().isPresent())
                return new FailoverActorAuthority.Grant(authority,decision.bindingId().get(),token);
            throw new Refusal("WRONG_ROLE");
        }
        throw new Refusal("WRONG_ROLE");
    }
    private static String partyRefusal(String party) {
        return FailoverActorAuthority.APPROVER.equals(party)
            ? FailoverActorAuthority.APPROVER_NOT_AUTHORIZED
            : FailoverActorAuthority.INITIATOR_NOT_AUTHORIZED;
    }
    /**
     * Force a fresh directory group-membership read for the calling actor before a failover job is created. Local, root,
     * SAML and unconfigured evaluators return {@code NOT_DIRECTORY_ACTOR} and fall through to {@link #approvalPolicy}.
     */
    static RbacEvaluator.DirectoryRevalidation refreshDirectoryCaller(RbacEvaluator rbac,String actor) {
        var revalidation=actor==null ? null : rbac.revalidateDirectoryActor(actor,Instant.now());
        if (revalidation==null) return RbacEvaluator.DirectoryRevalidation.NOT_DIRECTORY_ACTOR;
        if (revalidation==RbacEvaluator.DirectoryRevalidation.DIRECTORY_UNREACHABLE)
            throw new Refusal(FailoverActorAuthority.DIRECTORY_UNREACHABLE);
        return revalidation;
    }
    private void refreshCallerBeforeStart(String kind,String recordId,String party,String actor) {
        var revalidation=refreshDirectoryCaller(rbac,actor);
        if (revalidation==RbacEvaluator.DirectoryRevalidation.MEMBERSHIP_LOST) {
            store.recordActorAuthority(kind,recordId,party,actor,FailoverActorAuthority.revokedDirectoryGrant());
            throw new Refusal(partyRefusal(party));
        }
        if (revalidation==RbacEvaluator.DirectoryRevalidation.REFRESHED) {
            if (!mayApprove(actor)) {
                store.recordActorAuthority(kind,recordId,party,actor,FailoverActorAuthority.revokedDirectoryGrant());
                throw new Refusal(partyRefusal(party));
            }
            var grant=adminGrant(actor);
            if (FailoverActorAuthority.LDAP.equals(grant.authority()))
                store.recordActorAuthority(kind,recordId,party,actor,grant);
            return;
        }
        if (rbac.hasDirectoryRevalidator() && kind!=null && recordId!=null && !mayApprove(actor)
                && store.recordedActorAuthority(kind,recordId,party,actor).filter(FailoverActorAuthority.LDAP::equals).isPresent()) {
            if (!rbac.directoryPostureEnabled()) throw new Refusal(FailoverActorAuthority.DIRECTORY_UNREACHABLE);
            store.recordActorAuthority(kind,recordId,party,actor,FailoverActorAuthority.revokedDirectoryGrant());
            throw new Refusal(partyRefusal(party));
        }
    }
    /**
     * Refresh one party's directory group membership and record the refreshed authority in {@code failover_actor_authority}
     * before a job is created or a queued/sequence run starts.
     */
    private FailoverActorAuthority.Grant refreshPartyGrant(String kind,String recordId,String party,String actor) {
        if (actor==null) throw new Refusal(partyRefusal(party));
        var revalidation=refreshDirectoryCaller(rbac,actor);
        if (revalidation==RbacEvaluator.DirectoryRevalidation.MEMBERSHIP_LOST) {
            store.recordActorAuthority(kind,recordId,party,actor,FailoverActorAuthority.revokedDirectoryGrant());
            throw new Refusal(partyRefusal(party));
        }
        boolean recordedLdap=rbac.hasDirectoryRevalidator() && kind!=null && recordId!=null
            && store.recordedActorAuthority(kind,recordId,party,actor).filter(FailoverActorAuthority.LDAP::equals).isPresent();
        if (revalidation==RbacEvaluator.DirectoryRevalidation.NOT_DIRECTORY_ACTOR && recordedLdap && !rbac.directoryPostureEnabled())
            throw new Refusal(FailoverActorAuthority.DIRECTORY_UNREACHABLE);
        boolean directoryActor=revalidation==RbacEvaluator.DirectoryRevalidation.REFRESHED || recordedLdap;
        if (!mayApprove(actor)) {
            if (directoryActor)
                store.recordActorAuthority(kind,recordId,party,actor,FailoverActorAuthority.revokedDirectoryGrant());
            throw new Refusal(partyRefusal(party));
        }
        var grant=adminGrant(actor);
        if (FailoverActorAuthority.LDAP.equals(grant.authority()))
            store.recordActorAuthority(kind,recordId,party,actor,grant);
        return grant;
    }
    /**
     * Refresh both the initiator and the approver of {@code approvalId} when creating a failover job or starting a due /
     * sequence run. {@code callerAlreadyRefreshed} names the interactive caller already revalidated at request entry.
     */
    private void refreshApprovalAuthority(String approvalId,String callerAlreadyRefreshed) {
        if (approvalId==null) return;
        var found=store.requestApproval(approvalId);
        if (found.isEmpty()) {
            if (callerAlreadyRefreshed!=null && mayApprove(callerAlreadyRefreshed)) {
                var grant=adminGrant(callerAlreadyRefreshed);
                if (FailoverActorAuthority.LDAP.equals(grant.authority())
                        && JooqCpFailoverRepository.ADMIN_SINGLE.equals(approvalPolicy(callerAlreadyRefreshed)))
                    store.recordActorAuthority(FailoverActorAuthority.KIND_APPROVAL,approvalId,
                        FailoverActorAuthority.APPROVER,callerAlreadyRefreshed,grant);
            }
            return;
        }
        var req=found.get();
        String initiator=req.initiatedBy();
        FailoverActorAuthority.Grant initiatorGrant=initiator!=null && initiator.equals(callerAlreadyRefreshed)
            ? adminGrant(initiator)
            : refreshPartyGrant(FailoverActorAuthority.KIND_APPROVAL,approvalId,FailoverActorAuthority.INITIATOR,initiator);
        if (initiator!=null && initiator.equals(callerAlreadyRefreshed) && FailoverActorAuthority.LDAP.equals(initiatorGrant.authority()))
            store.recordActorAuthority(FailoverActorAuthority.KIND_APPROVAL,approvalId,FailoverActorAuthority.INITIATOR,
                initiator,initiatorGrant);
        String approver=req.approval().approvedBy();
        if (approver!=null) {
            if (approver.equals(initiator)) {
                if (FailoverActorAuthority.LDAP.equals(initiatorGrant.authority()))
                    store.recordActorAuthority(FailoverActorAuthority.KIND_APPROVAL,approvalId,
                        FailoverActorAuthority.APPROVER,approver,initiatorGrant);
            } else {
                refreshPartyGrant(FailoverActorAuthority.KIND_APPROVAL,approvalId,FailoverActorAuthority.APPROVER,approver);
            }
        }
    }
    /** security_admin (including the root administrator) explicitly selects the admin policy. */
    private String approvalPolicy(String actor) {
        if (replayViewer(actor)) throw new Refusal("WRONG_ROLE");
        if (allowed(actor,RoleToken.SECURITY_ADMIN)) return JooqCpFailoverRepository.ADMIN_SINGLE;
        if (allowed(actor,RoleToken.OPERATION_ADMIN)) return JooqCpFailoverRepository.TWO_PERSON;
        throw new Refusal("WRONG_ROLE");
    }
    private void requireReader(String actor) {
        if (!"system:failover-readiness-scheduler".equals(actor)
                && !allowed(actor, RoleToken.OPERATOR) && !allowed(actor, RoleToken.OPERATION_ADMIN) && !allowed(actor, RoleToken.SECURITY_ADMIN)
                && !allowed(actor, RoleToken.VIEWER) && !allowed(actor, RoleToken.REPLAY_VIEWER))
            throw new Refusal("WRONG_ROLE");
    }

    public boolean mayApprove(String actor) {
        return !replayViewer(actor) && (allowed(actor, RoleToken.SECURITY_ADMIN) || allowed(actor,RoleToken.OPERATION_ADMIN));
    }
    public boolean mayStart(String actor) { return mayApprove(actor); }
    /** Who may request a readiness run: the failover starters, operators and the replay viewer (as {@link #requestReadiness}). */
    public boolean mayRunReadiness(String actor) {
        return mayStart(actor) || allowed(actor,RoleToken.OPERATOR) || allowed(actor, RoleToken.REPLAY_VIEWER);
    }
    public List<Summary> summary(String actor) {
        requireReader(actor);
        return summaries(actor);
    }
    private List<Summary> summaries(String actor) {
        boolean canRunReadiness = mayStart(actor) || allowed(actor,RoleToken.OPERATOR) || allowed(actor, RoleToken.REPLAY_VIEWER);
        Map<String, List<JooqCpFailoverRepository.SummaryMember>> facts = store.summaryMembers().stream()
            .collect(Collectors.groupingBy(JooqCpFailoverRepository.SummaryMember::deviceId));
        Map<StatusKey, JooqCpFailoverRepository.SummaryStatus> statuses = store.summaryStatuses().stream()
            .collect(Collectors.toMap(s -> new StatusKey(s.clusterRef(), s.vsId(), s.vendor()), s -> s));
        Map<StatusKey, JooqCpFailoverRepository.ReadinessStatus> readiness = store.readinessStatuses().stream()
            .collect(Collectors.toMap(s -> new StatusKey(s.clusterRef(), s.vsId(), s.vendor()), s -> s));
        Map<String, List<DeviceSummaryRecord>> clusters = devices.listAll().stream()
            .filter(this::failoverMember).map(this::overlay)
            .collect(Collectors.groupingBy(d -> d.clusterMemberRef().orElseThrow()));
        return clusters.entrySet().stream().filter(e -> e.getValue().size() == (e.getKey().startsWith(FGT_SINGLE_PREFIX) ? 1 : 2))
            .flatMap(e -> clusterSummaries(e.getKey(), e.getValue(), canRunReadiness, facts, statuses, readiness))
            .toList();
    }
    /**
     * The two readiness switches as read at startup, by vendor id; ids and booleans only. Presentation fact for the HA list:
     * why a Cisco ASA or FortiGate pair shows no readiness. Empty when a switch cannot be read, never a guessed {@code off}.
     * No execution path depends on it.
     */
    public Optional<Map<String, Boolean>> readinessSwitches() {
        if (asaReadiness == null || fgtReadiness == null) return Optional.empty();
        Map<String, Boolean> switches = new java.util.LinkedHashMap<>();
        switches.put("cisco_asa", asaReadiness.enabled());
        switches.put("fortinet", fgtReadiness.enabled());
        return Optional.of(java.util.Collections.unmodifiableMap(switches));
    }
    private static boolean failoverVendor(DeviceSummaryRecord d) {
        return d.clusterMemberRef().isPresent() && FailoverVendor.of(d.vendorHint()).isPresent();
    }
    /**
     * An enrolled FortiGate that reports an FGCP pair but has no corroborated peer of its own: the one enrolled cluster
     * address. With the switch on it is a one-device readiness unit named {@code fgt-single|<device id>}; the row is
     * overlaid with that reference on the read side only, nothing is written to the device row.
     */
    private boolean singleFgt(DeviceSummaryRecord d) {
        return fgtReadiness.enabled() && "fortinet".equals(d.vendorHint()) && "gateway".equals(d.role())
            && d.clusterMemberRef().isEmpty() && d.haPeerUnconfirmed();
    }
    private DeviceSummaryRecord overlay(DeviceSummaryRecord d) {
        return singleFgt(d) ? d.withClusterMemberRef(Optional.of(FGT_SINGLE_PREFIX + d.deviceId())) : d;
    }
    private boolean failoverMember(DeviceSummaryRecord d) {
        return failoverVendor(d) || singleFgt(d);
    }
    private static boolean isVendor(String vendor, FailoverVendor expected) {
        return FailoverVendor.of(vendor).filter(expected::equals).isPresent();
    }
    /** True for a known vendor that has no readiness/execution yet; an unknown string keeps the legacy handling. */
    private static boolean unavailable(String vendor) {
        return FailoverVendor.of(vendor).filter(v -> !v.readinessAvailable()).isPresent();
    }
    private void requireAvailable(String vendor) {
        if (unavailable(vendor) && !executionOffered(vendor)) throw new Refusal(VENDOR_NOT_AVAILABLE);
    }
    /** A FortiGate request: every member must present a trusted host key, and the start is immediate only. */
    private void requireFortigateRequest(String vendor, Unit u, Instant scheduledFor) {
        if (!isVendor(vendor, FailoverVendor.FORTINET)) return;
        // Contract §1 and Amendment A1: the single-address FGCP unit or the serial-corroborated two-member pair.
        if (!fortigateExecutableUnit(u)) throw new Refusal("CLUSTER_NOT_ELIGIBLE");
        if (scheduledFor != null) throw new Refusal(FGT_SCHEDULE_NOT_OFFERED);
        for (DeviceSummaryRecord member : u.members()) requireTrusted(member);
    }
    /**
     * Readiness (never execution) is offered for a vendor that has it, and for Cisco ASA only while its readiness
     * switch is on. FailoverVendor stays immutable; {@link #requireAvailable} keeps refusing every execution entry point.
     */
    private boolean readinessOn(FailoverVendor v) {
        return v.readinessAvailable() || v == FailoverVendor.CISCO_ASA && asaReadiness.enabled()
            || v == FailoverVendor.FORTINET && fgtReadiness.enabled();
    }
    private boolean readinessUnavailable(String vendor) {
        return FailoverVendor.of(vendor).filter(v -> !readinessOn(v)).isPresent();
    }
    private void requireReadinessAvailable(String vendor) {
        if (readinessUnavailable(vendor)) throw new Refusal(VENDOR_NOT_AVAILABLE);
    }
    private boolean sshTrusted(String vendor) {
        return FailoverVendor.of(vendor).filter(v -> v.requiresSshTrust() && readinessOn(v)).isPresent();
    }
    /** One cluster's summary rows from already-read facts; shared by the fleet summary and the one-cluster read. */
    private java.util.stream.Stream<Summary> clusterSummaries(String clusterRef, List<DeviceSummaryRecord> members,
            boolean canRunReadiness, Map<String, List<JooqCpFailoverRepository.SummaryMember>> facts,
            Map<StatusKey, JooqCpFailoverRepository.SummaryStatus> statuses,
            Map<StatusKey, JooqCpFailoverRepository.ReadinessStatus> readiness) {
        List<DeviceSummaryRecord> pair = members.stream()
            .sorted(Comparator.comparing(DeviceSummaryRecord::deviceId)).toList();
        String vendor = pair.get(0).vendorHint();
        boolean singleFortigate = pair.size() == 1;
        FailoverVendor descriptor = FailoverVendor.of(vendor).orElse(null);
        if (descriptor == null || (!singleFortigate && !vendor.equals(pair.get(1).vendorHint())) || pair.stream().anyMatch(m -> {
            List<JooqCpFailoverRepository.SummaryMember> rows = facts.get(m.deviceId());
            return rows == null || rows.isEmpty() || !rows.get(0).readable()
                || rows.get(0).transportKind() == null || !rows.get(0).inventoryPresent()
                || descriptor.requiredTransportKind().filter(k -> !k.equalsIgnoreCase(rows.get(0).transportKind())).isPresent()
                || (descriptor == FailoverVendor.PALO_ALTO && !rows.get(0).panSupported());
        })) return java.util.stream.Stream.<Summary>empty();
        if (!readinessOn(descriptor)) {
            // Listed only: one unit per pair, no virtual systems, no readiness, no actions.
            Unit only = new Unit(opaque(clusterRef), opaque(clusterRef), clusterRef, null, pair);
            var status = statuses.get(new StatusKey(clusterRef, null, vendor));
            return java.util.stream.Stream.of(new Summary(only, vendor, false,
                status == null ? null : status.state(), status == null ? null : status.outcome(),
                status == null ? null : status.scheduledFor(), null, false, false));
        }
        List<String> common = facts.get(pair.get(0).deviceId()).stream()
            .map(JooqCpFailoverRepository.SummaryMember::context)
            .filter(c -> c != null && !"physical".equals(c) && c.matches("[0-9]{1,10}"))
            .filter(c -> facts.get(pair.get(1).deviceId()).stream().anyMatch(r -> c.equals(r.context())))
            .distinct().sorted().toList();
        boolean vsx = descriptor == FailoverVendor.CHECK_POINT && pair.stream().anyMatch(m ->
            m.virtualSystems().filter(v -> !v.isBlank()).isPresent() || facts.get(m.deviceId()).stream()
                .anyMatch(r -> r.context() != null && !"physical".equals(r.context())));
        if (vsx && common.isEmpty()) return java.util.stream.Stream.<Summary>empty();
        List<Unit> units = descriptor == FailoverVendor.PALO_ALTO || descriptor == FailoverVendor.CISCO_ASA
            || descriptor == FailoverVendor.FORTINET
            ? List.of(new Unit(opaque(clusterRef), opaque(clusterRef), clusterRef, null, pair))
            : namedUnits(clusterRef, pair, common);
        return units.stream().map(u -> {
            var status = statuses.get(new StatusKey(clusterRef, u.vsId(), vendor));
            return new Summary(u, vendor, status != null && status.activeWindow(),
                status == null ? null : status.state(), status == null ? null : status.outcome(),
                status == null ? null : status.scheduledFor(),
                readiness.get(new StatusKey(clusterRef, u.vsId(), vendor)), canRunReadiness, true);
        });
    }

    /**
     * Latest readiness per unit id for units already resolved by a reader-checked lookup of ONE cluster.
     * Same eligibility and join rules as {@link #summary}, but every store read is restricted to that
     * cluster's two devices and reference, so cost no longer grows with the fleet or the run history.
     */
    public Map<String, JooqCpFailoverRepository.ReadinessStatus> unitReadiness(String actor, List<Unit> units) {
        requireReader(actor);
        Map<String, JooqCpFailoverRepository.ReadinessStatus> out = new java.util.HashMap<>();
        Map<String, List<Unit>> byCluster = new java.util.LinkedHashMap<>();
        for (Unit u : units) byCluster.computeIfAbsent(u.members().get(0).clusterMemberRef().orElseThrow(),
            k -> new java.util.ArrayList<>()).add(u);
        for (var entry : byCluster.entrySet()) {
            String ref = entry.getKey();
            List<DeviceSummaryRecord> members = entry.getValue().get(0).members().stream()
                .filter(this::failoverMember).map(this::overlay).toList();
            if (members.size() != (ref.startsWith(FGT_SINGLE_PREFIX) ? 1 : 2)) continue;
            Map<String, List<JooqCpFailoverRepository.SummaryMember>> facts = store.summaryMembers(
                members.stream().map(DeviceSummaryRecord::deviceId).toList()).stream()
                .collect(Collectors.groupingBy(JooqCpFailoverRepository.SummaryMember::deviceId));
            Map<StatusKey, JooqCpFailoverRepository.SummaryStatus> statuses = store.summaryStatuses(ref).stream()
                .collect(Collectors.toMap(s -> new StatusKey(s.clusterRef(), s.vsId(), s.vendor()), s -> s));
            Map<StatusKey, JooqCpFailoverRepository.ReadinessStatus> readiness = store.readinessStatuses(ref).stream()
                .collect(Collectors.toMap(s -> new StatusKey(s.clusterRef(), s.vsId(), s.vendor()), s -> s));
            clusterSummaries(ref, members, false, facts, statuses, readiness)
                .filter(s -> s.readiness() != null)
                .forEach(s -> out.putIfAbsent(s.unit().id(), s.readiness()));
        }
        return out;
    }
    public List<ReadinessTarget> readinessTargets() {
        return summaries("system:failover-readiness-scheduler").stream()
            .filter(Summary::readinessAvailable)
            .map(s -> new ReadinessTarget(s.unit().clusterId(),s.unit().id(),s.vendor())).toList();
    }
    public List<Unit> unitsForRef(String clusterRef, String actor) {
        return unitsForRef(clusterRef,actor,"check_point");
    }
    public List<Unit> unitsForRef(String clusterRef, String actor, String vendor) {
        requireReader(actor);
        return lookupUnits(clusterRef, actor, vendor);
    }

    /** By a member's opaque device id. */
    public List<Unit> unitsForMember(String memberDeviceId, String actor) {
        return unitsForMember(memberDeviceId,actor,"check_point");
    }
    public List<Unit> unitsForMember(String memberDeviceId, String actor, String vendor) {
        requireReader(actor);
        String ref = memberDeviceId == null ? null : devices.findSummary(memberDeviceId).map(this::overlay)
            .flatMap(DeviceSummaryRecord::clusterMemberRef).orElse(null);
        return lookupUnits(ref, actor, vendor);
    }

    /**
     * Inventory lookups may have no HA unit; admission keeps using strict units(). The caller has
     * already passed the reader check, and the cluster is addressed by its reference directly, so no
     * fleet-wide device listing is needed to turn an opaque id back into a reference.
     */
    private List<Unit> lookupUnits(String clusterRef, String actor, String vendor) {
        try {
            if (clusterRef == null) throw new Refusal("CLUSTER_NOT_FOUND");
            List<DeviceSummaryRecord> members = membersOf(clusterRef);
            if (members.isEmpty()) throw new Refusal("CLUSTER_NOT_FOUND");
            return resolveUnits(clusterRef, members, vendor);
        } catch (Refusal refused) {
            if ("CLUSTER_NOT_FOUND".equals(refused.code())
                    || "CLUSTER_NOT_ELIGIBLE".equals(refused.code())) return List.of();
            throw refused;
        }
    }

    public List<Unit> units(String clusterId, String actor) {
        return units(clusterId,actor,"check_point");
    }
    public List<Unit> units(String clusterId, String actor, String vendor) {
        requireReader(actor);
        List<String> clusters = devices.listAll().stream().map(this::overlay).map(DeviceSummaryRecord::clusterMemberRef)
            .flatMap(Optional::stream).distinct().filter(ref -> opaque(ref).equals(clusterId)).toList();
        if (clusters.size() != 1) throw new Refusal("CLUSTER_NOT_FOUND");
        String cluster=clusters.get(0);
        return resolveUnits(cluster, membersOf(cluster), vendor);
    }
    /** The members of a cluster reference; the reference of an enrolled single-address FortiGate names its one device. */
    private List<DeviceSummaryRecord> membersOf(String clusterRef) {
        if (clusterRef != null && clusterRef.startsWith(FGT_SINGLE_PREFIX))
            return devices.findSummary(clusterRef.substring(FGT_SINGLE_PREFIX.length()))
                .filter(this::singleFgt).map(this::overlay).stream().toList();
        return devices.findMembersByClusterRef(clusterRef);
    }
    /** Eligibility and unit derivation for one cluster; each member's stored inventory is read in slices, never reassembled. */
    private List<Unit> resolveUnits(String cluster, List<DeviceSummaryRecord> members, String vendor) {
        String clusterId = opaque(cluster);
        if (members.size()!=(cluster.startsWith(FGT_SINGLE_PREFIX) ? 1 : 2)) throw new Refusal("CLUSTER_NOT_ELIGIBLE");
        Map<String, com.securityexpert.nexus.ui2.persistence.device.EndpointRecord> endpoints = new java.util.HashMap<>();
        for (DeviceSummaryRecord m : members) {
            if (!vendor.equals(m.vendorHint()) || devices.find(m.deviceId()).filter(d -> d.permitsReadCollection()).isEmpty())
                throw new Refusal("CLUSTER_NOT_ELIGIBLE");
            endpoints.put(m.deviceId(), devices.findEndpointByDeviceId(m.deviceId())
                .orElseThrow(() -> new Refusal("CLUSTER_NOT_ELIGIBLE")));
        }
        List<DeviceSummaryRecord> pair=members.stream().sorted(Comparator.comparing(DeviceSummaryRecord::deviceId)).toList();
        if (pair.stream().anyMatch(m -> !inventory.hasRun(m.deviceId())))
            throw new Refusal("INVENTORY_REQUIRED");
        FailoverVendor descriptor = FailoverVendor.of(vendor).orElse(null);
        if (descriptor != null && descriptor.requiredTransportKind().isPresent()
                && pair.stream().anyMatch(m -> !descriptor.requiredTransportKind().get()
                    .equalsIgnoreCase(endpoints.get(m.deviceId()).transportKind())))
            throw new Refusal("CLUSTER_NOT_ELIGIBLE");
        if (descriptor != null && !descriptor.readinessAvailable()) return List.of(new Unit(clusterId,clusterId,cluster,null,pair));
        if (descriptor == FailoverVendor.PALO_ALTO) {
            boolean supported=pair.stream().allMatch(m -> inventory.findLatestHaFacts(m.deviceId()).stream()
                .anyMatch(f -> FailoverVendor.PALO_ALTO.haFactSource().equals(f.source())
                    && f.clusterMode().map(mode -> "active-passive".equalsIgnoreCase(mode)).orElse(false)));
            if (!supported) throw new Refusal("UNSUPPORTED_HA_MODE");
            return List.of(new Unit(clusterId,clusterId,cluster,null,pair));
        }
        List<String> first=inventory.findLatestContextIds(pair.get(0).deviceId());
        List<String> second=inventory.findLatestContextIds(pair.get(1).deviceId());
        List<String> common=first.stream().filter(c -> c != null)
            .filter(c -> !"physical".equals(c) && c.matches("[0-9]{1,10}"))
            .filter(second::contains)
            .distinct().sorted().toList();
        boolean vsx=pair.stream().anyMatch(m -> m.virtualSystems().filter(v -> !v.isBlank()).isPresent())
            || first.stream().anyMatch(c -> !"physical".equals(c)) || second.stream().anyMatch(c -> !"physical".equals(c));
        if (vsx && common.isEmpty()) throw new Refusal("VSX_CONTEXT_INCOMPLETE");
        return namedUnits(cluster, pair, common);
    }
    private static List<Unit> namedUnits(String cluster, List<DeviceSummaryRecord> pair, List<String> common) {
        String clusterId = opaque(cluster);
        List<String> vsNames=pair.stream().flatMap(m -> m.virtualSystems().stream())
            .flatMap(names -> java.util.Arrays.stream(names.split(",\\s*")))
            .filter(name -> !name.isBlank()).distinct().sorted().toList();
        java.util.Map<String,String> namesByVs=new java.util.HashMap<>();
        for (String vs:common) vsNames.stream()
            .filter(name -> name.endsWith("(VSID " + vs + ")") || name.equals("VSID " + vs))
            .findFirst().ifPresent(name -> namesByVs.put(vs,name));
        List<String> unnamed=common.stream().filter(vs -> !namesByVs.containsKey(vs)).toList();
        List<String> remaining=vsNames.stream().filter(name -> !namesByVs.containsValue(name)).toList();
        if (unnamed.size()==remaining.size())
            for (int i=0;i<unnamed.size();i++) namesByVs.put(unnamed.get(i),remaining.get(i));
        // VSX: the chassis step first (CP-01..CP-07 in VS0), then each VS step (its own context, CP-08), each its own unit.
        if (!common.isEmpty()) return java.util.stream.Stream.concat(
            java.util.stream.Stream.of(new Unit(clusterId, clusterId, cluster, null, pair, true)),
            common.stream().map(vs -> new Unit(opaque(cluster+":"+vs), clusterId,
                namesByVs.getOrDefault(vs,vs), vs, pair))).toList();
        return List.of(new Unit(clusterId, clusterId, cluster, null, pair));
    }
    private Unit unit(String clusterId, String unitId, String actor) {
        return unit(clusterId,unitId,actor,"check_point");
    }
    /** The reader-checked unit of one cluster (the config-sync request resolves its unit the same way). */
    public Unit unitFor(String clusterId, String unitId, String actor, String vendor) {
        return unit(clusterId,unitId,actor,vendor);
    }
    private Unit unit(String clusterId, String unitId, String actor, String vendor) {
        return units(clusterId,actor,vendor).stream().filter(u -> u.id().equals(unitId)).findFirst()
            .orElseThrow(() -> new Refusal("UNIT_NOT_FOUND"));
    }

    public JooqCpFailoverRepository.Approval approve(String clusterId, String unitId, Instant from,
            Instant until, String reason, String actor) {
        return approve(clusterId,unitId,from,until,reason,actor,"check_point");
    }
    public JooqCpFailoverRepository.Approval approve(String clusterId, String unitId, Instant from,
            Instant until, String reason, String actor, String vendor) {
        requireAdmin(actor);
        requireAvailable(vendor);
        throw new Refusal("REQUEST_BINDING_REQUIRED");
    }

    public JooqCpFailoverRepository.RequestApproval createApprovalRequest(String requestId,String clusterId,
            String unitId,Instant from,Instant until,String reason,String actor,String vendor) {
        return createApprovalRequest(requestId,clusterId,unitId,from,until,reason,actor,vendor,null);
    }
    /**
     * {@code requestedOperation}: null or FAILOVER for the unit's own failover (on a VSX chassis: the VS0 run), or
     * FAILOVER_ALL_VIRTUAL_SYSTEMS for the optional chassis sequence. Anything else is refused.
     */
    public JooqCpFailoverRepository.RequestApproval createApprovalRequest(String requestId,String clusterId,
            String unitId,Instant from,Instant until,String reason,String actor,String vendor,String requestedOperation) {
        String policy=approvalPolicy(actor);
        requireAvailable(vendor);
        // PO 2026-10-20: an approval request sends nothing to a device; an administrator is never refused for the window.
        windows.requireOpenUnlessAdmin(actor);
        Unit u=unit(clusterId,unitId,actor,vendor);
        requireFortigateRequest(vendor,u,null);
        String operation=requestedOperation==null ? JooqCpFailoverRepository.OPERATION_FAILOVER : requestedOperation;
        if (!ACTION_CHASSIS_FAILOVER.equals(operation) && !(ACTION_ALL_VIRTUAL_SYSTEMS.equals(operation) && u.vsxChassis()))
            throw new Refusal(OPERATION_NOT_OFFERED);
        if (u.vsxChassis() && ACTION_CHASSIS_FAILOVER.equals(operation)) {
            // The VS0 run needs a known mode (HA or VSLS); a start re-checks it.
            ChassisPlan plan=chassisPlan(u,actor,vendor);
            if (plan.modeRefusal()!=null) throw new Refusal(plan.modeRefusal());
        }
        if (requestId==null || !requestId.equals(UUID.fromString(requestId).toString())) throw new Refusal("REQUEST_ID_REQUIRED");
        if (from==null || until==null || !until.isAfter(from) || !until.isAfter(Instant.now())
                || Duration.between(from,until).compareTo(MIN_APPROVAL_WINDOW)<0
                || Duration.between(from,until).compareTo(MAX_APPROVAL_WINDOW)>0
                || reason==null || reason.isBlank() || reason.length()>500) throw new Refusal("INVALID_WINDOW");
        return store.createRequestApproval(requestId,u.members().get(0).clusterMemberRef().orElseThrow(),u.vsId(),
            u.id(),u.members().stream().map(DeviceSummaryRecord::deviceId).collect(Collectors.toUnmodifiableSet()),
            from,until,reason,actor,vendor,policy,operation,adminGrant(actor));
    }

    public JooqCpFailoverRepository.RequestApproval secondApproval(String requestId,long revision,
            String clusterId,String unitId,String actor,String vendor) {
        approvalPolicy(actor);
        requireAvailable(vendor);
        Unit u=unit(clusterId,unitId,actor,vendor);
        var request=store.requestApproval(requestId).orElseThrow(() -> new Refusal("REQUEST_NOT_FOUND"));
        if (!u.id().equals(request.unitRef()) || !u.members().get(0).clusterMemberRef().orElseThrow()
                .equals(request.approval().clusterRef())) throw new Refusal("REQUEST_CHANGED");
        String result=store.approveRequest(requestId,revision,actor,vendor,
            u.members().stream().map(DeviceSummaryRecord::deviceId).collect(Collectors.toUnmodifiableSet()),adminGrant(actor));
        if (!"APPROVED".equals(result)) throw new Refusal(result);
        return store.requestApproval(requestId).orElseThrow(() -> new Refusal("REQUEST_NOT_FOUND"));
    }

    public List<JooqCpFailoverRepository.Approval> approvals(String clusterId, String unitId, String actor) {
        return approvals(clusterId,unitId,actor,"check_point");
    }
    public List<JooqCpFailoverRepository.Approval> approvals(String clusterId, String unitId, String actor,String vendor) {
        if (unavailable(vendor) && !executionOffered(vendor)) return List.of();
        Unit u=unit(clusterId,unitId,actor,vendor);
        return isVendor(vendor,FailoverVendor.CHECK_POINT)
            ?store.approvals(u.members().get(0).clusterMemberRef().orElseThrow(),u.vsId())
            :store.approvals(u.members().get(0).clusterMemberRef().orElseThrow(),u.vsId(),vendor);
    }
    public JooqCpFailoverRepository.RevokeResult revoke(String approvalId,String actor) { requireAdmin(actor); return store.revoke(approvalId,actor); }

    /** Explicit confirmation starts one request-bound job; its worker owns all fresh readiness checks. */
    public String request(String clusterId,String unitId,Instant scheduledFor,String actor) {
        return request(clusterId,unitId,scheduledFor,actor,"check_point");
    }
    public String request(String clusterId,String unitId,Instant scheduledFor,String actor,String vendor) {
        return request(clusterId,unitId,scheduledFor,actor,vendor,null,0,null,false);
    }
    public String request(String clusterId,String unitId,Instant scheduledFor,String actor,String vendor,
            String requestId,long revision,String nonce,boolean warningConfirmed) {
        if (mutationSwitch.enabled() && requestId!=null && nonce!=null && revision==1 && warningConfirmed)
            refreshCallerBeforeStart(FailoverActorAuthority.KIND_APPROVAL,requestId,FailoverActorAuthority.INITIATOR,actor);
        String policy=approvalPolicy(actor);
        requireAvailable(vendor);
        if (!mutationSwitch.enabled()) throw new Refusal(FailoverMutationSwitch.DISABLED);
        // PO 2026-10-20: an administrator's immediate start needs no window, only the business-hours acknowledgement;
        // a scheduled start keeps the window (checked again at its time by the repository and the scheduler).
        if (scheduledFor==null) windows.requireOpenFor(actor); else windows.requireOpenUnlessAdmin(actor);
        Unit u=unit(clusterId,unitId,actor,vendor);
        Instant now=Instant.now();
        Instant when=scheduledFor==null ? now : scheduledFor;
        // A completed or in-flight request is replayed by the repository without another job.
        // Readiness is always collected afresh by that job, never by a second UI confirmation.
        if (requestId==null || nonce==null || revision!=1) throw new Refusal("REQUEST_BINDING_REQUIRED");
        if (!warningConfirmed) throw new Refusal("WARNING_CONFIRMATION_REQUIRED");
        requireFortigateRequest(vendor,u,scheduledFor);
        refreshApprovalAuthority(requestId,actor);
        if (u.vsxChassis()) {
            // The approval names the action; VS0 and the virtual systems are independent (record 2026-11-23).
            ChassisPlan plan=chassisPlan(u,actor,vendor);
            String operation=store.requestOperation(requestId).orElseThrow(() -> new Refusal("REQUEST_CHANGED"));
            if (ACTION_ALL_VIRTUAL_SYSTEMS.equals(operation)) {
                if (plan.sequenceStartRefusal()!=null) throw new Refusal(plan.sequenceStartRefusal());
                return requestSequence(u,scheduledFor,actor,requestId,revision,nonce,warningConfirmed,policy);
            }
            if (plan.modeRefusal()!=null) throw new Refusal(plan.modeRefusal());
            if (plan.startRefusal()!=null) throw new Refusal(plan.startRefusal());
        }
        try {
            var decision=store.requestBound(u.members().get(0).clusterMemberRef().orElseThrow(),u.vsId(),
                when,actor,u.members().get(0).deviceId(),scheduledFor==null,vendor,
                u.members().stream().map(DeviceSummaryRecord::deviceId).collect(Collectors.toUnmodifiableSet()),
                requestId,revision,nonce,warningConfirmed,policy);
            if (!"ADMITTED".equals(decision.code())) throw new Refusal(decision.code(), decision.dispatchRef());
            return decision.runId();
        } catch (org.springframework.dao.DuplicateKeyException duplicate) {
            throw new Refusal("RUN_ALREADY_ACTIVE");
        } catch (org.jooq.exception.DataAccessException duplicate) {
            if ("23505".equals(duplicate.sqlState())) throw new Refusal("RUN_ALREADY_ACTIVE");
            throw duplicate;
        }
    }

    public String requestReadiness(String clusterId, String unitId, String actor, String vendor) {
        if (!mayStart(actor) && !allowed(actor,RoleToken.OPERATOR) && !allowed(actor, RoleToken.REPLAY_VIEWER)) throw new Refusal("WRONG_ROLE");
        requireReadinessAvailable(vendor);
        return submitReadiness(clusterId, unitId, actor, vendor);
    }
    public String requestScheduledReadiness(ReadinessTarget target) {
        return submitReadiness(target.clusterId(),target.unitId(),"system:failover-readiness-scheduler",target.vendor());
    }
    private String submitReadiness(String clusterId, String unitId, String actor, String vendor) {
        requireReadinessAvailable(vendor);
        windows.requireOpenFor(actor);
        Unit u = unit(clusterId, unitId, actor, vendor);
        if (sshTrusted(vendor)) for (DeviceSummaryRecord member : u.members()) requireTrusted(member);
        try {
            var decision = store.requestReadiness(u.members().get(0).clusterMemberRef().orElseThrow(),
                u.vsId(), actor, u.members().get(0).deviceId(), vendor);
            if (!"ADMITTED".equals(decision.code())) throw new Refusal(decision.code(), decision.dispatchRef());
            return decision.runId();
        } catch (org.springframework.dao.DuplicateKeyException duplicate) {
            throw new Refusal("RUN_ALREADY_ACTIVE");
        } catch (org.jooq.exception.DataAccessException duplicate) {
            if ("23505".equals(duplicate.sqlState())) throw new Refusal("RUN_ALREADY_ACTIVE");
            throw duplicate;
        }
    }
    /**
     * The chassis mode from the VS0 check 1 rows of the chassis unit's latest readiness: HA when both members report High
     * Availability, VSLS when both report Virtual System Load Sharing, otherwise (no readiness, one member, a split or
     * another mode) UNKNOWN. Never inferred from inventory or a label elsewhere.
     */
    public static String chassisMode(JooqCpFailoverRepository.ReadinessStatus readiness) {
        if (readiness==null || readiness.checks()==null) return "UNKNOWN";
        java.util.Map<String,String> modes=new java.util.HashMap<>();
        try {
            for (var check:new com.fasterxml.jackson.databind.ObjectMapper().readTree(readiness.checks()))
                if (check.path("checkNo").asInt()==1)
                    modes.merge(check.path("memberRef").asText(),check.path("derived").path("mode").asText(),
                        (a,b) -> a.equals(b) ? a : "UNKNOWN");
        } catch (java.io.IOException invalid) { return "UNKNOWN"; }
        if (modes.size()!=2) return "UNKNOWN";
        var distinct=new java.util.HashSet<>(modes.values());
        if (distinct.size()!=1) return "UNKNOWN";
        String mode=distinct.iterator().next();
        return "HA".equals(mode) || "VSLS".equals(mode) ? mode : "UNKNOWN";
    }
    /**
     * The plan of a chassis unit from readiness already read for its cluster (unit id -> latest readiness). The VS0 run
     * depends on the chassis unit's own readiness only; the sequence on the VS units' readiness only (record 2026-11-23).
     */
    public static ChassisPlan chassisPlan(Unit chassis,List<Unit> clusterUnits,
            Map<String,JooqCpFailoverRepository.ReadinessStatus> readiness) {
        var own=readiness.get(chassis.id());
        String mode=chassisMode(own);
        String action="HA".equals(mode) || "VSLS".equals(mode) ? ACTION_CHASSIS_FAILOVER : null;
        String start=own==null || !"READY".equals(own.outcome()) ? CHASSIS_READINESS_NOT_READY : null;
        String sequenceStart=clusterUnits.stream().filter(u -> u.vsId()!=null && u.clusterId().equals(chassis.clusterId()))
                .anyMatch(u -> readiness.get(u.id())==null || !"READY".equals(readiness.get(u.id()).outcome()))
            ? VIRTUAL_SYSTEM_NOT_READY : null;
        return new ChassisPlan(mode,action,action==null ? CHASSIS_MODE_UNKNOWN : null,start,sequenceStart);
    }
    private ChassisPlan chassisPlan(Unit chassis,String actor,String vendor) {
        List<Unit> all=units(chassis.clusterId(),actor,vendor);
        return chassisPlan(chassis,all,unitReadiness(actor,all));
    }
    /** "Fail over all virtual systems": every VS of the chassis in VSID order, each its own run (JooqCpFailoverRepository#requestSequence). */
    private String requestSequence(Unit chassis,Instant scheduledFor,String actor,String requestId,long revision,String nonce,
            boolean warningConfirmed,String policy) {
        if (scheduledFor!=null) throw new Refusal(SEQUENCE_NOT_SCHEDULABLE);
        String cluster=chassis.members().get(0).clusterMemberRef().orElseThrow();
        var steps=sequenceSteps(cluster,units(chassis.clusterId(),actor,"check_point").stream()
            .filter(u -> u.vsId()!=null).map(Unit::vsId).toList());
        var grant=com.securityexpert.nexus.ui2.platform.ManualAdmission.currentFor(actor);
        try {
            var decision=store.requestSequence(cluster,actor,chassis.members().get(0).deviceId(),
                chassis.members().stream().map(DeviceSummaryRecord::deviceId).collect(Collectors.toUnmodifiableSet()),
                requestId,revision,nonce,warningConfirmed,policy,steps,
                grant.map(com.securityexpert.nexus.ui2.platform.ManualAdmission.Grant::role).orElse(null),
                grant.map(com.securityexpert.nexus.ui2.platform.ManualAdmission.Grant::acknowledged).orElse(false));
            if (!"ADMITTED".equals(decision.code())) throw new Refusal(decision.code(),decision.dispatchRef());
            return decision.runId();
        } catch (org.springframework.dao.DuplicateKeyException duplicate) {
            throw new Refusal("RUN_ALREADY_ACTIVE");
        } catch (org.jooq.exception.DataAccessException duplicate) {
            if ("23505".equals(duplicate.sqlState())) throw new Refusal("RUN_ALREADY_ACTIVE");
            throw duplicate;
        }
    }
    /** The VS steps of a sequence: the VSIDs in text order (as the VS units are listed) with their opaque unit refs. */
    private static List<JooqCpFailoverRepository.SequenceStep> sequenceSteps(String cluster,List<String> vsIds) {
        return vsIds.stream().sorted().map(vs -> new JooqCpFailoverRepository.SequenceStep(vs,opaque(cluster+":"+vs))).toList();
    }
    /** The chassis unit's newest sequence, for the screens (reader-checked by the unit lookup that produced the unit). */
    public Optional<JooqCpFailoverRepository.Sequence> latestSequence(Unit chassis) {
        if (!chassis.vsxChassis()) return Optional.empty();
        return store.latestSequence(chassis.members().get(0).clusterMemberRef().orElseThrow());
    }
    /**
     * Advance every running "Fail over all virtual systems" sequence: the next VS run starts only after the previous one
     * ended SUCCEEDED, under the initiating administrator's recorded manual admission (role and business-hours
     * acknowledgement of the request, re-established for this start only); any refusal stops the sequence.
     */
    @org.springframework.scheduling.annotation.Scheduled(fixedDelay = 10_000, initialDelay = 30_000)
    public void advanceSequences() {
        if (!mutationSwitch.enabled()) return;
        for (var seq:store.runningSequences()) {
            List<DeviceSummaryRecord> members=devices.findMembersByClusterRef(seq.clusterRef()).stream()
                .sorted(Comparator.comparing(DeviceSummaryRecord::deviceId)).toList();
            String target=members.isEmpty() ? null : members.get(0).deviceId();
            var steps=sequenceSteps(seq.clusterRef(),seq.vsIds());
            java.util.function.Supplier<String> advance=() -> store.advanceSequence(seq.id(),steps,target);
            try {
                if (target!=null) members.forEach(this::requireTrusted);
                if (sequenceReadyForNextStep(seq)) refreshApprovalAuthority(seq.approvalId(),null);
                if (seq.admissionRole()==null) advance.get();
                else com.securityexpert.nexus.ui2.platform.ManualAdmission.under(new com.securityexpert.nexus.ui2.platform
                    .ManualAdmission.Grant(seq.initiatedBy(),seq.admissionRole(),seq.businessHoursAck()),advance);
            } catch (Refusal refused) {
                store.stopSequence(seq.id(),refused.code(),nextVs(seq));
            } catch (JobWindowPolicy.OutsideWindow outside) {
                store.stopSequence(seq.id(),JobWindowPolicy.CODE,nextVs(seq));
            } catch (com.securityexpert.nexus.ui2.platform.ManualAdmission.BusinessHoursConfirmRequired hours) {
                store.stopSequence(seq.id(),com.securityexpert.nexus.ui2.platform.ManualAdmission.CONFIRM_CODE,nextVs(seq));
            }
        }
    }
    private boolean sequenceReadyForNextStep(JooqCpFailoverRepository.Sequence seq) {
        if (seq.nextIndex()>=seq.vsIds().size()) return false;
        if (seq.currentRunId()==null) return true;
        var current=store.detail(seq.currentRunId()).map(JooqCpFailoverRepository.Detail::run);
        return current.isEmpty()
            || ("DONE".equals(current.get().state()) && "SUCCEEDED".equals(current.get().outcome()));
    }
    private static String nextVs(JooqCpFailoverRepository.Sequence seq) {
        return seq.nextIndex()<seq.vsIds().size() ? seq.vsIds().get(seq.nextIndex()) : null;
    }
    private String observedRole(DeviceSummaryRecord member,String vsId,String vendor) {
        return inventory.findLatestRun(member.deviceId()).stream().flatMap(r -> r.haFacts().stream())
            .filter(f -> (vsId==null ? "physical" : vsId).equals(f.context()))
            .filter(f -> FailoverVendor.of(vendor).filter(FailoverVendor::readinessAvailable)
                .orElse(FailoverVendor.CHECK_POINT).haFactSource().equals(f.source()))
            .map(f -> f.role().toUpperCase(java.util.Locale.ROOT)).findFirst().orElse("UNKNOWN");
    }
    private void requireTrusted(DeviceSummaryRecord member) {
        var endpoint=devices.findEndpointByDeviceId(member.deviceId())
            .orElseThrow(() -> new Refusal("ENDPOINT_MISSING"));
        String address=endpoint.addressRef();
        int colon=address.lastIndexOf(':');
        String host=colon<0?address:address.substring(0,colon);
        int port=22;
        if(colon>=0) try { port=Integer.parseInt(address.substring(colon+1)); }
            catch(NumberFormatException invalid) { throw new Refusal("ENDPOINT_INVALID"); }
        try {
            if(trust.findActiveAlgorithms(host,port).isEmpty()) throw new Refusal("TRUSTED_HOST_KEY_REQUIRED");
        } catch(Refusal refusal) { throw refusal; }
        catch(RuntimeException unavailable) { throw new Refusal("TRUST_NOT_EVALUABLE"); }
    }
    public List<JooqCpFailoverRepository.Run> runs(String clusterId,String unitId,String actor) {
        return runs(clusterId,unitId,actor,"check_point");
    }
    public List<JooqCpFailoverRepository.Run> runs(String clusterId,String unitId,String actor,String vendor) {
        if (readinessUnavailable(vendor)) return List.of();
        Unit u=unit(clusterId,unitId,actor,vendor);
        return isVendor(vendor,FailoverVendor.CHECK_POINT)
            ?store.runs(u.members().get(0).clusterMemberRef().orElseThrow(),u.vsId())
            :store.runs(u.members().get(0).clusterMemberRef().orElseThrow(),u.vsId(),vendor);
    }
    public Optional<JooqCpFailoverRepository.Detail> detail(String runId,String actor) {
        requireReader(actor);
        return store.detail(runId);
    }
    public Optional<String> memberName(String memberId) {
        return devices.findSummary(memberId).flatMap(DeviceSummaryRecord::observedHostname);
    }

    /** One open incident (or estate-wide unresolved send) with the opaque unit ids the screens already use. */
    public record IncidentView(JooqCpFailoverRepository.Incident incident, String clusterId, String unitId) {}
    public static final int RELEASE_REASON_MAX = 500;

    /**
     * Every reader sees open incidents and the role note; only {@link #mayReleaseIncident} may act on them
     * (PO decision 2026-10-20 item 1).
     */
    public List<IncidentView> incidents(String actor) {
        requireReader(actor);
        return store.openIncidents().stream().map(i -> new IncidentView(i, opaque(i.clusterRef()),
            i.vsId()==null ? opaque(i.clusterRef()) : opaque(i.clusterRef()+":"+i.vsId()))).toList();
    }
    /** security_admin only (including the root administrator); never operation_admin, operator or aiview. */
    public boolean mayReleaseIncident(String actor) {
        return !replayViewer(actor) && allowed(actor, RoleToken.SECURITY_ADMIN);
    }
    /**
     * Release one run's incident and its unresolved sends. The actor is the server-side session, never a
     * request field; the reason is mandatory and recorded on the incident and in the audit log.
     */
    public String releaseIncident(String runId, String reason, String actor) {
        if (!mayReleaseIncident(actor)) throw new Refusal("WRONG_ROLE");
        String text=reason==null ? "" : reason.strip();
        if (text.isEmpty() || text.length()>RELEASE_REASON_MAX) throw new Refusal("RELEASE_REASON_REQUIRED");
        if (runId==null || runId.isBlank()) throw new Refusal(JooqCpFailoverRepository.INCIDENT_NOT_FOUND);
        String code=store.releaseIncident(runId,actor,text);
        if (!JooqCpFailoverRepository.INCIDENT_RELEASED.equals(code)) throw new Refusal(code);
        return code;
    }

    // ---- Resume the return step (docs/design/CP_FAILOVER_MEMBER_RECOVERY_CONTRACT.md, RATIFIED 2026-10-20) ----

    /** security_admin or operation_admin (root administrator included), never a replay viewer (contract §5.1). */
    public boolean mayResume(String actor) { return mayApprove(actor); }
    /** The manual-admission role the resume's job is recorded under (V168 window_bypass_role). */
    private String resumeRole(String actor) {
        if (replayViewer(actor)) throw new Refusal("WRONG_ROLE");
        if (allowed(actor,RoleToken.SECURITY_ADMIN)) return com.securityexpert.nexus.ui2.platform.ManualAdmission.SECURITY_ADMIN;
        if (allowed(actor,RoleToken.OPERATION_ADMIN)) return com.securityexpert.nexus.ui2.platform.ManualAdmission.OPERATION_ADMIN;
        throw new Refusal("WRONG_ROLE");
    }
    /**
     * Contract §6.1: the server's §2.1 verdict for a stopped run (rows 2–10, and row 9's trusted host key on both
     * members, as the request path checks it); null when a resume may be requested.
     */
    public String resumeEligibility(String runId, String actor) {
        requireReader(actor);
        if (!mutationSwitch.enabled()) return FailoverMutationSwitch.DISABLED;
        String refusal=store.resumeEligibility(runId);
        if (refusal!=null) return refusal;
        try { requireResumeMembersTrusted(runId); }
        catch (Refusal refused) { return refused.code(); }
        return null;
    }
    /**
     * Row 9 / AGENTS.md "Production SSH requires trusted host keys": both members of the run's unit. Checked before a
     * request and before a second approval, so the single-use resume is never admitted toward an untrusted key.
     */
    private void requireResumeMembersTrusted(String runId) {
        var run=store.detail(runId).map(JooqCpFailoverRepository.Detail::run).orElseThrow(() -> new Refusal("RESUME_RUN_NOT_ELIGIBLE"));
        for (DeviceSummaryRecord member:devices.findMembersByClusterRef(run.clusterRef())) requireTrusted(member);
    }
    public Optional<String> resumeFormerActive(String runId, String actor) {
        requireReader(actor);
        return store.resumeFormerActive(runId);
    }
    public Optional<JooqCpFailoverRepository.Resume> resumeOf(String runId, String actor) {
        requireReader(actor);
        return store.resumeForRun(runId);
    }
    /** Whether the business-hours acknowledgement is needed now (PO decision 2026-10-20; shown 08:00–20:00 only). */
    public boolean insideBusinessHours() { return windows.insideBusinessHours(); }
    public String businessHoursLabel() { return windows.businessHours().label(); }

    /**
     * Contract §2.1 / §5: request the resume of a stopped run's return step. The actor is the session; the reason is
     * mandatory; inside business hours the request carries its own acknowledgement. A security_admin's request is
     * admitted at once; an operation_admin's waits for a second, distinct administrator ({@code PENDING_APPROVAL}).
     */
    public JooqCpFailoverRepository.Decision resumeReturn(String runId, String expectedIncidentId, String reason,
            boolean businessHoursAck, String actor) {
        if (mutationSwitch.enabled() && reason!=null && !reason.strip().isEmpty()
                && reason.strip().length()<=JooqCpFailoverRepository.RESUME_REASON_MAX
                && runId!=null && !runId.isBlank() && expectedIncidentId!=null && !expectedIncidentId.isBlank())
            refreshCallerBeforeStart(null,null,FailoverActorAuthority.INITIATOR,actor);
        String role=resumeRole(actor);
        String policy=com.securityexpert.nexus.ui2.platform.ManualAdmission.SECURITY_ADMIN.equals(role)
            ? JooqCpFailoverRepository.ADMIN_SINGLE : JooqCpFailoverRepository.TWO_PERSON;
        if (!mutationSwitch.enabled()) throw new Refusal(FailoverMutationSwitch.DISABLED);
        String text=reason==null ? "" : reason.strip();
        if (text.isEmpty() || text.length()>JooqCpFailoverRepository.RESUME_REASON_MAX) throw new Refusal("REASON_REQUIRED");
        if (runId==null || runId.isBlank()) throw new Refusal("RESUME_RUN_NOT_ELIGIBLE");
        if (expectedIncidentId==null || expectedIncidentId.isBlank()) throw new Refusal("INCIDENT_MISMATCH");
        String refusal=store.resumeEligibility(runId);
        if (refusal!=null) throw new Refusal(refusal);
        if (!expectedIncidentId.equals(runId)) throw new Refusal("INCIDENT_MISMATCH");
        // The single-use resume is not spent on a member whose host key is not trusted (the worker refuses it anyway).
        requireResumeMembersTrusted(runId);
        var decision=store.requestResume(runId,actor,role,policy,text,expectedIncidentId,businessHoursAck,adminGrant(actor));
        if (!JooqCpFailoverRepository.RESUME_ADMITTED.equals(decision.code())
                && !JooqCpFailoverRepository.RESUME_PENDING.equals(decision.code())) throw new Refusal(decision.code());
        return decision;
    }

    /** Contract §5.1: the second administrator's approval; never the initiator (SELF_APPROVAL). */
    public JooqCpFailoverRepository.Decision approveResume(String runId, String resumeId, boolean businessHoursAck,
            String actor) {
        if (mutationSwitch.enabled() && runId!=null && resumeId!=null && !resumeId.isBlank())
            refreshCallerBeforeStart(FailoverActorAuthority.KIND_RESUME,resumeId,FailoverActorAuthority.APPROVER,actor);
        String role=resumeRole(actor);
        if (!mutationSwitch.enabled()) throw new Refusal(FailoverMutationSwitch.DISABLED);
        if (runId==null || resumeId==null || resumeId.isBlank()) throw new Refusal("RESUME_NOT_FOUND");
        // A key revoked while the request waited: refused before the approval admits the single-use job.
        requireResumeMembersTrusted(runId);
        if (rbac.hasDirectoryRevalidator()) {
            store.resumeForRun(runId)
                .filter(r -> resumeId.equals(r.id()) && r.initiatedBy()!=null && !r.initiatedBy().equals(actor))
                .ifPresent(r -> refreshPartyGrant(FailoverActorAuthority.KIND_RESUME,resumeId,
                    FailoverActorAuthority.INITIATOR,r.initiatedBy()));
        }
        var decision=store.approveResume(runId,resumeId,actor,role,businessHoursAck,adminGrant(actor));
        if (!JooqCpFailoverRepository.RESUME_ADMITTED.equals(decision.code())) throw new Refusal(decision.code());
        return decision;
    }

    @org.springframework.scheduling.annotation.Scheduled(cron = JobWindowPolicy.CRON, zone = JobWindowPolicy.ZONE)
    public void startDue() {
        if (!mutationSwitch.enabled()) return;
        for (var run: store.due()) {
            if (!windows.isOpen()) break;
            List<DeviceSummaryRecord> members=devices.findMembersByClusterRef(run.clusterRef());
            String vendor=run.vendor();
            String passive=FailoverVendor.of(vendor).map(FailoverVendor::standbyRoleWord).orElse("STANDBY");
            if (members.size()!=2 || members.stream().anyMatch(m -> !vendor.equals(m.vendorHint()))
                    || !("ACTIVE".equals(observedRole(members.get(0),run.vsId(),vendor))
                    && passive.equals(observedRole(members.get(1),run.vsId(),vendor))
                    || passive.equals(observedRole(members.get(0),run.vsId(),vendor))
                    && "ACTIVE".equals(observedRole(members.get(1),run.vsId(),vendor)))) {
                store.stopPlanned(run.id(),"CLUSTER_STATE_NOT_READY");
                continue;
            }
            try {
                if (sshTrusted(vendor)) members.forEach(this::requireTrusted);
                refreshApprovalAuthority(run.approvalId(),null);
            } catch (Refusal refused) {
                store.stopPlanned(run.id(),refused.code());
                continue;
            }
            store.startDue(run.id(),members.get(0).deviceId());
        }
    }
}
