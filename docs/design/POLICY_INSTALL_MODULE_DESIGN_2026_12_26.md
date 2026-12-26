# Policy install module and automation: design

**Status:** `DRAFT`. Backlog `policy_install_p2_p4`, P2. It authorizes no install, push or verify command. The Product Owner on
2026-12-26: "Firewall Policy install modülü daha yazılmadı. Ama günün sonunda yazılacak. ... Policy install modülü & otomasyon ve
bu operasyondan yönlenerek install yapma".

Builds on `OPERATIONS_POLICY_INSTALL_CONTRACT_DRAFT_2026_11_17.md` (phases P2-P4, command candidates and vendor questions; not
repeated here), the frozen P1 status contract of 2026-11-18, which is live, and the partial 2026-12-02 consultations.

## 1. What it adds

One place to bring a committed policy onto the firewalls, by hand, from another job, or at a set time. P1 already shows for each
policy and firewall whether it is installed, out of date or unknown; this module acts on those rows.

## 2. Install job

1. **Target:** one policy and its firewalls. Firewalls that share a cluster go together. Default: only those shown as out of date.
2. **What will go out:** every change committed since the last install, by whom and when, not only ours. Changes of others are
   marked. This list is the heart of the approval, because an install carries everybody's published work.
3. **Check:** the vendor's validate or verify run, cluster state, no other install running, a backup of the present policy.
4. **Approve:** digest over policy, firewalls, revision and settings. If somebody publishes in between, the approval is void.
5. **Run:** one small group first, a pause to look, then the rest. Progress per firewall in the same live window as rule changes.
6. **Proof:** read from the firewall itself, not from the manager's word: policy name and install time after our start.
7. **If a firewall fails:** stop before the next group; show its message; never repeat an unclear install.

## 3. From a rule change job

- A finished job shows "Not yet on the firewalls" and a button **Install this policy**. It opens the install job with policy,
  firewalls and the job's own changes filled in. The rule change job never installs by itself.
- When the install is proven, the 7 days of the delete follow-up start and the rule change job says so.
- Several rule change jobs of one policy can share one install.
- Until this module exists the person installs in the vendor's console, and the P1 status gives the same proof.

## 4. Automation, in this order

| Step | What | Condition |
|---|---|---|
| A | Mail when committed changes wait longer than a set time | only P1 data, possible before any write |
| B | Planned install: approved now, runs at a set time | the digest must still match at the start, otherwise it does not run and says why |
| C | Repeating window for named policies | only changes that came from approved Overwatch jobs; any foreign change turns it into a question |

## 5. Shared with rule changes

The program `ui2-change`, ledger, stop switches, live window, account choice, pinned certificate and the rule "never repeat an
unclear write" are the same parts. This module starts after rule changes have run in the real environment.

## 6. Decide before a contract

1. One or two persons for an install (class 4, it changes traffic).
2. First vendor and first policy.
3. Whether changes of others stop the install or only need a tick.
4. Way back: install of the earlier revision on Check Point and Panorama is `UNKNOWN` in the 2026-11-17 draft; needs a test.
5. Hours in which an install may run.
