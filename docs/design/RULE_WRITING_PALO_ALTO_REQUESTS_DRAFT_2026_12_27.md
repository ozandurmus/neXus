# Writing rules from a narrowing on Panorama: the request list

## Status

`DRAFT -- DO NOT FREEZE`

It approves no request and adds no gate row, schema, build or write. It changes no frozen document.
`RULE_CHANGE_JOBS_CONTRACT_2026_12_26.md` (FROZEN, "the contract") stays the only authority for rule change jobs. This is the
Panorama counterpart of sections 3 and 4 of `RULE_CHANGE_JOBS_CONTRACT_V2_DRAFT_2026_12_27.md` ("the Check Point draft").

## 0. Product Owner decisions of 2026-12-27 (quoted unchanged)

- a. "Yazma, artık izinli. Kurallar ve modüllerin sınırları dahilinde yazma işi gerçekleştirilebilir. Kural daraltma, taleple
  yazma, disable enable delete komut gonderimleri obje yaratma kural merge etme konsolidasyon Shadow düzeltmeleri hepsi ok. Her
  bir modül özelinde ihtiyaca gore kullanılır."
- b. "Abi sadece checkpoint değil. Tüm vendorlar için test edilip realize edilen komutlar ve sınırlarla izinli. Bugün CP ve pan
  pncelikli kalanlar ihtiyaç olursa sonradan yapılacak."
- c. Request lines W1-W10 of the Check Point draft, and C1, C2, C5, C7 for this new use: approved ("Evet, hepsi").
- d. A refused or warned creation: everything is discarded ("Hepsini geri al").
- e. The rehearsal that discards before publish comes first ("Evet, önce prova"), then three test rules.
- f. At most 200 new rules a day per manager, changeable in the settings.
- g. Install and push stay prohibited.

Decision c names Check Point lines only. No Panorama line below is approved by it.

## 1. Scope

As in section 2 of the Check Point draft, with these Panorama terms:

- One order, one narrowed rule, in the pre or post security rulebase of one device group. Basis narrowing only.
- New address (`ip-netmask`, `ip-range`) and tcp or udp service objects **in that device group only**, never in Shared.
  Existing objects of Shared, a parent or the group are reused and never changed.
- New allow rules directly above the narrowed rule, the request number in `description`, the label at the end of the narrowed
  rule's description, one partial commit, take back.
- A new rule is the narrowed rule's own stored XML with three lists replaced (`source`, `destination`, `service`), a new name
  and a new description. Zones, user, application, category, profile, log setting, tags, group tag and target are copied.
- Refused: a disabled or non-allow rule; a negated source or destination; a schedule; a cell that holds a dynamic address
  group, external list, region or anything whose value cannot be read; narrowing `service` of a rule whose service is
  `application-default` (explicit ports could allow an application outside its default ports); shared, NAT and default
  rules; groups; `commit-all` (push); `edit`, `rename`, `multi-config`, full commit, forced commit.
- The containment planner (`EditCompiler`) refuses every vendor but Check Point today (`VENDOR_NOT_YET`). The Panorama side of
  the planner and of the live proof is work to build, not part of this list.

## 2. How to read the tables

Common to every line: HTTPS POST to `/api/`, key in the header `X-PAN-KEY`, from `ui2-change` only, on the pinned manager
certificate; no redirect; no automatic repeat (sign-in "too many logins" excepted); sign-in 60 s, read 120 s, change 60 s; a
changing request is written to the ledger before it leaves and is never sent twice; no secret in the body except the
sign-in; no raw reply kept. Reads are `CLASS_0_READ`, the rest `CLASS_3_CONFIGURATION_WRITE`.

```
<DGS>    = /config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='<DG>']
<SCOPE>  = /config/shared   or   <DGS>
<RULES>  = <DGS>/<pre|post>-rulebase/security/rules
```

`<DG>` and every name come from the manager's answer or the approved record, written as `PanXml.xpathLiteral` does (a value
with both quote characters is not sent).

Certainty words:

- **documented** -- an official Palo Alto page states it (link key in section 7).
- **in product** -- the request is built by the code in `ui2/worker-change/.../rulechange/pan` (P1-P9) or the policy collector,
  and tested against the simulated Panorama. That proves our handling, **not** Panorama's behaviour.
- **seen live** -- recorded from a real Panorama. Only one rule change answer is recorded: a rule section that does not exist
  answers `action=show` with `status="error"` "No such node" and `action=get` with `status="success" code="7"`.
- **UNKNOWN** -- not settled; the test (section 6) settles it.

## 3. Reads

| Line | Purpose | Exact request | How often | What it can break | How the result is proven | Certainty; test |
|---|---|---|---|---|---|---|
| P1 | Sign in. | `type=keygen`, `user`, `password` | once per phase (write; proof) | a locked account after wrong passwords | a key is returned | in product |
| P2 | Own and foreign pending changes, locks, commit job. | `type=op`, `cmd` = `<show><system><info/></system></show>`, `<check><pending-changes/></check>`, `<show><config><list><change-summary/></list></config></show>`, `<show><config-locks/></show>`, `<show><commit-locks/></show>`, `<show><jobs><id>N</id></jobs></show>` | before the first write, after the lock, before commit, after take back; the job every 5 s | nothing | parsed strictly; an unknown shape is never "nothing there" | in product; the lock and change-summary shapes are UNKNOWN on a real Panorama; T1 |
| P3 | Read the narrowed rule, the order of the rulebase, the new rules. | `type=config`, `action=get` (candidate) or `action=show` (running), `xpath=<RULES>` for both `pre` and `post` | at least: before the first write (both views), before commit (candidate), after commit (running), after take back (both) | nothing | whole rulebase, compared rule by rule without the change marks `admin`, `dirtyId`, `time` | in product; empty section seen live [API] |
| Q1 | Parents and children of the device group. | `type=op`, `cmd=<show><dg-hierarchy></dg-hierarchy></show>` | once at the check, once before commit | nothing | the group is in the tree; a change since the plan stops the job | in product (policy collection, approved 2026-10-02); new use. Not on the API pages read |
| Q2 | Address objects: reuse, free name, value of the old rule's cells. | `type=config`, `action=get` and `action=show`, `xpath=<SCOPE>/address` | per scope (Shared, each parent, the group, each child group): before the first write; the group again before commit and after take back | nothing; a large Shared answer can exceed 64 MiB and stops the job | names compared exactly (case-sensitive [ADDR]), values by us | xpath UNKNOWN on the pages read; the collector reads these elements inside the whole scope; T2 |
| Q3 | Address groups, to resolve the old rule's cells. | the same with `<SCOPE>/address-group` | as Q2 | nothing | every member resolved, else "cannot be proven" | as Q2; T2 |
| Q4 | Service objects. | the same with `<SCOPE>/service` | as Q2 | nothing | protocol, port, source port compared | as Q2; T2 |
| Q5 | Service groups. | the same with `<SCOPE>/service-group` | as Q2 | nothing | as Q3 | as Q2; T2 |

**Name resolution without the precedence setting.** By default the lower group's object wins; a setting reverses this [PREC],
and no approved read carries the setting. So no new read is asked for. Instead: a name is used (reused or created) only if
every scope of the group's line (Shared, parents, the group, **child groups**, whose firewalls inherit the rule) either does
not hold it or holds it with the wanted value. A new name must be free in all of them. A reused object must be equal in
`get` and `show`: an object that is only in another account's candidate would not be in our partial commit. A local object of
the same name on a firewall fails the later push [PREC]; the job cannot see it.

## 4. Writes

| Line | Purpose | Exact xpath and element | How often | What it can break | How the result is proven | Certainty; test |
|---|---|---|---|---|---|---|
| P4 | Lock the device group against other writers, and remove our lock. | `type=op`, `vsys=<DG>`, `cmd=<request><config-lock><add><comment>JOB</comment></add></config-lock></request>` / `<request><config-lock><remove/></config-lock></request>` | add once, remove once | a lock left behind blocks the group until a person removes it | P2 config-locks lists or no longer lists ours | in product. A config lock blocks others from changing the candidate, a commit lock blocks commits [LOCK]; a support article says no commit or push is possible under a config lock [KBLOCK] and that the lock goes by itself when its owner commits, so P2 is read before the remove. Release at logout not stated; child groups and Shared UNKNOWN; T3 |
| A1 | Create a host or network address. | `type=config`, `action=set`, `xpath=<DGS>/address/entry[@name='N']`, `element=<ip-netmask>192.0.2.10/32</ip-netmask>` | once per new object | `set` on an existing name changes that object; a wrong mask opens more than planned | Q2 candidate: the entry holds exactly the sent element | `set` adds or creates [API]; what `set` does to an existing node is not stated; element `ip-netmask` appears in a vendor example [API]; the device group xpath UNKNOWN; T2, T4 |
| A2 | Create an address range. | the same with `element=<ip-range>192.0.2.10-192.0.2.20</ip-range>` | once per new range | a wrong end opens more | the same | as A1; T4 |
| A3 | Create a tcp or udp service. | `xpath=<DGS>/service/entry[@name='N']`, `element=<protocol><tcp><port>443</port></tcp></protocol>` (`udp` alike; a range `8000-8010`) | once per new service | a default we do not send (timeout override, source port) behaves other than expected | Q4 candidate: port equals, no source port, no unknown child | name and port rule [SVC]; XML UNKNOWN from the API pages; T4 |
| A4 | Create one new rule. | `type=config`, `action=set`, `xpath=<RULES>/entry[@name='NEW']`, `element=` the narrowed rule's stored content with `source`, `destination`, `service` as `<member>` lists, `description` = request number, no `uuid` | once per new rule | **opens traffic** if a cell or place is wrong; `set` on an existing name merges into that rule | P3 candidate: the new entry equals what was sent, has its own UUID, every other rule unchanged | `set` creates [API], example on the product's P8; new content UNKNOWN; T5 |
| A5 | Put it directly above the narrowed rule. | `type=config`, `action=move`, `xpath=<RULES>/entry[@name='NEW']`, `where=before`, `dst=OLD` | once per new rule, right after its A4, in listed order (this gives the listed order above `OLD`) | until the move the rule stands wherever `set` put it; a wrong place lets it take other traffic | P3 candidate: the new rules stand in order directly above `OLD`; all others keep their order | `move` with `where`, `dst` [API]; same form as P8, in product. The product sends the neighbour's **name** as `dst`; the page writes a placeholder that reads as an xpath, so the form is UNKNOWN on a real Panorama. Where `set` puts a new rule is not stated; T5 |
| A6 | Write the label into the narrowed rule's description. | `type=config`, `action=set`, `xpath=<RULES>/entry[@name='OLD']`, `element=<description>OLD TEXT LABEL</description>` | once per job | the old text cut or lost; the rule's modified date moves | P3 candidate: only the description differs, and equals what was sent | P5 form, in product; `set` replacing a text leaf UNKNOWN on a real Panorama; limit 1024 [RULE]; a text that does not fit is not written and is named; T6 |
| P9 | Partial commit of our account's changes in this group. | `type=commit`, `action=partial`, `cmd=<commit><partial><admin><member>ACCOUNT</member></admin><device-group><member>DG</member></device-group></partial></commit>` | once per job | other changes of the same account travel with it; a new object left out fails validation | P2 job: only `FIN` and `OK`; then P3 and Q2, Q4 on `show` | `partial` by `admin` [COMMIT]; the `device-group` element is not on the commit page (the revert example has it [OP]); whether the new objects travel UNKNOWN; in product; T9. "No changes to commit" is success code 19 without a job [COMMIT]; the client reads that as unclear |

Codes 19 and 20 mean completed, 7 not present, 10 still referred to [ERR]. `set` answering with a success code other than none, 19 or 20 proves nothing (the client treats it as unclear and settles it
by a read). Name limits: address and service 63 characters; letters, numbers, space, hyphen, underscore [ADDR][SVC]. The
default formats put periods into `H_192.0.2.10`; the pages do not list the period (T4; if refused, hyphens). Rule names are
63 characters and unique in the group, its parents and children [RULE]; the job checks its own group (P3) and leaves the rest
to the commit, whose refusal takes everything back.

**Daily limit (decision f).** Counted by the product from its ledger per manager and day before the job is approved and again
before the first write. It needs no request.

## 5. Take back, rehearsal and the run

### 5.1 How our own changes are taken back

A session that ends does **not** remove candidate changes. So the job removes exactly what it created, by name, in this order.
Before every delete the entry is read and must equal what the job wrote; if it differs it is left and named.

| Line | Removes | Exact request | Proof | Certainty; test |
|---|---|---|---|---|
| P6 | the label | `action=set`, `<RULES>/entry[@name='OLD']`, `element=<description>old text</description>`; a rule that had none: `action=delete` on `.../description` | P3: `OLD` equals the stored copy | in product; T7 |
| P7 | each new rule | `action=delete`, `xpath=<RULES>/entry[@name='NEW']` | P3: absent, order as before | delete [API]; in product; T7 |
| A7 | each new object (rules first) | `action=delete`, `xpath=<DGS>/address/entry[@name='N']` or `<DGS>/service/entry[@name='N']` | Q2 / Q4: absent, container as before | delete [API]; a referenced object is refused with code 10 [ERR], so the order rules then objects matters; T7 |

The take back is **proven** when: both rulebases and both object containers of the group in the candidate equal what was read
before the first write; candidate equals running for them; and P2 change-summary no longer names our account. Whether an
add followed by a delete still leaves the account in the change summary is **UNKNOWN** (T8). If it does, the job says so,
ends `UNCLEAR` unless line V1 is approved.

**V1 (optional), revert our account's changes in this device group.** `type=op`, `cmd=<revert><config><partial><admin>
<member>ACCOUNT</member></admin><device-group><member>DG</member></device-group><no-template/><no-template-stack/>
<no-log-collector-group/><no-log-collector/><device-and-network>excluded</device-and-network></partial></config></revert>`
[OP] (written on one line). Write; at most once per job, only after P6, P7, A7 and only if our account is still listed. What
it can break: it drops **every** uncommitted change of that account in the group, so it needs an account that only the job
uses, or the stop at step 1 (no own pending change) plus the lock. Proof: the same as above. Certainty: documented form; the
minimum version is not stated; what it does with a change another account made on top of ours is UNKNOWN (partial revert
filters by administrator and location [REVERT]); T8.

A lost answer during take back is settled by a read. Anything unread or different is `UNCLEAR`, and the lock stays.

### 5.2 The rehearsal (decision e): no commit

1. P1. P2: no pending change of our account or in the group, no commit or config lock.
2. P4 add. P2: ours is listed.
3. Q1, Q2-Q5, P3 (both views). Plan and containment proof on the live values. Stored copy.
4. A1-A3 objects, then per rule A4 and A5, then A6.
5. Proof reads on the candidate (P3, Q2, Q4).
6. Take back (5.1): P6, P7, A7. Proof as in 5.1. P4 remove. **P9 is never sent**; the rehearsal is a job kind whose line list
   does not contain P9.

It puts nothing into the running configuration **if no one else commits meanwhile**. Another administrator's full commit
between step 4 and step 6 could carry our uncommitted rules into Panorama's running configuration (not onto a firewall:
that needs a push). The support article says a config lock stops it [KBLOCK]; the admin guide gives commit blocking to the
commit lock [LOCK]; so it is UNKNOWN until tried (T3). The first rehearsal therefore uses test addresses
only (`192.0.2.0/24` to `198.51.100.0/24`) and a time agreed with the other administrators.

### 5.3 The real run and its stops

Steps 1-5 as above; then, before commit, P2 again and Q1-Q5 for the group; P9; P2 job every 5 s; a new P1 and P3, Q2, Q4 on
`show` prove rules, order, label and objects; P4 remove. Result: "committed, not pushed".

| Stop | When | What happens |
|---|---|---|
| Own or foreign pending change, lock | step 1, 2 | nothing written |
| Plan no longer true, value unprovable, name taken | step 3 | nothing written; lock removed |
| Refused or warned creation, any refused write (decision d) | step 4 | everything taken back (5.1) |
| Lost answer to a write | step 4 | one read; wanted state: go on; otherwise take back what is proven ours; unsettled: `UNCLEAR` |
| Proof difference | step 5 | everything taken back |
| Commit refused or job `FAIL` | commit | everything taken back (decision d). The frozen contract 6.1 step 8 lets a person decide for disable and delete; this would differ and must be written into the new contract version |
| Commit answer lost, no job number, no end | commit | `UNCLEAR`; never committed again, nothing deleted, lock stays; a person looks |
| Commit `OK` with warnings | after commit | committed already; the warnings are shown; take back is a new approved job |
| Switch off, certificate changed, process died | any | nothing more is sent; candidate changes and lock stay; a person decides (contract 6.3) |

A take back **after** a commit is a new approved job: P6, P7, then P9 and the same proofs. Objects stay and are listed, as in
the Check Point draft.

Without V2 a commit is the only point where Panorama validates the whole, so "warned creation" (decision d) means an
unexpected answer to A1-A6.

**V2 (optional), validate before the end.** `type=op`, `cmd=<validate><partial><device-and-network>excluded
</device-and-network></partial></validate>` [OP] (one line), then the job read of P2. Once per job after the proof reads, in the
rehearsal too. It changes nothing. A warning or failure takes everything back. UNKNOWN: whether it can be limited to our
account or group, so that another account's error could fail it; the shape of its answer; T10. The only other validation
page read is `commit-all` with `validate-only`, which belongs to push and is not asked.

## 6. Tests that settle each UNKNOWN

Order for each: (a) look the request up in the API browser or with `debug cli on` on the real Panorama [EXPLORE]; (b) see it in
the rehearsal. A result that differs stops and returns here.

| Test | Question | Passes when |
|---|---|---|
| T1 | Shapes of pending-changes, change-summary, config-locks, commit-locks | the client reads them with one pending change and one lock made by hand |
| T2 | Object xpaths; the empty answers of `get` (code 7) and `show` ("No such node") on object containers | hand-made objects are found with the values the GUI shows |
| T3 | What the config lock stops: another account's edit, commit, a child group, Shared | tried by hand with a second account |
| T4 | A1-A3 element forms, the period in a name, defaults of a new service | accepted, and equal to an object made by hand |
| T5 | Where `set` puts a new rule; `move before`; which fields Panorama adds by itself; "require description/tag/audit comment" setting [REQ] | rules read back equal and in order; added fields recorded |
| T6 | Does `set` replace the description or refuse; longest accepted text | read back equals the sent text |
| T7 | Deletes and label restore; deleting a referenced object | candidate equals the copy; the refusal is clear |
| T8 | Change summary after add and delete; if not empty, what V1 removes | our account is gone from it, nobody else's change moved |
| T10 | What V2 covers and returns on Panorama | our deliberate error is reported; the job result is readable |
| T9 | Partial commit with `device-group`; new objects travel with it; publish time (first three test rules, not the rehearsal) | job `FIN`/`OK`, running equals the candidate proof, nobody else's change committed |

After the rehearsal: three test rules (decision e), with T9. Larger sizes are asked again.

## 7. Sources

Official pages, read 2026-12-27.

| Key | Link |
|---|---|
| API | https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-request-types-and-actions/configuration-api |
| COMMIT | https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-request-types-and-actions/commit |
| EXPLORE | https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-panorama-api/get-started-with-the-pan-os-xml-api/explore-the-api/use-the-cli-to-find-xml-api-syntax |
| PREC | https://docs.paloaltonetworks.com/panorama/administration/manage-firewalls/manage-device-groups/manage-precedence-of-inherited-objects |
| ADDR | https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-web-interface-help/objects/objects-addresses |
| SVC | https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-web-interface-help/objects/objects-services |
| RULE | https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/policy/security-policy/components-of-a-security-policy-rule |
| REQ | https://docs.paloaltonetworks.com/network-security/security-policy/administration/security-rules/enforce-policy-rule-description-tag-and-audit-comment |
| ERR | https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-panorama-api/get-started-with-the-pan-os-xml-api/pan-os-xml-api-error-codes |
| OP | https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-request-types-and-actions/run-operational-mode-commands-api |
| LOCK | https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/firewall-administration/use-the-web-interface/manage-locks-for-restricting-configuration-changes |
| KBLOCK | https://knowledgebase.paloaltonetworks.com/KCSArticleDetail?id=kA10g000000CltACAS |
| REVERT | https://docs.paloaltonetworks.com/panorama/administration/administer-panorama/manage-panorama-and-firewall-configuration-backups/revert-panorama-configuration-changes |

## 8. Lines the Product Owner has to approve

1. Reads already approved for disable and delete, for this new use: **P1, P2, P3**.
2. New reads: **Q1** (parents and children of the group), **Q2-Q5** (address, address group, service, service group objects).
3. Writes already approved for disable and delete, for this new use: **P4** (lock), **P6** (old description back), **P7**
   (delete a rule this job created), **P9** (partial commit).
4. New writes: **A1** (host or network), **A2** (range), **A3** (service), **A4** (new rule), **A5** (move above), **A6** (label),
   **A7** (delete an object this job created).
   Optional, say yes or no to each: **V1** (revert our account's changes in the group), **V2** (partial validate).
5. A new `AGENTS.md` sentence, because the 2026-12-26 amendment covers disable and delete only: "On Panorama, creating
   address and tcp or udp service objects in one device group, adding security rules directly above a narrowed rule, writing a
   label into its description, committing this partially and taking it back may run only as a rule change job under the
   frozen version 2 of the rule change job contract; push stays prohibited."
6. The first test: the rehearsal of 5.2 on a test rule, with the risk named there (another administrator's commit in that
   minute could include the test rules in Panorama).
