# PO decision record -- 2026-12-27: policy editing engine

## Status

RATIFIED -- PRODUCT OWNER DECISION, 2026-12-27 (chat and three polls). Section 1 holds his answers, section 2 what may be built now.
Sections 1-3 approve no command and no write to a manager; the amendment "rule writing" at the end of this record does, within its
limits. The design drafts named below are not authority.

## 1. Decided by the Product Owner

1. **One engine** inside Policy that writes, extends, changes, disables and deletes rules, not one engine to delete and one to add. It
   reads no free text and holds no artificial intelligence. It runs in the separate change program. Its first caller is the narrowing
   result; the request screen follows later.
2. **Comments.** A new rule carries the request number. On an existing rule the engine keeps the old text, adds one space and then the
   number. For a narrowing he types the number on the screen. The narrowed rule gets a label at the end of its comment.
3. **Object names** as in the scripts used so far: `H_<address>`, `N_<network>s<mask>`, `TCP<port>`.
4. **End date.** 14 days before the end and on the day a mail goes out; a prepared disable waits for his approval.
5. **Add or new.** Normally the request is added to the similar existing rule. When that would open more than the request, a new rule is
   written: "Tabiki yeni kural yazılır, kural yazmanın amacı minimum yetki prensibini korumak". Two lists of labels, selectable in the
   settings: rules that are passed over and get a new rule instead; rules that do not count as existing access.
6. **Place** of a rule without a related rule: above the lowest blocking rule. A blocking rule further up: stop and ask him.
7. **Requests.** On every firewall of the path, per source, destination and port: where access exists nothing is written, where it is
   missing it is written. Approvals are given in the request system. Which system, and how its approval is proven, is open.
8. **No installation** by this engine. Commit to Panorama or publish on Check Point is its end.
9. **Both proposals** of a narrowing may be written, the exact and the practical one, and a narrowing must offer several levels
   ("daraltma önerilerini bir kaç seviyede yapabilmeli").
10. **First part: yes.** Check Point first.

## 2. What may be built now

- On the narrowing result a button `Write these rules…` and a page that shows every rule, object, name, comment and place exactly as it
  would be written. The write button of that page stays off. Nothing is sent to a manager and nothing is stored.
- The parts behind it: the closed order form, the name and comment formats, the proof that no new rule is wider than the old one, and
  the plan made from the stored policy.
- More levels of a narrowing beside the two that exist. The two existing proposals keep their name, content and place; the one shown
  first stays the same. No level may ever allow more than the old rule does, and each states what it opens beyond the traffic seen.

| Level | Content |
|---|---|
| Exact | as today: only what the log shows |
| Exact without noise (new) | the exact rules of what is left after the findings that leave traffic out; no unseen combination |
| Practical | as today |
| Fewest rules (new) | networks in place of several addresses of one known network, and stronger merging |

## 3. Needs his decision later

Version 2 of the frozen rule change job contract and each new request, before the first write; orders without a second approval (the
request system, its proof, the limits, the hours); three test rules before the first real one.

## Working papers (not authority)

`RULE_WRITER_ARCHITECTURE_FABLE_V2_2026_12_27.md` (DRAFT), `RULE_WRITER_REVIEW_2026_12_27.md` (DRAFT), `NSPM_RESEARCH_2026_12_27.md` (DRAFT),
`RULE_WRITER_VENDOR_FACTS_2026_12_27.md` (DRAFT).

### Amendment 2026-12-27: settings page for formats and labels

Product Owner, 2026-12-27, asked whether a settings page of its own, "Policy editing formats", may be built beside the rule change
settings: "Evet, yap". It holds the formats of object names, rule names and comments and the two label lists of section 1, point 5.
The page stores settings only. It approves no command and no write to a manager; the write button of the preview page stays off.

### Amendment 2026-12-27: rule writing

Given after the sections and the amendment above. Where it differs from section 2, from section 3 or from the sentence "It approves
no command and no write to a manager" of the amendment above, this amendment counts.

The Product Owner's decisions of 2026-12-27, unchanged:

- a. "Yazma, artık izinli. Kurallar ve modüllerin sınırları dahilinde yazma işi gerçekleştirilebilir. Kural daraltma, taleple
  yazma, disable enable delete komut gonderimleri obje yaratma kural merge etme konsolidasyon Shadow düzeltmeleri hepsi ok. Her
  bir modül özelinde ihtiyaca gore kullanılır."
- b. "Abi sadece checkpoint değil. Tüm vendorlar için test edilip realize edilen komutlar ve sınırlarla izinli. Bugün CP ve pan
  pncelikli kalanlar ihtiyaç olursa sonradan yapılacak."
- c. Request lines W1-W10 of `RULE_CHANGE_JOBS_CONTRACT_V2_DRAFT_2026_12_27.md`, and C1, C2, C5, C7 for this new use: approved
  ("Evet, hepsi").
- d. A refused or warned creation: everything is discarded ("Hepsini geri al").
- e. The rehearsal that discards before publish comes first ("Evet, önce prova"), then three test rules.
- f. At most 200 new rules a day per manager, changeable in the settings.
- g. Install and push stay prohibited.
- h. On the way of writing: "Senin yazma seklin ve metodlarinla yapabilecekse yaratabilecekse ok. En kötü .sh gibi değil API
  komutlarıyla yapabiliyor olmalı."
- i. The write button of the preview is switched on ("Evet acilsin"): it makes the job and opens the job page; it writes nothing.

What this means:

- The permission is in `AGENTS.md`, "PO Amendment (2026-12-27, rule writing)". It replaces the amendment of 2026-12-26 there.
- `PO_DECISION_RECORD_2026_12_26_RULE_CHANGE_JOBS.md` stays in force for disable, enable, delete and create again, with its
  approved lines and limits.
- Every other operation or vendor needs its own command list, approved line by line before its first use. The lines of point c
  are approved for one use: writing new rules from a Check Point narrowing.
- The frozen contract for that use is `RULE_CHANGE_JOBS_CONTRACT_V2_2026_12_27.md`.
- A permission is not a proof. A command is sent only when its line is approved, its gate row exists and the tests of the
  contract are passed. This amendment adds no gate row and lifts no stop of manager reads.

### Amendment 2026-12-30: writing a merge

The Product Owner was shown in chat the request list of section 7 of `RULE_MERGE_WRITE_CONTRACT_DRAFT_2026_12_30.md` and answered:
"Evet, onaylıyorum" (yes, I approve).

Approved for one use, merging rules of one Policy Insights finding on Check Point management:

- session: `login`, `logout` (C1), `show-sessions` (W10);
- reading: `show-package`, `show-access-rulebase`, `show-access-rule`, `show-task` (C2), `show-object` (W2);
- writing: `add-access-rule` for the merged rule (W8), `set-access-rule` to disable the old rules (C3);
- end: `publish`; `discard` at every stop (C7);
- take back: `set-access-rule` to enable the old rules (C4), `delete-access-rule` for the merged rule (C5).

Told to him with it: no policy install, the old rules are not deleted, the first try is on test rules, the hit count of the merged
rule starts at zero.

What this means:

- The frozen contract for that use is `RULE_MERGE_WRITE_CONTRACT_2026_12_30.md`. Nothing outside the list is sent: no object is
  created or changed, and `ignore-warnings` and `ignore-errors` are never sent.
- He did not answer the ten open questions of the draft. The contract holds working answers of the Product Owner seat; he can
  change each of them.
- Palo Alto, the Global domain, install and push stay as they were: not written.
