# Writing new rules on Panorama: the request list is approved

## Status

`RATIFIED -- PO 2026-12-29`. Approves request lines for one use: writing new rules from a narrowing on Panorama. Install and
push stay prohibited.

The lines and their exact requests are in `RULE_WRITING_PALO_ALTO_REQUESTS_2026_12_27.md` (FROZEN by this decision), section 8.

## The question and the answer

The list was put to the Product Owner in plain words:

- reads: parents and children of the group; address, address group, service and service group objects;
- writes: host or network object, range, service object, new rule, move above the narrowed rule, label in the description,
  delete an object this job created;
- the already approved lock, old description back, delete a rule this job created and partial commit, for this new use;
- first a rehearsal without commit, then three test rules;
- no push.

Question: "Palo Alto'da yeni kural yazma komut listesini onaylıyor musun?"

Answer, unchanged: **"Evet, hepsi"**.

## What it covers

| Point of section 8 | Lines | Approved for |
|---|---|---|
| 1 | P1 sign-in; P2 pending changes, locks and commit job; P3 rules, candidate and running | this new use |
| 2 | Q1 parents and children of the group; Q2 address, Q3 address group, Q4 service, Q5 service group objects | new reads |
| 3 | P4 lock of the group and its removal; P6 old description back; P7 delete a rule this job created; P9 partial commit | this new use |
| 4 | A1 host or network; A2 range; A3 tcp or udp service; A4 new rule; A5 move above the narrowed rule; A6 label in its description; A7 delete an object this job created | new writes |
| 4, optional | V1 revert our account's changes in the group; V2 partial validate | both yes |
| 5 | the permission sentence for `AGENTS.md` | see below |
| 6 | the first test: the rehearsal of section 5.2, with the risk named there | yes |

**Point 5.** The sentence is not added. The `AGENTS.md` amendment of 2026-12-27 (rule writing) already lets new rules, needed
objects and their commit run as rule change jobs with approved commands under a frozen contract, and keeps install and push
prohibited.

## What it does not cover

- Install, push, `commit-all`, a full or a forced commit.
- P5 and P8 for this use; `edit`, `rename`, `multi-config`; groups; objects in Shared; delete of an object the job did not create.
- Any other field, command, vendor or use. Each needs its own approval.
- Proof. Every `UNKNOWN` of the contract stays `UNKNOWN` until its test. The lines of its section 9 may be sent only in the
  rehearsal before that, and P9 only with the three test rules.
- More than three test rules: larger sizes are asked again.

## Limits decided earlier (2026-12-27, quoted in the contract)

- A refused or warned creation: everything is discarded ("Hepsini geri al").
- The rehearsal comes first ("Evet, önce prova"), then three test rules.
- "At most 200 new rules a day per manager, changeable in the settings." How this stands beside his decision of 2026-12-28 on
  rule change jobs is open: contract section 10.

## What ships with it

One gate row for each new line and the new use written into the rows of P1-P4, P6, P7 and P9 (migration V492). No client or
driver sends any of these requests yet.
