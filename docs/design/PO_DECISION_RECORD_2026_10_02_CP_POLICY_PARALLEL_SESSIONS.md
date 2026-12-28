# Check Point policy collection: parallel MDS sessions

Status: **FROZEN — PO APPROVED** (2026-10-02)

Product Owner authorization, verbatim: "abi izin verdik ya 4 oturumla çekebilirsin bunu"

## Scope and measured baseline

The PO-provided serial measurements are: `show-domains` 1.8 seconds,
`show-packages` approximately 10 seconds, one access-rulebase page of 100
rules 25–36 seconds, and one domain with 15,000+ rules approximately 75
minutes. These are baseline observations, not a parallel-speedup guarantee.

This decision is the vendor interaction-safety gate for concurrent policy
collection against the same Check Point MDS. It authorizes at most four
independent trusted interactive SSH sessions, reusing the existing approved
`mgmt_cli` reads and their parameters, shell context and timeouts. It adds
no verbs, parameters, command-gate rows, credentials or device writes.

## Safety and result invariants

- Start with two concurrent work units, capped by the configured limit.
  After three consecutive successful pages taking less than 60 seconds,
  increase concurrency up to four. A slower page resets the success streak.
- On a page timeout, SSH/session error, or an `mgmt_cli` error mentioning
  sessions, locks or "too many", halve concurrency, with a minimum of one,
  and retry that page once. A failed retry is reported as incomplete;
  authentication, trust, lease and deadline failures remain fail-closed.
  Existing in-flight reads finish before the reduced admission limit is
  applied to new work. Idle sessions do not issue reads.
- Work units are domain/layer/page reads. Fetch the first page before
  scheduling the remaining offsets of a layer. Other layers and domains
  fill available slots. Assemble and validate pages by offset, preserving
  per-layer rule order, dictionaries and inline-layer discovery.
- Publish completed layers incrementally. Preserve changed-only reuse and
  domain admission. Cancellation stops new work and retries, drains bounded
  in-flight reads, publishes completed layers and closes every session.
- Record concurrency transitions as counts only in logs and the existing
  job transcript. Raw responses remain in memory; no vendor error text,
  identities or credentials enter diagnostics.

## Configuration and disablement

Worker setting: `ui2.policy.cp.max-sessions`, default `4`, valid range `1..4`.
Supply it as a JVM property (`-Dui2.policy.cp.max-sessions=1`) or the worker
environment variable `UI2_POLICY_CP_MAX_SESSIONS=1`. The JVM property takes
precedence. Set it to `1` to use the existing serial collector; restart the
worker to apply a change. No automatic increase above four is permitted.

## Validation boundary

Required automated cases: out-of-order page assembly, cross-layer/domain
slot filling, ramp/halve and single retry, cancellation with in-flight reads,
serial equivalence, changed-only reuse, and session cleanup on failure.
This local lane may not contact a host/device, deploy or push. Real-MDS
parallel performance and safety remain unverified until the engineering
session obtains authorized real-environment evidence.

## Amendment 2026-12-28: one night trial with up to eight sessions

Status: **FROZEN — PO APPROVED** (2026-12-28, in chat).

Question put to the Product Owner, verbatim: "Aynı anda 8 okumayı bu gece Check Point yönetim sunucusunda deneyeyim
mi?" (May I try 8 reads at the same time on the Check Point management server tonight?) He was told that the number of
reads drops by itself when the server slows down. Answer, verbatim: "Evet, gece dene" (Yes, try it at night).

Measured with four sessions on 2026-12-28: a page of 100 rules with hit counts takes 19.6 s on average (25-36 s in the
serial baseline above).

This amends "Safety and result invariants" and "Configuration and disablement" above, including the sentence "No
automatic increase above four is permitted", only as far as these five points go:

1. `ui2.policy.cp.max-sessions` / `UI2_POLICY_CP_MAX_SESSIONS` accepts 1 to 8. The default stays 4. An invalid value
   is handled as before.
2. With a maximum of four or less nothing changes: same start, same steps, same retry.
3. With a maximum above four the steps are 2, 4, 8, never more than the maximum. The step above four is taken only
   when the pages read at four give a baseline: the median duration of at least 12 successful access-rule pages with
   the full page size, read with hit counts while four were allowed. The existing rule of three successive successful
   reads under 60 seconds still applies to every step.
4. Above four, when the median of the last eight such pages is more than 1.5 times the baseline, the run goes back to
   four and stays there. A timeout, session error or "too many" halves as before, and after that the run never goes
   above four again. Short pages, NAT pages, object pages and pages without hit counts do not count. A run that reads
   no hit counts therefore never goes above four.
5. Each change of the number is logged as counts with a fixed reason (`RAMP`, `SLOWER_THAN_AT_FOUR`, `PRESSURE`), on
   the way back with both medians in milliseconds. At the end of a run one line gives the highest number of reads in
   flight, the pages read and the median page time at four and above four.

Sessions above four are opened only when the limit first goes above four; after a step back they stay open and issue no
reads until the run closes them. Commands, parameters, page size, timeouts, frequency and the limit of one run per
source are unchanged.

This is **one trial at night**. The default stays 4 until the Product Owner decides on the measured result. Real-MDS
performance and safety above four sessions are unverified until then.

## Amendment 2026-12-28 (second): the shared session limit follows the setting

Status: **FROZEN — PO APPROVED** (2026-12-28, in chat).

Question put to the Product Owner, verbatim: "Politika okumasında ikinci sınırı da 8'e çıkarayım mı?" (Shall I raise
the second limit to 8 for the policy read too?), with the proposal "only for the policy read; the normal setting stays
4 until you decide". Answer, verbatim: "Evet, çıkar" (Yes, raise it).

What the night trial of 2026-12-28 with eight showed: it did not finish in 80 minutes. The reader went to eight, but
the shared admission of endpoint sessions still refused a parallel policy session above four. The fifth session waited
30 seconds, `ADMISSION_WAIT` ended the whole read, and the job was put back and read from the start again: 28
deferrals. Eight sessions were never open.

1. The two limits of four in the admission (per endpoint and across the fleet) become the configured maximum of the
   Check Point policy read, for a Check Point policy read only. It is the same setting, read in one place; there is no
   second setting. The limit is never below four and never above eight, so with a setting of 1 to 4, or none, every
   admission decision is as before. A policy read of another source or vendor keeps the limit of four. The fleet-wide
   count still includes every parallel policy session, so two sources together can hold at most the number of the one
   asking.
2. Everything else in the admission is unchanged: first come first served, a session of another purpose on the same
   endpoint blocks and is blocked, expired and quarantined holders still count, the failover rule, ticket and lease
   handling.
3. When a session above four is not admitted, the read does not end. It goes back to four for the rest of the run, puts
   that page back at the front without using up its retry, and logs the step with the reason `SESSION_NOT_ADMITTED`
   (counts only). A refusal at four or below, and any refusal that comes from a release or a drain, ends the read as
   before.

Two things point 3 needs: the refused session gives up its place in the queue (otherwise it would stand before the
read's own later sessions for up to 60 seconds), and a read takes any open session that is not in use, so a new one is
opened only when all open ones are busy.

The default stays 4. **A new trial is needed**: no page has been read with more than four sessions open.
