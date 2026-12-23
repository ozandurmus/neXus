# Root cause: the nightly advisory fetch ends NOT_CLEAN

**Status:** DRAFT analysis; fix implemented and automated-validated 2026-12-23 (PO approved), real environment not yet
checked. **Cause (2026-12-23):** H1, Check Point moved the four pages on 2026-12-17; the four addresses now read
`/documents/Jumbo_HFA/<v>/Jumbo/Jumbo_Maintrain/<v>/All_Resolved_Issues.html`. The text below is the analysis as
written on 2026-12-22.
**Date:** 2026-12-22. **Backlog:** `advisory_fetch_checkpoint_no_documents_named`.

## Summary

The Check Point source finds no CVE id in any of its four resolved-issues pages. It reports
`NO_DOCUMENTS_NAMED`, which makes the whole Job exit 1. **This is more than a red Job:** no Check Point
advisory is added or updated, and the source ages towards "not evaluated". Why the pages hold no CVE id is UNKNOWN.

## Cause chain

1. `AdvisoryFetchRun.checkpoint` downloads the four pages and hands each to the service (`fetched=4 handed_over=4`).
2. `FollowUps.checkpointRecords` searches the page bytes for `CVE-<year>-<number>`. An empty result returns
   `NO_DOCUMENTS_NAMED`, so no CVE record is requested (the pages named 61 ids on 2026-11-13).
3. `SourceResult.ok()` needs `reason == null && failed == 0`, so `failed=0` does not make a source clean.
4. `AdvisoryFetchMain` then logs `outcome=NOT_CLEAN` and exits 1; `backoffLimit: 0` leaves the Job Failed.
   The other sources still run.

## Cisco `dropped=24..25` is not a fault

`fetched` counts the change list plus the files: 29 = 1 + 4 handed over + 24 dropped (30 = 1 + 4 + 25). A file
is dropped only when it does not name `Adaptive Security Appliance (ASA) Software` (the contract section 3
selection). `reason=none` and `failed=0`, so Cisco counts as clean.

## What `NO_DOCUMENTS_NAMED` does and does not say

It says only that the downloaded bytes held no literal CVE id. It does not prove that the vendor changed the
pages. All of these fit, and none is confirmed:

| Hypothesis | Note |
|---|---|
| H1. The vendor changed the pages (new layout, content loaded by script, moved page with a 200 stub) | Likeliest on timing with no code change; not proven |
| H2. The proxy or a gateway answers 200 with its own page | Redirects and non-200 would show as `failed`, a 200 page would not |
| H3. The server sends a compressed body | `HttpTransport.get` never decodes `Content-Encoding` and asks for none |

The fetcher logs no size or content type, so its log cannot separate them. The `ui2-service` log of the same
run can narrow it: `jumbo_train=... code=PAGE_WITHOUT_STATEMENTS` means the take sections are still there but no
row names a CVE; `stored=0 ... rejected=1` per page, with no `jumbo_train` line, means the take sections are gone.

## Code history

No commit after 2026-12-14 changes the fetcher, its manifest, the Check Point parser or the ingest. The last
fetcher change is 1f355b8b81 (2026-11-30, ingest retry). The only later commit touching `platform-core`,
72405df3cd (2026-12-15), adds lines to `RoleToken.java` only. A code regression is therefore unlikely.

## What the user loses

- No new or changed Check Point advisory since the last good run.
- `AdvisoryIngestService` rejects a page without statements and keeps the last good Jumbo statements, then closes
  the Check Point run as `FAILED` (`NO_DOCUMENTS_NAMED`). Nothing is erased; the source list shows the failure.
- The source and train ages run from the last good load: amber after 7 days, red after 30. When red, Check Point
  verdicts become not evaluable (`SOURCE_STALE` / `TRAIN_STALE`). If the last good load was 2026-12-15 or later,
  that happens no earlier than about 2027-01-14.
- The Job is red every night, so a new failure in another source would not stand out.

## Unknowns

- Which hypothesis is true (no vendor site was fetched and no host log read from this lane).
- The date of the last good Check Point load, and the outcome of the runs of 2026-12-16 to 12-19.
- Whether any other source also reported a reason: the brief quotes two lines and says all have `failed=0`.
  `cisco_eol` can also return `NO_DOCUMENTS_NAMED`.
- How many advisories Check Point published in the gap.

## Fix options (not implemented)

| Option | Content | Effort |
|---|---|---|
| A. Diagnose first | Read the service log lines above; with PO approval, look at status, size, content type and encoding of one page | about 1 h |
| B. Safe page facts in the log | Fetcher logs byte count, content type and encoding per page and a distinct reason for "pages read, no CVE id"; no body kept | 0.5 day |
| C. Repair the source | H1: adapt page addresses and parser (contract amendment; a new host needs PO approval). H2: proxy rule. H3: decode gzip | H3/H2 0.5 day; H1 1 to 3 days or more, size UNKNOWN |
| D. Quieten the Job | Exit 0 on this reason | small; **not recommended**, it hides real data loss |

## Priority proposal

**P2**, with A started now and the source repaired before mid-January 2027. Raise to P1 if the last good load
turns out to be older than 2026-12-15 by more than a week.

## PO question

May the next lane do A then B and C: read the `ui2-service` log for one failed run, and make one read of one
Check Point resolved-issues page through the approved proxy, keeping only status, size, content type and encoding?
