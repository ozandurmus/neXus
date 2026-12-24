# CVE acceptances: which overdue ones still matter (2026-12-24)

Status: REVIEW (not a decision). Nothing was changed. Backlog: `cve_acceptances_review_2026_12_12`.

1. The 9 new CRITICAL findings are 3 flaws in 3 Java libraries, each counted in 3 modules.
2. All 3 libraries ship in our images and all 3 have a fixed version. A base image update does not fix them.
3. Of the 41 overdue rows, 32 now have a vendor fix: 28 in the lines we use, 4 only in a newer Node.js line.
4. Red Hat now says "not affected" for 3 rows. 4 rows have no fix. 2 rows are UNKNOWN.
5. Some fixed packages are probably already in the running images. Not verified: no image scan was read.
6. "Present in the image" is not "exploitable". This document does not judge exploitability.
7. Smallest next steps: raise three library versions, and move Node.js 22 to 24 (18 rows).
8. The scan does not publish its finding list. The 9 were rebuilt from public advisories and match its counts.
9. Renewing or deleting an acceptance is the Product Owner's decision.

Images: **All** = service, packet analysis and script execution images. **Script** = script execution image only.
Rows: findings for the new ones, baseline rows for the overdue ones. All sources were read on 2026-12-24.

| Rows | CVE | Package (images) | Vendor fixed version | Proposal | Source |
|---:|---|---|---|---|---|
| | **New CRITICAL** | | | | |
| 3 | CVE-2026-118028 | `tomcat-embed-core` 11.0.27 (All) | 11.0.29 | UPDATE to 11.0.29 or later (11.0.30 is current) | https://tomcat.apache.org/security-11.html |
| 3 | CVE-2026-59414 | `spring-boot-security` 4.0.8 (All) | 4.0.10 | UPDATE Spring Boot to 4.0.10 or later (4.0.11 is current) | https://spring.io/security/cve-2026-59414/ |
| 3 | CVE-2026-71290 | `httpclient5` 5.6.3 (All) | 5.6.4 | UPDATE to 5.6.4 or later | https://github.com/advisories/GHSA-72q8-9rgw-5g6j and Apache's release notice https://lists.apache.org/thread/bhf7g2zwpom2ohvwjjjlonc93br2s8vq (the notice does not name the CVE) |
| | **Overdue: fix exists** | | | | |
| 5 | CVE-2026-114938, CVE-2026-114939, CVE-2026-114940, CVE-2026-114941, CVE-2026-114942 (due 12-02) | `java-21-openjdk-headless` (All) | 21.0.13.1.2-1.2.el9 | UPDATE: already in the pinned base image; delete the rows | https://access.redhat.com/errata/RHSA-2026:100567 |
| 3 | CVE-2026-119373, CVE-2026-119379, CVE-2026-119586 | `sqlite-libs` (All) | 3.34.1-12.el9_9 | UPDATE | https://access.redhat.com/errata/RHSA-2026:104830 |
| 1 | CVE-2026-120194 | `json-glib` (All) | 1.6.6-1.el9_9.1 | UPDATE | https://access.redhat.com/errata/RHSA-2026:104787 |
| 1 | CVE-2026-124851 | `libzstd` (All) | 1.5.5-1.el9_9.1 | UPDATE | https://access.redhat.com/errata/RHSA-2026:109348 |
| 2 | CVE-2026-132825 | `ruby`, `ruby-libs` (Script) | 3.0.7-171.el9_9 | UPDATE | https://access.redhat.com/errata/RHSA-2026:102854 |
| 2 | CVE-2026-82049 | `python3.12`, `python3.12-libs` (Script) | 3.12.15-1.el9_8 | UPDATE | https://access.redhat.com/errata/RHSA-2026:77017 |
| 14 | CVE-2026-119373, CVE-2026-119374, CVE-2026-119379, CVE-2026-123864, CVE-2026-123865, CVE-2026-123866, CVE-2026-123872 | `nodejs`, `nodejs-libs` (Script) | 22.23.5 (stream 22) | UPDATE | https://access.redhat.com/errata/RHSA-2026:104739 |
| 4 | CVE-2026-84961, CVE-2026-85152 | `nodejs`, `nodejs-libs` (Script) | none in stream 22 ("Will not fix"); 24.21.0 in stream 24 | UPDATE to stream 24 (24.22.3 or later also covers the 14 rows above) | https://access.redhat.com/security/cve/CVE-2026-84961, https://access.redhat.com/security/cve/CVE-2026-85152, https://access.redhat.com/errata/RHSA-2026:73838 |
| | **Overdue: not affected, no fix, unknown** | | | | |
| 1 | CVE-2026-119374 | `sqlite-libs` (All) | Red Hat: not affected | KEEP until 2027-01-31, delete once a scan stops reporting it | https://access.redhat.com/security/cve/CVE-2026-119374 |
| 1 | CVE-2026-129975 | `gpgme` (All) | Red Hat: not affected | KEEP until 2027-01-31, delete once a scan stops reporting it | https://access.redhat.com/security/cve/CVE-2026-129975 |
| 1 | CVE-2026-129483 | `cyrus-sasl-lib` (All) | Red Hat: not affected | KEEP until 2027-01-31, delete once a scan stops reporting it | https://access.redhat.com/security/cve/CVE-2026-129483 |
| 2 | CVE-2026-88647, CVE-2026-88648 | `gnutls` (All) | none ("Fix deferred") | KEEP until 2027-01-31: no vendor fix | https://access.redhat.com/security/cve/CVE-2026-88647, https://access.redhat.com/security/cve/CVE-2026-88648 |
| 1 | CVE-2026-76641 | `expat` (All) | none ("Affected") | KEEP until 2027-01-31: no vendor fix | https://access.redhat.com/security/cve/CVE-2026-76641 |
| 1 | CVE-2026-91403 | `java-21-openjdk-headless` (All) | none ("Will not fix") | KEEP until 2027-01-31: no vendor fix | https://access.redhat.com/security/cve/CVE-2026-91403 |
| 1 | CVE-2026-76844 | `zlib` (All) | UNKNOWN: Red Hat's record names another component, not zlib | UNKNOWN: check a new image scan before renewing | https://access.redhat.com/security/cve/CVE-2026-76844 |
| 1 | CVE-2026-118131 | `gnupg2` (All) | UNKNOWN: Red Hat's data API returns "Not Found" | UNKNOWN: check a new image scan before renewing | https://access.redhat.com/security/cve/CVE-2026-118131 |

Totals: 9 new findings; 41 overdue rows = 28 + 4 with a fix, 3 not affected, 4 without a fix, 2 UNKNOWN.

## Rows due 2026-12-31: 113

| Count | What they are |
|---:|---|
| 72 | Deployment manifest configuration checks (Trivy) |
| 25 | Static analysis findings (Semgrep) |
| 15 | Secret scanner history findings (Gitleaks) |
| 1 | Image package: CVE-2026-53613, `util-linux`. The row says "no fix released"; Red Hat now ships 2.37.4-28.el9_9 (https://access.redhat.com/errata/RHSA-2026:97522). UPDATE. |

The 112 non-CVE rows were counted only, not reviewed.

## What one change closes

| Change (not made here) | Closes | Note |
|---|---|---|
| Three version strings: Spring Boot 4.0.8 to 4.0.11, Tomcat floor to 11.0.30, `httpclient5` to 5.6.4 (plus lock files and dependency verification metadata) | the 9 CRITICAL | Spring Boot alone is not enough: 4.0.11 still manages an older `httpclient5`. 4.0.10 also keeps the older Tomcat. |
| One base image update, `ubi9/openjdk-21-runtime` to tag 1.24-16 (2026-12-23, `sha256:b93ab85bbb317a3de389884ab84066b888a3fd9e447a24480281668704fdf21b`) | 5 overdue rows: `sqlite-libs` 3, `json-glib` 1, `libzstd` 1 | Also carries the fixed Java already in our pin. Closes none of the 9 CRITICAL. |
| A normal rebuild (packages are updated and installed at build time) | up to 28 overdue rows | No file change. The update step may be skipped when the package mirror fails, so confirm with an image scan. |
| One line in `ui2/Containerfile.script-exec`: Node.js stream 22 to 24 | all 18 Node.js rows, including the 4 that stream 22 never fixes | A major version change for `.js` and `.mjs` operator scripts. Removing Node.js instead would end those script kinds. |

Most rows for the smallest change: scan the current images and delete the rows that are no longer reported
(no code change). The Node.js line is the largest single group that needs an edit.

## Reasons in the baseline that are out of date

- CVE-2026-82049 (`python3.12`): the row says no RHEL 9 fix; Red Hat released one on 2026-10-08.
- CVE-2026-129975 (`gpgme`): the row says "Affected"; Red Hat now says "Not affected".
- The `nodejs` (stream 22), `sqlite-libs`, `json-glib` and `libzstd` rows say there is no fix; Red Hat released
  fixes between 2026-11-30 and 2026-12-07.

## How this was established, and its limits

- The dependency scan reads lock files only. Its log prints counts, uploads no report, and repository dependency
  alerts are disabled. So the finding list could not be read.
- Rebuilt list: GitHub Advisory Database (`gh api /advisories`) against every `gradle.lockfile` and
  `package-lock.json`, leaving out test-only and development entries as Trivy 0.69.3 does. Result: 9 CRITICAL,
  0 HIGH, 3 MEDIUM. These equal the counts of the gate run of 2026-12-24 (run 51533705648); the run of
  2026-12-23 reported 9 CRITICAL. Matching counts are strong evidence, not the scan's own list.
- The 3 MEDIUM are CVE-2026-59273, `spring-security-web` 7.0.7, fixed in 7.0.9
  (https://spring.io/security/cve-2026-59273/). The Spring Boot update above covers it. MEDIUM does not block.
- Red Hat states and errata ids come from `https://access.redhat.com/hydra/rest/securitydata/cve/<CVE>.json`;
  the `errata` addresses name the advisory, whose machine-readable form was read for the fixed versions.
- Package lists of the pinned and the newer base image come from the Red Hat Ecosystem Catalog (amd64).
  Which image carries a package follows from the `ui2/Containerfile*` files.
- Not read: any image scan, software bill of materials or running image. Their content is UNKNOWN.
