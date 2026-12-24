# Review time-boxed CVE acceptances due 2026-12-12 (base image, nodejs, ruby, gpgme, libzstd, python3.12)

status: planned · target: security/baseline.yaml; follows c4bb540e and 7b0d204e; drop python3.12 and ruby rows if Red Hat ships a fix

2026-12-24 backlog truth: waits for PO decision. OVERDUE: security/baseline.yaml still has 36 rows with review_date 2026-12-12 and 5 with 2026-12-02; 113 more are due 2026-12-31. The main-branch dependency-scan of 2026-12-23 failed with 9 new CRITICAL findings and 41 acceptances past review (CI run read with gh). Analysis can be prepared now; accepting risk is the PO's.
