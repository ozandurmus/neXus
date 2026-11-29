# NXS-LOCAL-0426 — Root local-admin identity no longer treated as the masked persona (G996), Check Point show-changes cursor bound, I5 merges in policy proposals, zone matrix service-object ports, aiview sweep rounds 10 and 12, CVE acceptances to 2026-12-12, runner fixes

## Summary

The root local-admin identity is no longer classified as the masked replay-viewer persona, with HTTP surface goldens re-recorded (a86d476c); the Check Point show-changes cursor is bounded to one collection slot so out-of-window runs never drop diffs (13fac787); Check Point policy proposals include I5 merges and the zone matrix service-object port copy was rebuilt fail closed (b37c1119). Also aiview sweep rounds 10 and 12 over recent and remaining GET routes (b37c1119, 6f2d066c, a86d476c), the gpgme, libzstd and python3.12 CVE acceptances to 2026-12-12 (7b0d204e) and ship runner and CI fixes (431bd5a0, 1178983f, 6f2d066c, bb6e72ac); automated validation only.
