# AiviewRawVersusMaskedSweepTest failure on the HOST-A namespace: cause not established, next run names the exception class

status: done · target: b2aec1f5

2026-12-24 backlog truth: Closed. Cause and fix are recorded in docs/design/HOSTA_TEST_NAMESPACE_2026_11_24.md: HttpTimeoutException, one answer took over 30 s on the shared runner; the Job sets UI2_TEST_HTTP_TIMEOUT_S=180 (deploy/ui2-test/40-test-run-job.yaml, AiviewRawVersusMaskedSweepTest.REQUEST_TIMEOUT, 4e3a9d8bf7). Test equipment only, no network-facing behaviour.
