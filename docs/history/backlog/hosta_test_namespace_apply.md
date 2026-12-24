# HOST-A test namespace ui2-test: PO approval, one-time image build and apply (built and tested offline only; design DRAFT)

status: done · target: 287515a6: docs/design/HOSTA_TEST_NAMESPACE_2026_11_24.md

b2aec1f5 raised the runner to 12 GiB, pod CPU 13, quota limits.cpu 39 and limits.memory 45 GiB; the PO session still has to kubectl apply deploy/ui2-test/10 and 20.

2026-12-24 backlog truth: Closed. The ui2-test namespace is in use on HOST-A: docs/design/HOSTA_TEST_NAMESPACE_2026_11_24.md records real runs there (section 'HOST-A-only failures with three pods at once', 2026-11-25; amendment 2026-12-10 on a ship pretest waiting for a pod), and tools/delivery/hosta_test_run.py is the only test path since PO 2026-11-24 D6 / 2026-12-09. This closes the namespace apply and image build only; it does not freeze the DRAFT design document.
