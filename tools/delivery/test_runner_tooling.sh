#!/usr/bin/env bash
# Image build only (ui2/Containerfile.test-runner, as root; docs/design/HOSTA_TEST_NAMESPACE_2026_11_24.md, DRAFT): installs
# Python 3.12 (the version CI's validate job uses) and git, then the repository's test dependencies into a virtual
# environment the network-less test pod runs from (test_runner_pod.sh TEST_PYTHON). Kept out of the Containerfile because
# every file under ui2/ must stay free of the scripting-language word (Ui2ArchitectureTest DIR-10).
#
#   test_runner_tooling.sh <requirements-dev.txt> <venv dir>
#
# The build proxy reaches pip through the predefined proxy variables, TLS verification stays on against the corporate CA
# bundle, and the run ends with the imports the tooling tests need. The browser engine of the Playwright package is not
# installed: the browser test is not part of a run.
set -euo pipefail
requirements=${1:?requirements file}
venv=${2:?virtual environment directory}
interpreter=python3.12
for attempt in 1 2 3; do
  if microdnf install -y --nodocs --setopt=install_weak_deps=0 "$interpreter" "$interpreter-pip" git-core which; then break; fi
  [ "$attempt" = 3 ] && exit 1
  sleep 30
done
microdnf clean all
if ! grep -q '^runner:' /etc/group 2>/dev/null; then printf 'runner:x:999:\n' >> /etc/group; fi
if ! grep -q ':999:999:' /etc/passwd 2>/dev/null; then printf 'runner:x:999:999:runner:/home/runner:/bin/bash\n' >> /etc/passwd; fi
"$interpreter" -m venv "$venv"
PIP_CERT="${NODE_EXTRA_CA_CERTS:-/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem}" "$venv/bin/python" -m pip install \
  --no-cache-dir --disable-pip-version-check -r "$requirements"
"$venv/bin/python" -c 'import pytest, xdist, yaml'
