#!/usr/bin/env bash
# Nightly HOST-A local registry and containerd prune (tools/delivery/hosta_registry_prune.py). Runs on the host, from
# the deployed tree, under the deploy account's crontab. Only the verdict and timings are kept; the log stays private.
# Recommended crontab line (outside the 00/06/12/18 collection windows and the 00:30 UTC golden refresh):
#   0 4 * * * /opt/nexus/tools/delivery/hosta_registry_prune.sh
set -euo pipefail
export PATH=/usr/local/bin:/usr/bin:/bin:${PATH:-}
export KUBECONFIG=${KUBECONFIG:-$HOME/.kube/config}
tree=${NEXUS_TREE:-/opt/nexus}
state=$HOME/.local/state/nexus-preview
mkdir -p "$state"
chmod 700 "$state"
{
  printf 'registry-prune start %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  python3 "$tree/tools/delivery/hosta_registry_prune.py" \
    --pvc-glob "/var/lib/rancher/k3s/storage/pvc-*_kube-system_registry-data" 2>/dev/null | \
    awk '/^TIMING registry_[a-z_]+ [0-9.]+$/ || /^REGISTRY PRUNE: / || /^repo=[A-Za-z0-9._-]+ kept_tags=[0-9]+ removed_tags=[0-9]+$/'
} >> "$state/registry-prune.out"
