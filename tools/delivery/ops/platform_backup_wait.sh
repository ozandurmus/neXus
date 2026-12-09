#!/bin/bash
# Ship failure class 40 (2026-12-08): a deploy must not run database migrations while the HOST-A platform backup dumps the
# database. nexus-platform-backup.timer started a `pg_dump -Fc` at 01:35 UTC that ran 30+ minutes holding ACCESS SHARE locks;
# the deploy's Flyway `ALTER TABLE` queued for ACCESS EXCLUSIVE behind it, every live read of that table queued behind the
# ALTER, the rollout timed out and the masked e2e failed.
# Sourced by tools/delivery/hosta_deploy.sh before the deploy step starts. Defines functions only.
#   wait_platform_backup <host>   waits while nexus-platform-backup.service is running on the host.
# Polls every NEXUS_PLATFORM_BACKUP_POLL_S (60 s), logs `WAIT platform-backup` once, gives up after
# NEXUS_PLATFORM_BACKUP_MAX_S (5400 s = 90 min) with an ALERT line and returns 0 so the deploy proceeds as before.
# A host that cannot be queried counts as "not running": the deploy's own ssh steps report an unreachable host.
# NEXUS_PLATFORM_BACKUP_SSH overrides the ssh command (test seam).

. "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/hosta_ssh.sh"

platform_backup_running() {
  local host=$1 state
  # A Type=oneshot unit reports "activating" while its ExecStart runs; "active" is the other running form.
  if [ -n "${NEXUS_PLATFORM_BACKUP_SSH:-}" ]; then
    state=$($NEXUS_PLATFORM_BACKUP_SSH "$host" 'systemctl is-active nexus-platform-backup.service' 2>/dev/null | head -1)
  else
    state=$(ssh "${HOSTA_SSH_OPTS[@]}" -o BatchMode=yes "$host" \
      'systemctl is-active nexus-platform-backup.service' 2>/dev/null | head -1)
  fi
  [ "$state" = "active" ] || [ "$state" = "activating" ]
}

wait_platform_backup() {
  local host=$1 poll=${NEXUS_PLATFORM_BACKUP_POLL_S:-60} max=${NEXUS_PLATFORM_BACKUP_MAX_S:-5400} waited=0
  while platform_backup_running "$host"; do
    [ "$waited" -eq 0 ] && echo "WAIT platform-backup"
    if [ "$waited" -ge "$max" ]; then
      echo "ALERT platform-backup still running after $((max / 60)) min; deploy proceeds"
      return 0
    fi
    sleep "$poll"; waited=$((waited + poll))
    [ "$poll" -gt 0 ] || waited=$((waited + 1))   # a zero poll (tests) still has to terminate
  done
  return 0
}
