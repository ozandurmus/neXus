#!/usr/bin/env bash
# Install the pipeline watchdog on HOST-A without sudo (docs/design/PIPELINE_WATCHDOG_2026_12_02.md, DRAFT).
#   tools/delivery/hosta_pipeline_watchdog_install.sh
# Copies hosta_pipeline_watchdog.py to ~/pipeline-state/bin/ and schedules it every 5 minutes: a systemd USER timer when
# user lingering is already on (so it survives logout), otherwise a crontab line. A k3s CronJob was rejected: it needs a
# hostPath mount and an image with python, i.e. cluster changes. Run by the Mac side; never reaches a device.
set -uo pipefail
HOST="${NEXUS_HOST:-$(head -1 "$HOME/.config/nexus/hosta" 2>/dev/null)}"
if [ -z "$HOST" ]; then echo "set NEXUS_HOST or write user@host to ~/.config/nexus/hosta" >&2; exit 64; fi
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/hosta_ssh.sh"
ssh "${HOSTA_SSH_OPTS[@]}" "$HOST" 'mkdir -p ~/pipeline-state/bin' || exit 1
scp "${HOSTA_SSH_OPTS[@]}" -q "$HERE/hosta_pipeline_watchdog.py" "$HOST:pipeline-state/bin/hosta_pipeline_watchdog.py" || exit 1
ssh "${HOSTA_SSH_OPTS[@]}" "$HOST" 'bash -s' <<'REMOTE'
set -u
BIN=$HOME/pipeline-state/bin/hosta_pipeline_watchdog.py
if command -v systemctl >/dev/null && systemctl --user show-environment >/dev/null 2>&1 \
   && [ "$(loginctl show-user "$USER" -p Linger --value 2>/dev/null)" = yes ]; then
  mkdir -p ~/.config/systemd/user
  cat > ~/.config/systemd/user/pipeline-watchdog.service <<UNIT
[Unit]
Description=Pipeline watchdog
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 $BIN
UNIT
  cat > ~/.config/systemd/user/pipeline-watchdog.timer <<UNIT
[Unit]
Description=Pipeline watchdog every 5 minutes
[Timer]
OnBootSec=2min
OnUnitActiveSec=5min
[Install]
WantedBy=timers.target
UNIT
  systemctl --user daemon-reload && systemctl --user enable --now pipeline-watchdog.timer && echo "installed: systemd user timer"
  (crontab -l 2>/dev/null | grep -v pipeline-watchdog) | crontab - 2>/dev/null
else
  (crontab -l 2>/dev/null | grep -v hosta_pipeline_watchdog; echo "*/5 * * * * /usr/bin/python3 $BIN >> \$HOME/pipeline-state/watchdog.log 2>&1 # pipeline-watchdog") | crontab - \
    && echo "installed: crontab entry (systemd user lingering is off)"
fi
REMOTE
