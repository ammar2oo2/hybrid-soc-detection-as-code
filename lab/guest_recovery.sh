#!/usr/bin/env bash
# Runs inside a Wazuh server as root. Wazuh ships with no automatic restart, so a crashed part would stay down unnoticed.
# The indexer and dashboard have one main process, so systemd can restart them. The manager is a group of daemons that
# systemd cannot follow, so a timer checks each one. Every action is written to the system log.
set -eu
for u in wazuh-indexer wazuh-dashboard; do
  install -d /etc/systemd/system/$u.service.d
  printf '[Unit]\nStartLimitIntervalSec=3600\nStartLimitBurst=5\n[Service]\nRestart=on-failure\nRestartSec=5\n' > /etc/systemd/system/$u.service.d/lab-restart.conf
done
cat > /usr/local/sbin/lab-manager-watch <<'X'
#!/usr/bin/env bash
# Restart the Wazuh manager if one of its daemons is gone. After 5 restarts in an hour it stops trying, and stays stopped
# until every daemon is running again or the VM restarts. Giving up is logged as critical.
[ "$(systemctl is-active wazuh-manager)" = activating ] && exit 0
missing=; for d in analysisd remoted authd db modulesd; do pgrep -f "^/var/wazuh-manager/bin/wazuh-manager-$d" >/dev/null || missing="$missing $d"; done
S=/run/lab-manager-restarts; G=/run/lab-manager-gave-up
if [ -z "$missing" ]; then rm -f $G; exit 0; fi
[ -e $G ] && exit 1
now=$(date +%s); touch $S; awk -v n="$now" '$1 > n-3600' $S > $S.new; mv $S.new $S
if [ "$(wc -l < $S)" -ge 5 ]; then touch $G; logger -p daemon.crit -t lab-watch "GAVE UP: manager keeps failing (missing:$missing); fix it by hand"; exit 1; fi
echo "$now" >> $S; logger -p daemon.err -t lab-watch "manager daemon missing:$missing; restarting"
timeout 240 systemctl restart wazuh-manager
X
chmod 755 /usr/local/sbin/lab-manager-watch
printf '[Unit]\nDescription=Restart the Wazuh manager if a daemon died\n[Service]\nType=oneshot\nExecStart=/usr/local/sbin/lab-manager-watch\n' > /etc/systemd/system/lab-manager-watch.service
printf '[Unit]\nDescription=Check the Wazuh manager every 30 seconds\n[Timer]\nOnBootSec=180\nOnUnitInactiveSec=30\nAccuracySec=5\n[Install]\nWantedBy=timers.target\n' > /etc/systemd/system/lab-manager-watch.timer
systemctl daemon-reload && systemctl enable --now lab-manager-watch.timer >/dev/null 2>&1
echo "automatic recovery installed"
