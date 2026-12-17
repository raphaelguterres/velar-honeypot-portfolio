#!/usr/bin/env bash
# Instala o lacre diario de integridade. Rode como root na VPS do honeypot,
# de dentro do repositorio: sudo ./integrity/install.sh
set -Eeuo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ $EUID -eq 0 ]] || { echo "rode como root" >&2; exit 1; }
command -v jq >/dev/null 2>&1 || apt-get install -y -q jq
install -m 0750 "$here/velar-integrity.sh" /usr/local/sbin/velar-integrity.sh
install -m 0644 "$here/velar-integrity.service" "$here/velar-integrity.timer" /etc/systemd/system/
install -d -m 0700 /var/lib/velar-integrity
[[ -e /var/log/velar-integrity.json ]] || install -m 0640 /dev/null /var/log/velar-integrity.json
systemctl daemon-reload
systemctl enable --now velar-integrity.timer
systemctl list-timers velar-integrity.timer --no-pager
echo "Primeiro lacre manual (opcional): systemctl start velar-integrity.service"
