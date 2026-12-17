#!/usr/bin/env bash
# Endurecimento da VPS do honeypot SSH da VELAR Cyber.
#
# Uso:
#   sudo ./hardening.sh /root/honeypot.env   aplica tudo e agenda rollback do firewall
#   sudo ./hardening.sh --confirm            numa sessao NOVA pela NetBird: fixa o firewall
#   ./hardening.sh --render /root/honeypot.env  so imprime o ruleset do nftables (revisao)
#
# O que faz (Debian 12 / Ubuntu 24.04):
#   1. checagens previas (NetBird no ar, usuario admin com chave, sshd_config limpo);
#   2. pacotes: nftables, unattended-upgrades;
#   3. sysctl de rede/kernel;
#   4. diretorios de dados do Cowrie + limpeza diaria (retencao LGPD);
#   5. /etc/docker/daemon.json com "iptables": false;
#   6. sshd real na ADMIN_SSH_PORT, so chave, so ADMIN_USER;
#   7. nftables: 22 publica -> Cowrie, sshd real so na interface da NetBird,
#      egress bloqueado exceto DNS, NTP, repositorios, NetBird e Wazuh via NetBird.
#      O firewall entra com rollback automatico em ROLLBACK_MINUTES; so vira
#      permanente com --confirm, rodado numa sessao SSH nova pela NetBird.
#
# Rode com a NetBird ja conectada (interface NB_IFACE com IP).

set -Eeuo pipefail
umask 027

readonly SCRIPT_NAME="velar-hardening"
readonly STATE_DIR="/var/lib/velar-hardening"
readonly ROLLBACK_UNIT="velar-nft-rollback"
readonly SSHD_DROPIN="/etc/ssh/sshd_config.d/00-velar-hardening.conf"
readonly SYSCTL_FILE="/etc/sysctl.d/90-velar-hardening.conf"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR

log() { printf '[%s] %s\n' "$SCRIPT_NAME" "$*"; }
warn() { printf '[%s] AVISO: %s\n' "$SCRIPT_NAME" "$*" >&2; }
die() {
  printf '[%s] ERRO: %s\n' "$SCRIPT_NAME" "$*" >&2
  exit 1
}

usage() {
  sed -n '2,8p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

require_root() {
  [[ ${EUID} -eq 0 ]] || die "rode como root (sudo)."
}

# ---------------------------------------------------------------- config

load_env() {
  local env_file="$1"
  [[ -f "$env_file" ]] || die "arquivo de configuracao nao encontrado: $env_file"
  if [[ ${EUID} -eq 0 ]]; then
    local owner perms
    owner="$(stat -c '%u' "$env_file")"
    perms="$(stat -c '%a' "$env_file")"
    [[ "$owner" == "0" ]] || die "$env_file precisa pertencer ao root."
    [[ "${perms: -1}" =~ ^[0145]$ && "${perms: -2:1}" =~ ^[0145]$ ]] ||
      die "$env_file nao pode ser gravavel por grupo/outros (chmod 600)."
  fi
  # shellcheck source=honeypot.env.example
  source "$env_file"

  ADMIN_USER="${ADMIN_USER:-}"
  ADMIN_SSH_PORT="${ADMIN_SSH_PORT:-22022}"
  WAZUH_MANAGER_IP="${WAZUH_MANAGER_IP:-}"
  PUBLIC_IFACE="${PUBLIC_IFACE:-}"
  NB_IFACE="${NB_IFACE:-wt0}"
  NB_WG_PORT="${NB_WG_PORT:-51820}"
  COWRIE_BRIDGE="${COWRIE_BRIDGE:-br-cowrie}"
  COWRIE_IP="${COWRIE_IP:-172.30.22.22}"
  COWRIE_UID="${COWRIE_UID:-999}"
  COWRIE_DATA="${COWRIE_DATA:-/srv/cowrie}"
  ROLLBACK_MINUTES="${ROLLBACK_MINUTES:-5}"

  if [[ -z "$PUBLIC_IFACE" ]]; then
    PUBLIC_IFACE="$(ip -4 route show default 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}')"
  fi

  validate_env
}

is_port() { [[ "$1" =~ ^[0-9]{1,5}$ ]] && ((10#$1 >= 1 && 10#$1 <= 65535)); }
is_ipv4() {
  local ip="$1" octet
  [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
  local IFS=.
  for octet in $ip; do ((10#$octet <= 255)) || return 1; done
}
is_iface() { [[ "$1" =~ ^[A-Za-z0-9_.-]{1,15}$ ]]; }

validate_env() {
  [[ "$ADMIN_USER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || die "ADMIN_USER invalido ou vazio."
  is_port "$ADMIN_SSH_PORT" || die "ADMIN_SSH_PORT invalida."
  [[ "$ADMIN_SSH_PORT" != "22" ]] || die "ADMIN_SSH_PORT nao pode ser 22 (a 22 e do Cowrie)."
  is_port "$NB_WG_PORT" || die "NB_WG_PORT invalida."
  is_ipv4 "$WAZUH_MANAGER_IP" || die "WAZUH_MANAGER_IP invalido ou vazio."
  is_ipv4 "$COWRIE_IP" || die "COWRIE_IP invalido."
  is_iface "$PUBLIC_IFACE" || die "PUBLIC_IFACE invalida ou nao detectada."
  is_iface "$NB_IFACE" || die "NB_IFACE invalida."
  is_iface "$COWRIE_BRIDGE" || die "COWRIE_BRIDGE invalida."
  [[ "$COWRIE_UID" =~ ^[0-9]+$ ]] || die "COWRIE_UID invalido."
  [[ "$COWRIE_DATA" =~ ^/[A-Za-z0-9_./-]+$ ]] || die "COWRIE_DATA precisa ser caminho absoluto simples."
  if ! [[ "$ROLLBACK_MINUTES" =~ ^[0-9]+$ ]] || ((10#$ROLLBACK_MINUTES < 2)); then
    die "ROLLBACK_MINUTES precisa ser >= 2."
  fi
}

# Imprime os UIDs (separados por virgula) dos usuarios que existem na maquina.
uids_of() {
  local name uid out=""
  for name in "$@"; do
    if uid="$(id -u "$name" 2>/dev/null)"; then
      out+="${out:+, }${uid}"
    fi
  done
  printf '%s' "${out:-0}"
}

# ---------------------------------------------------------------- nftables

render_nft() {
  local sys_uids pkg_uids
  # Daemons que resolvem nomes / sincronizam relogio.
  sys_uids="$(uids_of root _apt systemd-resolve systemd-timesync _chrony ntpsec)"
  # Quem baixa pacotes e imagens (apt, dockerd, netbird).
  pkg_uids="$(uids_of root _apt)"

  cat <<EOF
#!/usr/sbin/nft -f
# Gerado por hardening.sh em $(date -u +%Y-%m-%dT%H:%M:%SZ). Nao edite a mao:
# ajuste o .env e rode o script de novo.
flush ruleset

table inet velar {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		# 22 publica -> Cowrie (preserva o IP real do atacante).
		iifname "${PUBLIC_IFACE}" meta nfproto ipv4 tcp dport 22 dnat ip to ${COWRIE_IP}:2222
	}

	chain input {
		type filter hook input priority filter; policy drop;
		iif "lo" accept
		ct state established,related accept
		ct state invalid drop
		icmp type { echo-request, destination-unreachable, time-exceeded } limit rate 10/second accept
		icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, echo-request, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept
		# DHCP/DHCPv6 do provedor.
		udp sport 67 udp dport 68 accept
		udp sport 547 udp dport 546 accept
		# sshd real: so pela NetBird.
		iifname "${NB_IFACE}" tcp dport ${ADMIN_SSH_PORT} accept
		# WireGuard da NetBird (conexao P2P direta).
		udp dport ${NB_WG_PORT} accept
		# Todo o resto (inclusive do container para o host) cai na policy drop.
	}

	chain forward {
		type filter hook forward priority filter; policy drop;
		ct state established,related accept
		ct state invalid drop
		# Entrada de atacantes no Cowrie (ja com DNAT).
		iifname "${PUBLIC_IFACE}" oifname "${COWRIE_BRIDGE}" ip daddr ${COWRIE_IP} tcp dport 2222 ct status dnat accept
		# Qualquer conexao iniciada pelo container: bloqueada e registrada.
		iifname "${COWRIE_BRIDGE}" limit rate 6/minute burst 10 packets log prefix "velar-egress-drop: container " level warn
		iifname "${COWRIE_BRIDGE}" drop
	}

	chain output {
		type filter hook output priority filter; policy drop;
		oif "lo" accept
		ct state established,related accept
		ct state invalid drop
		icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert, mld2-listener-report } accept
		meta skuid 0 meta l4proto { icmp, ipv6-icmp } accept

		# Malha NetBird: so a central Wazuh (registro 1515, eventos 1514).
		oifname "${NB_IFACE}" ip daddr ${WAZUH_MANAGER_IP} tcp dport { 1514, 1515 } accept
		oifname "${NB_IFACE}" limit rate 6/minute burst 10 packets log prefix "velar-egress-drop: mesh " level warn
		oifname "${NB_IFACE}" drop

		# DHCP/DHCPv6.
		udp dport 67 accept
		udp dport 547 accept
		# DNS e NTP: so daemons de sistema.
		meta skuid { ${sys_uids} } meta l4proto { tcp, udp } th dport 53 accept
		meta skuid { ${sys_uids} } udp dport 123 accept
		# Repositorios de pacotes, registro Docker, gerencia/relay NetBird (HTTPS).
		meta skuid { ${pkg_uids} } tcp dport { 80, 443 } accept
		# NetBird: STUN/TURN e candidatos ICE (portas altas) e WireGuard do kernel.
		meta skuid 0 udp dport { 3478, 1024-65535 } accept
		udp sport ${NB_WG_PORT} accept

		limit rate 6/minute burst 10 packets log prefix "velar-egress-drop: host " level warn
	}
}
EOF
}

# ---------------------------------------------------------------- etapas

preflight() {
  local cmd
  for cmd in ip ss nft sshd systemctl systemd-run stat; do
    command -v "$cmd" >/dev/null 2>&1 || [[ "$cmd" == nft ]] ||
      die "comando ausente: $cmd"
  done

  ip link show dev "$PUBLIC_IFACE" >/dev/null 2>&1 || die "interface publica $PUBLIC_IFACE nao existe."
  [[ "$(ip -4 addr show dev "$NB_IFACE" 2>/dev/null)" == *'inet '* ]] ||
    die "interface $NB_IFACE sem IPv4: conecte a NetBird antes (netbird up)."

  id "$ADMIN_USER" >/dev/null 2>&1 || die "usuario $ADMIN_USER nao existe."
  local home
  home="$(getent passwd "$ADMIN_USER" | cut -d: -f6)"
  [[ -s "$home/.ssh/authorized_keys" ]] ||
    die "$home/.ssh/authorized_keys vazio: sem chave, a senha sera desligada e voce perde o acesso."

  if grep -Eiq '^[[:space:]]*Port[[:space:]]' /etc/ssh/sshd_config; then
    die "/etc/ssh/sshd_config tem 'Port' ativo; comente a linha (Port e cumulativo no sshd)."
  fi
  local f
  for f in /etc/ssh/sshd_config.d/*.conf; do
    [[ -e "$f" && "$f" != "$SSHD_DROPIN" ]] || continue
    if grep -Eiq '^[[:space:]]*Port[[:space:]]' "$f"; then
      die "$f define 'Port'; remova para nao abrir uma segunda porta."
    fi
  done

  log "checagens ok: publica=$PUBLIC_IFACE netbird=$NB_IFACE manager=$WAZUH_MANAGER_IP admin=$ADMIN_USER:$ADMIN_SSH_PORT"
}

install_packages() {
  if ! command -v apt-get >/dev/null 2>&1; then
    warn "apt-get ausente; instale nftables e unattended-upgrades manualmente."
    return
  fi
  log "instalando nftables, unattended-upgrades e jq"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -q
  apt-get install -y -q nftables unattended-upgrades jq
  cat >/etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
  command -v nft >/dev/null 2>&1 || die "nft continua ausente apos a instalacao."
}

configure_sysctl() {
  log "aplicando sysctl ($SYSCTL_FILE)"
  cat >"$SYSCTL_FILE" <<'EOF'
# Gerado por hardening.sh (honeypot VELAR).
# Encaminhamento necessario para o DNAT 22 -> container do Cowrie.
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 0
# rp_filter frouxo (2) para nao quebrar rotas da NetBird.
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv4.tcp_syncookies = 1
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
kernel.unprivileged_bpf_disabled = 1
kernel.yama.ptrace_scope = 2
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.suid_dumpable = 0
EOF
  sysctl -q --system >/dev/null || warn "algum sysctl nao foi aceito pelo kernel (verifique 'sysctl --system')."
}

prepare_cowrie_dirs() {
  log "preparando $COWRIE_DATA (dono uid $COWRIE_UID)"
  install -d -m 0750 -o "$COWRIE_UID" -g "$COWRIE_UID" \
    "$COWRIE_DATA" "$COWRIE_DATA/log" "$COWRIE_DATA/lib" \
    "$COWRIE_DATA/lib/downloads" "$COWRIE_DATA/lib/tty"

  # Retencao (docs/especificacao.md, 5.1): 14 dias de log/tty, 30 de downloads.
  cat >/etc/systemd/system/velar-cowrie-retention.service <<EOF
[Unit]
Description=Retencao dos dados do Cowrie (honeypot VELAR)

[Service]
Type=oneshot
ExecStart=/usr/bin/find ${COWRIE_DATA}/log -type f -name 'cowrie.json.*' -mtime +14 -delete
ExecStart=/usr/bin/find ${COWRIE_DATA}/lib/tty -type f -mtime +14 -delete
ExecStart=/usr/bin/find ${COWRIE_DATA}/lib/downloads -type f -mtime +30 -delete
EOF
  cat >/etc/systemd/system/velar-cowrie-retention.timer <<'EOF'
[Unit]
Description=Retencao diaria dos dados do Cowrie

[Timer]
OnCalendar=daily
Persistent=true
RandomizedDelaySec=1h

[Install]
WantedBy=timers.target
EOF
  systemctl daemon-reload
  systemctl enable --now velar-cowrie-retention.timer >/dev/null
}

configure_docker() {
  local src="$SCRIPT_DIR/daemon.json" dst="/etc/docker/daemon.json"
  [[ -f "$src" ]] || die "nao achei $src (rode o script de dentro do repositorio)."
  install -d -m 0755 /etc/docker
  if [[ -f "$dst" ]] && ! cmp -s "$src" "$dst"; then
    cp -a "$dst" "$dst.bak.$(date +%Y%m%d%H%M%S)"
    warn "$dst existente foi salvo em .bak e substituido."
  fi
  install -m 0644 "$src" "$dst"
  if systemctl is-active --quiet docker 2>/dev/null; then
    log "reiniciando o Docker (iptables desligado)"
    systemctl restart docker
  else
    warn "Docker nao esta rodando; $dst vale na primeira inicializacao."
  fi
}

configure_sshd() {
  log "sshd real -> porta $ADMIN_SSH_PORT, so chave, so $ADMIN_USER"
  install -d -m 0755 /etc/ssh/sshd_config.d
  local tmp
  tmp="$(mktemp)"
  cat >"$tmp" <<EOF
# Gerado por hardening.sh (honeypot VELAR). A porta 22 publica e do Cowrie.
Port ${ADMIN_SSH_PORT}
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AuthenticationMethods publickey
AllowUsers ${ADMIN_USER}
MaxAuthTries 3
LoginGraceTime 20
X11Forwarding no
AllowTcpForwarding no
AllowAgentForwarding no
PermitTunnel no
ClientAliveInterval 300
ClientAliveCountMax 2
EOF
  local previous=""
  if [[ -f "$SSHD_DROPIN" ]]; then
    previous="$(mktemp)"
    cp -a "$SSHD_DROPIN" "$previous"
  fi
  install -m 0644 "$tmp" "$SSHD_DROPIN"
  rm -f "$tmp"

  if ! sshd -t; then
    if [[ -n "$previous" ]]; then mv "$previous" "$SSHD_DROPIN"; else rm -f "$SSHD_DROPIN"; fi
    die "sshd -t falhou; configuracao revertida."
  fi
  [[ -z "$previous" ]] || rm -f "$previous"

  # Ubuntu 24.04 usa ativacao por socket (ssh.socket); Debian 12 usa ssh.service.
  if systemctl is-active --quiet ssh.socket 2>/dev/null; then
    systemctl daemon-reload
    systemctl restart ssh.socket
  elif systemctl list-unit-files ssh.service >/dev/null 2>&1; then
    systemctl restart ssh
  else
    systemctl restart sshd
  fi

  local _
  for _ in 1 2 3 4 5; do
    # Sem pipe para grep -q: com pipefail, o SIGPIPE do ss daria falso negativo.
    if [[ -n "$(ss -Hltn "( sport = :${ADMIN_SSH_PORT} )")" ]]; then
      log "sshd escutando na $ADMIN_SSH_PORT (sessoes abertas continuam vivas)"
      return
    fi
    sleep 1
  done
  die "sshd nao abriu a porta $ADMIN_SSH_PORT; verifique 'journalctl -u ssh' pelo console do provedor."
}

apply_firewall() {
  local nft_bin new backup
  nft_bin="$(command -v nft)"
  install -d -m 0700 "$STATE_DIR"
  new="$STATE_DIR/nftables.conf"
  backup="$STATE_DIR/nft-backup.nft"

  render_nft >"$new"
  "$nft_bin" -c -f "$new" || die "ruleset gerado e invalido (nft -c). Nada foi aplicado."

  { echo "flush ruleset"; "$nft_bin" list ruleset; } >"$backup"

  systemctl stop "${ROLLBACK_UNIT}.timer" >/dev/null 2>&1 || true
  systemctl reset-failed "${ROLLBACK_UNIT}.service" >/dev/null 2>&1 || true
  systemd-run --quiet --unit="$ROLLBACK_UNIT" \
    --on-active="${ROLLBACK_MINUTES}min" --timer-property=AccuracySec=1s \
    "$nft_bin" -f "$backup"
  printf '%s\n' "$ADMIN_SSH_PORT" >"$STATE_DIR/admin_ssh_port"

  "$nft_bin" -f "$new"
  log "firewall aplicado. Rollback automatico em ${ROLLBACK_MINUTES} min."
}

confirm() {
  require_root
  local port nft_bin
  nft_bin="$(command -v nft)" || die "nft ausente."
  [[ -f "$STATE_DIR/nftables.conf" && -f "$STATE_DIR/admin_ssh_port" ]] ||
    die "nada para confirmar: rode primeiro './hardening.sh <arquivo.env>'."
  port="$(<"$STATE_DIR/admin_ssh_port")"

  # Prova de que o caminho novo funciona: existe sessao SSH estabelecida na porta administrativa.
  if [[ -z "$(ss -Htn state established "( sport = :${port} )")" ]]; then
    die "nenhuma sessao SSH na porta $port. Conecte por 'ssh -p $port <user>@<ip-netbird>' e rode --confirm de la."
  fi

  systemctl stop "${ROLLBACK_UNIT}.timer" >/dev/null 2>&1 || true
  "$nft_bin" -c -f "$STATE_DIR/nftables.conf"
  if [[ -f /etc/nftables.conf ]]; then
    cp -a /etc/nftables.conf "/etc/nftables.conf.bak.$(date +%Y%m%d%H%M%S)"
  fi
  install -m 0600 "$STATE_DIR/nftables.conf" /etc/nftables.conf
  systemctl enable nftables >/dev/null
  log "confirmado: rollback cancelado e firewall persistente (/etc/nftables.conf + nftables.service)."
}

main() {
  case "${1:-}" in
  -h | --help | "")
    usage
    [[ -n "${1:-}" ]] || exit 1
    ;;
  --confirm)
    confirm
    ;;
  --render)
    [[ -n "${2:-}" ]] || die "uso: $0 --render <arquivo.env>"
    load_env "$2"
    render_nft
    ;;
  *)
    require_root
    load_env "$1"
    preflight
    install_packages
    configure_sysctl
    prepare_cowrie_dirs
    configure_docker
    configure_sshd
    apply_firewall
    cat <<EOF

Proximos passos (dentro de ${ROLLBACK_MINUTES} min):
  1. Abra uma sessao NOVA pela NetBird: ssh -p ${ADMIN_SSH_PORT} ${ADMIN_USER}@<ip-netbird-desta-vps>
  2. Nela, rode: sudo $0 --confirm
  Sem isso o firewall anterior volta sozinho (o sshd continua na ${ADMIN_SSH_PORT}).
  3. Suba o Cowrie: cd cowrie && docker compose up -d
  4. Confira a ACL da NetBird: grupo honeypot -> wazuh-manager, so TCP 1514/1515.
EOF
    ;;
  esac
}

main "$@"
