#!/usr/bin/env bash
# Gera as regras do nftables com o hardening.sh e confere a sintaxe com nft -c,
# sem aplicar nada. Roda num container com NET_ADMIN (rede isolada dele):
#
#   docker run --rm --cap-add NET_ADMIN -v "$PWD:/src:ro" debian:12-slim bash /src/tests/nft.sh

set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

apt-get update -qq >/dev/null
apt-get install -y -qq nftables iproute2 >/dev/null

env_file="$(mktemp)"
cp "$ROOT/hardening/honeypot.env.example" "$env_file"
chmod 600 "$env_file"

rules="$(mktemp)"
bash "$ROOT/hardening/hardening.sh" --render "$env_file" >"$rules"

for want in 'dnat ip to 172.30.22.22:2222' 'policy drop' 'velar-egress-drop: container' \
  'ip daddr 100.64.0.10 tcp dport { 1514, 1515 } accept'; do
  grep -qF -- "$want" "$rules" || { echo "FALHA: regra esperada ausente: $want" >&2; exit 1; }
done
echo "ok    regras esperadas presentes"

nft -c -f "$rules"
echo "ok    nft -c aceitou $(wc -l <"$rules") linhas"
