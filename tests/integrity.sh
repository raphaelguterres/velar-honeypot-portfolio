#!/usr/bin/env bash
# Teste funcional do lacre de integridade. Roda como root num ambiente
# descartavel (container), porque cria /srv/cowrie e /var/lib/velar-integrity:
#
#   docker run --rm -v "$PWD:/src:ro" debian:12-slim bash /src/tests/integrity.sh
#
# Cenarios: cadeia limpa, arquivo de hoje fica para depois, arquivo adulterado
# gera result=alert e verify falha, arquivo apagado conta como removido, troca
# de manifesto quebra a cadeia.

set -Eeuo pipefail
export TZ=UTC

SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/integrity/velar-integrity.sh"
D=/srv/cowrie
M=/var/lib/velar-integrity/manifests
OUT=/var/log/velar-integrity.json

if ! command -v jq >/dev/null 2>&1; then
  apt-get update -qq >/dev/null && apt-get install -y -qq jq >/dev/null
fi

pass=0
check() {
  local desc="$1"
  shift
  if "$@"; then
    echo "ok    $desc"
    pass=$((pass + 1))
  else
    echo "FALHA $desc" >&2
    exit 1
  fi
}
last() { tail -n 1 "$OUT" | jq -r "$1"; }

mkdir -p "$D/log" "$D/lib/tty" "$D/lib/downloads"
echo '{"eventid":"a"}' >"$D/log/cowrie.json.2026-12-15"
echo 'ativo' >"$D/log/cowrie.json"
echo 'sessao1' >"$D/lib/tty/abc123"
echo 'malware' >"$D/lib/downloads/deadbeef"
touch -d "2 days ago" "$D/log/cowrie.json.2026-12-15" "$D/lib/tty/abc123" "$D/lib/downloads/deadbeef"
echo 'de hoje' >"$D/lib/tty/hoje"

bash "$SCRIPT" seal 2>/dev/null
check "lacre 1 sela 3 arquivos (ativo e o de hoje ficam de fora)" [ "$(last .files)" = 3 ]
check "lacre 1 sai ok" [ "$(last .result)" = ok ]
check "lacre 1 abre a cadeia (sem anterior)" [ "$(last .prev_manifest_sha256)" = "" ]

echo '{}' >"$D/log/cowrie.json.2026-12-16"
bash "$SCRIPT" seal 2>/dev/null
check "lacre 2 sela so o arquivo novo" [ "$(last .files)" = 1 ]
first_sha="$(sed -n 1p "$OUT" | jq -r .manifest_sha256)"
check "lacre 2 aponta para o hash do lacre 1" [ "$(last .prev_manifest_sha256)" = "$first_sha" ]

bash "$SCRIPT" seal 2>/dev/null
check "lacre 3 sem novidade sela 0 arquivos" [ "$(last .files)" = 0 ]
check "verify passa com a cadeia limpa" bash -c "bash '$SCRIPT' verify >/dev/null 2>&1"

echo 'adulterado' >"$D/lib/tty/abc123"
rm "$D/log/cowrie.json.2026-12-15"
bash "$SCRIPT" seal 2>/dev/null
check "arquivo adulterado gera result=alert" [ "$(last .result)" = alert ]
check "contagem: 1 alterado, 1 removido" [ "$(last '"\(.altered) \(.missing)"')" = "1 1" ]
check "verify falha com arquivo adulterado" bash -c "! bash '$SCRIPT' verify >/dev/null 2>&1"

printf 'sessao1\n' >"$D/lib/tty/abc123"
check "verify volta a passar com o original restaurado" bash -c "bash '$SCRIPT' verify >/dev/null 2>&1"

m1="$(find "$M" -name '000001-*' | head -n 1)"
chmod 600 "$m1"
echo ' ' >>"$m1"
check "manifesto alterado quebra a cadeia" bash -c "bash '$SCRIPT' verify 2>&1 | grep -q 'CADEIA QUEBRADA'"

echo "integridade: $pass verificacoes ok"
