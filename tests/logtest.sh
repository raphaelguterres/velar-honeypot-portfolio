#!/usr/bin/env bash
# Testa as regras do Wazuh contra as amostras, na mesma versao da central.
#
#   tests/logtest.sh [imagem]      # padrao: wazuh/wazuh-manager:4.14.9
#
# Sobe um wazuh-manager descartavel, instala wazuh/rules/cowrie_rules.xml,
# passa cada arquivo de wazuh/samples/ pelo wazuh-logtest e compara a
# sequencia de regras disparadas com wazuh/samples/expected/<arquivo>.ids.
# Precisa de Docker. Sai com erro se qualquer amostra cair na regra errada.

set -Eeuo pipefail
export MSYS_NO_PATHCONV=1 # Git Bash no Windows: nao converter caminhos do container

IMAGE="${1:-wazuh/wazuh-manager:4.14.9}"
# pwd -W: caminho C:/... no Git Bash do Windows (o docker.exe nao entende /c/...).
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && { pwd -W 2>/dev/null || pwd; })"
NAME="velar-logtest-$$"

# shellcheck disable=SC2329 # chamada pelo trap abaixo
cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

echo "subindo $IMAGE"
docker run -d --name "$NAME" "$IMAGE" >/dev/null

ready=false
for _ in $(seq 1 60); do
  if docker exec "$NAME" pgrep -x wazuh-analysisd >/dev/null 2>&1; then
    ready=true
    break
  fi
  sleep 5
done
[[ "$ready" == true ]] || { echo "wazuh-analysisd nao subiu" >&2; exit 1; }

docker cp "$ROOT/wazuh/rules/cowrie_rules.xml" "$NAME:/var/ossec/etc/rules/cowrie_rules.xml"
docker cp "$ROOT/wazuh/samples" "$NAME:/tmp/samples"
docker exec "$NAME" sh -c '
  chown wazuh:wazuh /var/ossec/etc/rules/cowrie_rules.xml
  : > /var/ossec/logs/ossec.log
  /var/ossec/bin/wazuh-control restart >/dev/null 2>&1 || true'

# Espera o analysisd recarregar; erro de regra aparece no ossec.log.
for _ in $(seq 1 30); do
  log="$(docker exec "$NAME" cat /var/ossec/logs/ossec.log)"
  if [[ "$log" == *"Error loading the rules"* || "$log" == *"CRITICAL"* ]]; then
    printf '%s\n' "$log" | grep -E "ERROR|CRITICAL" >&2
    echo "FALHA: as regras nao carregaram" >&2
    exit 1
  fi
  # O logtest so responde quando o analysisd terminou de carregar as regras.
  if docker exec "$NAME" sh -c 'echo "{}" | timeout 20 /var/ossec/bin/wazuh-logtest 2>&1 | grep -q "Phase 1"'; then
    break
  fi
  sleep 3
done

fail=0
for exp in "$ROOT"/wazuh/samples/expected/*.ids; do
  sample="$(basename "$exp" .ids)"
  got="$(docker exec "$NAME" sh -c "/var/ossec/bin/wazuh-logtest < /tmp/samples/$sample 2>&1" |
    sed -nE "s/^[[:space:]]+id: '([0-9]+)'.*/\1/p")"
  want="$(<"$exp")"
  if [[ "$got" == "$want" ]]; then
    echo "ok    $sample ($(wc -l <<<"$want") evento(s))"
  else
    echo "FALHA $sample" >&2
    diff <(printf '%s\n' "$want") <(printf '%s\n' "$got") | sed 's/^/      /' >&2 || true
    fail=1
  fi
done

exit "$fail"
