#!/usr/bin/env bash
# Lacre diario de integridade das evidencias do honeypot.
#
#   velar-integrity.sh seal            # rodado pelo timer (00:20 UTC)
#   velar-integrity.sh verify [dir]    # confere a cadeia e os arquivos
#
# seal: calcula o SHA-256 de cada arquivo de evidencia ainda nao lacrado
# (cowrie.json rotacionado, sessoes tty, downloads), grava um manifesto
# encadeado ao anterior e escreve UMA linha JSON em $OUT_LOG. O agente Wazuh
# leva essa linha para a central pela NetBird: o hash de cada manifesto fica
# guardado fora da VPS, onde quem tomar o honeypot nao consegue reescrever.
#
# verify: refaz a cadeia de manifestos e o hash de cada arquivo. Arquivo
# ausente conta como "removido" (retencao de 14 dias da LGPD), nao como
# adulterado. Compare os manifest_sha256 impressos com os alertas 100525 da
# central: e essa comparacao que prova que nada foi trocado.
#
# Variaveis (opcionais): COWRIE_DATA (/srv/cowrie), STATE_DIR
# (/var/lib/velar-integrity), OUT_LOG (/var/log/velar-integrity.json),
# RECHECK_DAYS (13).

# Os filtros do jq usam $variaveis do proprio jq entre aspas simples.
# shellcheck disable=SC2016

set -Eeuo pipefail
umask 077
export LC_ALL=C TZ=UTC

COWRIE_DATA="${COWRIE_DATA:-/srv/cowrie}"
STATE_DIR="${STATE_DIR:-/var/lib/velar-integrity}"
OUT_LOG="${OUT_LOG:-/var/log/velar-integrity.json}"
RECHECK_DAYS="${RECHECK_DAYS:-13}"
MANIFEST_DIR="$STATE_DIR/manifests"
SEALED_LIST="$STATE_DIR/sealed.list"
SCRIPT_NAME="velar-integrity"

log() { printf '[%s] %s\n' "$SCRIPT_NAME" "$*" >&2; }
die() {
  log "ERRO: $*"
  exit 1
}

sha256_of() { sha256sum -- "$1" | cut -d' ' -f1; }

# Nomes vem de dentro do honeypot (o atacante influencia tty/ e downloads/).
# So lacramos nomes simples; o resto vira alerta em vez de entrar no JSON.
safe_name() { [[ "$1" =~ ^[A-Za-z0-9._-]{1,200}$ ]]; }

# Lista, um por linha, os arquivos de evidencia candidatos a lacre:
# cowrie.json ja rotacionado (o ativo ainda esta sendo escrito) e arquivos de
# tty/ e downloads/ que nao mudam desde antes de hoje 00:00 UTC.
list_candidates() {
  local f
  for f in "$COWRIE_DATA"/log/cowrie.json.[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]; do
    [[ -f "$f" ]] && printf '%s\n' "$f"
  done
  local d
  for d in "$COWRIE_DATA/lib/tty" "$COWRIE_DATA/lib/downloads"; do
    [[ -d "$d" ]] || continue
    find "$d" -maxdepth 1 -type f ! -newermt "today 00:00" -print
  done
}

last_manifest() {
  local m
  m="$(find "$MANIFEST_DIR" -maxdepth 1 -type f -name '*.json' -printf '%f\n' 2>/dev/null | sort | tail -n 1)"
  [[ -n "$m" ]] && printf '%s\n' "$MANIFEST_DIR/$m"
}

emit() {
  # Uma linha por execucao; o agente le com log_format json.
  jq -cn "$@" >>"$OUT_LOG"
}

# Rehash dos arquivos dos manifestos recentes: detecta troca no proprio host
# (o atacante com root pode calar isto, por isso a ancora e a central).
recheck_recent() {
  local altered=0 missing=0 m path want got
  while IFS= read -r m; do
    while IFS=$'\t' read -r path want; do
      if [[ ! -f "$path" ]]; then
        missing=$((missing + 1))
        continue
      fi
      got="$(sha256_of "$path")"
      if [[ "$got" != "$want" ]]; then
        altered=$((altered + 1))
        log "ALTERADO: $path (lacre $want, agora $got)"
      fi
    done < <(jq -r '.files[] | [.path, .sha256] | @tsv' "$m")
  done < <(find "$MANIFEST_DIR" -maxdepth 1 -type f -name '*.json' -mtime "-$RECHECK_DAYS" | sort)
  printf '%s %s\n' "$altered" "$missing"
}

seal() {
  [[ $EUID -eq 0 ]] || die "rode como root (os arquivos do Cowrie sao do uid 999)."
  command -v jq >/dev/null 2>&1 || die "jq ausente (apt-get install jq)."
  install -d -m 0700 "$STATE_DIR" "$MANIFEST_DIR"
  touch "$SEALED_LIST"
  [[ -e "$OUT_LOG" ]] || install -m 0640 /dev/null "$OUT_LOG"

  exec 9>"$STATE_DIR/.lock"
  flock -n 9 || die "outra execucao em andamento."

  local prev prev_sha="" seq=1 chain_ok=true
  prev="$(last_manifest || true)"
  if [[ -n "$prev" ]]; then
    prev_sha="$(sha256_of "$prev")"
    seq=$(($(jq -r '.seq' "$prev") + 1))
    # O ultimo lacre registrado precisa bater com o arquivo no disco.
    if [[ -f "$STATE_DIR/last_sha256" && "$(<"$STATE_DIR/last_sha256")" != "$prev_sha" ]]; then
      chain_ok=false
      log "CADEIA: manifesto $prev nao bate com o ultimo hash registrado."
    fi
  fi

  local now stamp name tmp skipped=0 count=0 f
  now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  name="$(printf '%06d' "$seq")-$stamp.json"
  tmp="$(mktemp "$STATE_DIR/.files.XXXXXX")"
  trap 'rm -f "$tmp"' RETURN

  while IFS= read -r f; do
    grep -qxF -- "$f" "$SEALED_LIST" && continue
    if ! safe_name "$(basename -- "$f")"; then
      skipped=$((skipped + 1))
      log "nome fora do padrao, nao lacrado: $(basename -- "$f" | head -c 80 | tr -c '[:print:]' '?')"
      continue
    fi
    jq -cn --arg path "$f" --arg sha "$(sha256_of "$f")" \
      --argjson size "$(stat -c %s -- "$f")" --arg mtime "$(date -u -r "$f" +%Y-%m-%dT%H:%M:%SZ)" \
      '{path: $path, size: $size, mtime: $mtime, sha256: $sha}' >>"$tmp"
    count=$((count + 1))
  done < <(list_candidates | sort)

  jq -n --argjson seq "$seq" --arg created "$now" --arg host "$(hostname)" \
    --arg prev "$prev_sha" --slurpfile files "$tmp" \
    '{seq: $seq, created: $created, host: $host, prev_manifest_sha256: $prev, files: $files}' \
    >"$MANIFEST_DIR/$name"
  chmod 0400 "$MANIFEST_DIR/$name"
  jq -r '.files[].path' "$MANIFEST_DIR/$name" >>"$SEALED_LIST"

  local msha altered missing status=ok
  msha="$(sha256_of "$MANIFEST_DIR/$name")"
  printf '%s\n' "$msha" >"$STATE_DIR/last_sha256"
  read -r altered missing < <(recheck_recent)
  if ((altered > 0 || skipped > 0)) || [[ "$chain_ok" != true ]]; then
    status=alert
  fi

  emit --arg result "$status" --argjson seq "$seq" --arg manifest "$name" \
    --arg sha "$msha" --arg prev "$prev_sha" --argjson files "$count" \
    --argjson altered "$altered" --argjson missing "$missing" \
    --argjson skipped "$skipped" --argjson chain_ok "$chain_ok" --arg host "$(hostname)" \
    '{velar_integrity: "seal", result: $result, seq: $seq, manifest: $manifest,
      manifest_sha256: $sha, prev_manifest_sha256: $prev, files: $files,
      altered: $altered, missing: $missing, skipped: $skipped, chain_ok: $chain_ok, host: $host}'
  log "lacre $name: $count arquivo(s), sha256 $msha, status $status"
}

verify() {
  local dir="${1:-$MANIFEST_DIR}" m prev_sha="" bad=0 removed=0 checked=0 path want
  command -v jq >/dev/null 2>&1 || die "jq ausente."
  [[ -d "$dir" ]] || die "diretorio de manifestos nao existe: $dir"
  printf 'seq\tmanifesto\tmanifest_sha256\tarquivos\n'
  while IFS= read -r m; do
    local sha recorded
    sha="$(sha256_of "$m")"
    recorded="$(jq -r '.prev_manifest_sha256' "$m")"
    if [[ "$recorded" != "$prev_sha" ]]; then
      log "CADEIA QUEBRADA em $(basename -- "$m"): esperava prev=$prev_sha, tem $recorded"
      bad=$((bad + 1))
    fi
    while IFS=$'\t' read -r path want; do
      checked=$((checked + 1))
      if [[ ! -f "$path" ]]; then
        removed=$((removed + 1))
      elif [[ "$(sha256_of "$path")" != "$want" ]]; then
        log "ALTERADO: $path"
        bad=$((bad + 1))
      fi
    done < <(jq -r '.files[] | [.path, .sha256] | @tsv' "$m")
    printf '%s\t%s\t%s\t%s\n' "$(jq -r '.seq' "$m")" "$(basename -- "$m")" "$sha" "$(jq '.files | length' "$m")"
    prev_sha="$sha"
  done < <(find "$dir" -maxdepth 1 -type f -name '*.json' | sort)
  log "conferidos $checked arquivo(s): $removed removido(s) pela retencao, $bad problema(s)."
  log "compare a coluna manifest_sha256 com os alertas 100525 na central."
  ((bad == 0))
}

case "${1:-}" in
seal) seal ;;
verify) verify "${2:-}" ;;
*)
  printf 'uso: %s seal | verify [dir-de-manifestos]\n' "$0" >&2
  exit 2
  ;;
esac
