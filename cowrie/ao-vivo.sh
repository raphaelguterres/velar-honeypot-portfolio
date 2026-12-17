#!/bin/bash
# Mostra os eventos do Cowrie em tempo real, uma linha por evento.
# Ctrl+C para sair.
LOG=/srv/cowrie/log/cowrie.json
echo "Ataques ao honeypot em tempo real (Ctrl+C para sair). Horario UTC."
echo
tail -n 20 -F "$LOG" 2>/dev/null | jq --unbuffered -r '
  def hora: (.timestamp[11:19]);
  # Cowrie 3.x grava duration_ms (inteiro); versoes antigas gravavam duration (segundos).
  def dur: if .duration_ms then ((.duration_ms / 100 | round) / 10) else (.duration // "?") end;
  if .eventid == "cowrie.session.connect" then "\(hora)  CONEXAO     \(.src_ip)"
  elif .eventid == "cowrie.client.version" then "\(hora)  CLIENTE     \(.src_ip)  \(.version)"
  elif .eventid == "cowrie.login.failed" then "\(hora)  LOGIN FALHOU \(.src_ip)  \(.username) / \(.password)"
  elif .eventid == "cowrie.login.success" then "\(hora)  LOGIN OK    \(.src_ip)  \(.username) / \(.password)"
  elif .eventid == "cowrie.command.input" then "\(hora)  COMANDO     \(.src_ip)  $ \(.input)"
  elif .eventid == "cowrie.session.file_download" then
    if .url then "\(hora)  DOWNLOAD    \(.src_ip)  \(.url)  sha256 \(.shasum[0:12] // "?")"
    else "\(hora)  ARQUIVO     \(.src_ip)  criou \(.destfile // .outfile)  sha256 \(.shasum[0:12] // "?")" end
  elif .eventid == "cowrie.session.file_upload" then "\(hora)  UPLOAD      \(.src_ip)  \(.filename // .outfile)"
  elif .eventid == "cowrie.session.closed" then "\(hora)  SAIU        \(.src_ip)  (\(dur)s)"
  else empty end'
