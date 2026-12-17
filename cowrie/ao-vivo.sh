#!/bin/bash
# Mostra os eventos do Cowrie em tempo real, uma linha por evento.
# Ctrl+C para sair.
LOG=/srv/cowrie/log/cowrie.json
echo "Ataques ao honeypot em tempo real (Ctrl+C para sair). Horario UTC."
echo
tail -n 20 -F "$LOG" 2>/dev/null | jq --unbuffered -r '
  def hora: (.timestamp[11:19]);
  if .eventid == "cowrie.session.connect" then "\(hora)  CONEXAO     \(.src_ip)"
  elif .eventid == "cowrie.client.version" then "\(hora)  CLIENTE     \(.src_ip)  \(.version)"
  elif .eventid == "cowrie.login.failed" then "\(hora)  LOGIN FALHOU \(.src_ip)  \(.username) / \(.password)"
  elif .eventid == "cowrie.login.success" then "\(hora)  LOGIN OK    \(.src_ip)  \(.username) / \(.password)"
  elif .eventid == "cowrie.command.input" then "\(hora)  COMANDO     \(.src_ip)  $ \(.input)"
  elif .eventid == "cowrie.session.file_download" then "\(hora)  DOWNLOAD    \(.src_ip)  \(.url // .outfile)"
  elif .eventid == "cowrie.session.file_upload" then "\(hora)  UPLOAD      \(.src_ip)  \(.filename // .outfile)"
  elif .eventid == "cowrie.session.closed" then "\(hora)  SAIU        \(.src_ip)  (\(.duration // "?")s)"
  else empty end'
