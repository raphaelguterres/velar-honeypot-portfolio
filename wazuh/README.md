# Wazuh: agente e regras do honeypot

| Arquivo | Onde vai |
|---|---|
| `agent/ossec-localfile.xml` | Agente na VPS do honeypot: blocos para o `/var/ossec/etc/ossec.conf` |
| `rules/cowrie_rules.xml` | Central: `/var/ossec/etc/rules/cowrie_rules.xml` |
| `samples/cowrie-samples.json` | Amostras do Cowrie (uma linha JSON por evento) para o `wazuh-logtest` |
| `samples/kernel-samples.log` | Amostras do log do kernel com o prefixo do nftables |

Todas as amostras usam IPs de documentação (RFC 5737) e hashes fictícios.

## Por que não há decoder próprio

O agente lê o `cowrie.json` com `<log_format>json</log_format>`. Toda linha
que começa com `{"` cai no decoder JSON nativo do Wazuh (`json`, com
`JSON_Decoder`), que já extrai todos os campos do Cowrie (`eventid`,
`src_ip`, `username`, `password`, `input`, `url`, `shasum`…). Um decoder
próprio na raiz com o mesmo `prematch` não seria avaliado antes do nativo, e
um decoder filho não muda o nome usado em `decoded_as`. Por isso a
"decodificação" do projeto é a regra-base **100500** (`decoded_as json` +
`eventid` começando com `cowrie.`), da qual todas as outras dependem.

Consequência para a fase 3: o IP do atacante fica em `data.src_ip`, não no
campo estático `srcip`. O script de active response precisa ler
`data.src_ip` do alerta (o Wazuh 4.x entrega o alerta completo em JSON no
stdin do script).

## Regras

| ID | Nível | Evento | Observação |
|---|---|---|---|
| 100500 | 0 | qualquer `cowrie.*` | base, não gera alerta |
| 100501 | 3 | `cowrie.login.failed` | volume alto; reavaliar após 7 dias |
| 100502 | 8 | `cowrie.login.success` | |
| 100503 | 8 | `cowrie.command.input` | |
| 100504 | 12 | `cowrie.session.file_download` | raro com o egress bloqueado (o download falha) |
| 100505 | 12 | `cowrie.session.file_upload` | SCP/SFTP; funciona mesmo sem egress |
| 100510 | 6 | 10× 100501 do mesmo `src_ip` em 120 s | correlação de força bruta |
| 100520 | 7 | kernel: `velar-egress-drop: container` | atacante tentando sair de dentro do Cowrie |
| 100521 | 12 | kernel: `velar-egress-drop: host` ou `mesh` | sinal de comprometimento do host |
| 100525 | 3 | lacre diário de integridade | guarda na central o `manifest_sha256` de cada dia ([integrity/](../integrity/README.md)) |
| 100526 | 12 | lacre com `result: alert` | evidência alterada, nome suspeito ou cadeia quebrada |

## Teste com `wazuh-logtest` (na central, depois de instalar as regras)

```bash
sudo /var/ossec/bin/wazuh-logtest < samples/cowrie-samples.json
sudo /var/ossec/bin/wazuh-logtest < samples/kernel-samples.log
sudo /var/ossec/bin/wazuh-logtest < samples/integrity-samples.json
```

Resultado esperado, linha a linha:

| Linha | Evento | Regra esperada | Nível |
|---|---|---|---|
| 1 (cowrie) | `session.connect` | 100500 | 0 |
| 2–11 | `login.failed` (10× do mesmo IP) | 100501; a correlação 100510 dispara numa das últimas | 3 / 6 |
| 12 | `login.success` | 100502 | 8 |
| 13 | `command.input` | 100503 | 8 |
| 14 | `session.file_download` | 100504 | 12 |
| 15 | `session.file_upload` | 100505 | 12 |
| 16 | `session.closed` | 100500 | 0 |
| 1 (kernel) | egress do container | 100520 | 7 |
| 2 (kernel) | egress do host | 100521 | 12 |
| 1 (integrity) | lacre ok | 100525 | 3 |
| 2 (integrity) | lacre com arquivo alterado | 100526 | 12 |

Se a linha 1 do kernel não cair na 100520, veja na saída do logtest qual
decoder foi usado: no journald o formato da linha muda, e talvez seja preciso
ajustar o `<match>`.
