# Especificação: honeypot SSH da VELAR Cyber

Versão 0.1, 16/12/2026. Situação: projeto local, nenhuma VPS criada.

## 1. Objetivo

Colocar no ar um honeypot SSH (Cowrie) numa VPS barata e descartável, separada
da VPS principal, e levar os eventos dele para a central Wazuh da VPS principal
pela malha NetBird. O honeypot serve a três fins:

1. **Inteligência de ameaças**: credenciais testadas, comandos, malware que os
   atacantes tentam baixar, origem dos ataques.
2. **Defesa da VPS principal** (fase 3, opcional): IPs que atacam o honeypot
   entram numa blocklist temporária da VPS principal.
3. **Vitrine** (fase 4): página pública no site com estatísticas agregadas,
   mostrando aos clientes o monitoramento em funcionamento.

Fora do escopo: honeypots de outros protocolos (Telnet, HTTP), alta
disponibilidade, guardar o honeypot a longo prazo (ele é descartável).

## 2. Arquitetura

```
                    Internet (atacantes)
                           │ TCP 22
                           ▼
┌──────────────── VPS honeypot (descartável, 1 vCPU / 1 GB) ─────────────────┐
│  nftables                                                                  │
│   prerouting: eth0 tcp/22 ──DNAT──► 172.30.22.22:2222                       │
│   forward:    só entrada para o Cowrie; saída do container = DROP + log     │
│   output:     DNS, NTP, repositórios (só root/_apt), NetBird,               │
│               Wazuh (1514/1515 via wt0) ; resto DROP + log                  │
│                                                                            │
│  ┌─ Docker (iptables desligado, rede br-cowrie 172.30.22.0/24) ─┐          │
│  │  Cowrie  (uid 999, rootfs só-leitura, cap_drop ALL)           │          │
│  │   └─ /srv/cowrie/log/cowrie.json   /srv/cowrie/lib/{downloads,tty}       │
│  └───────────────────────────────────────────────────────────────┘          │
│                                                                            │
│  wazuh-agent ── lê cowrie.json (log_format json)                           │
│  sshd real: porta 22022, só na interface wt0 (NetBird), só chave           │
│  netbird (wt0) ── peer no grupo "honeypot"                                 │
└──────────────────────────────┬─────────────────────────────────────────────┘
                               │ NetBird (WireGuard), ACL: honeypot → wazuh
                               │ só TCP 1514/1515
                               ▼
┌──────────────── VPS principal (fora deste repositório) ────────────────────┐
│  Wazuh manager (1514/1515 fechadas na internet, abertas só na malha)       │
│   └─ regras 100500–100526 (wazuh/rules/cowrie_rules.xml)                   │
│  Fase 3: lista CDB/blocklist com exceções → nftables da VPS principal      │
│  Fase 4: exportação diária agregada → página pública do site               │
└────────────────────────────────────────────────────────────────────────────┘
```

### 2.1 Decisões de projeto

| Decisão | Motivo |
|---|---|
| VPS separada, outro provedor ou outra conta, sem chave nem rota para a VPS principal | Comprometer o honeypot não pode dar acesso a nada da VELAR. |
| Cowrie em Docker, uid 999, rootfs só-leitura, `cap_drop: ALL`, `no-new-privileges` | Uma fuga do interpretador Python do Cowrie cai num processo sem privilégios, sem poder escrever fora dos volumes. |
| Docker com `"iptables": false`; o nftables é a única autoridade de firewall | O Docker reescreve o iptables e abre portas sem o administrador perceber. Com o nftables controlando tudo, a regra de egress não é contornada. |
| Porta 22 publicada por **DNAT do nftables**, não por `ports:` do Compose | Mantém o IP real do atacante no Cowrie (o `docker-proxy` trocaria pelo IP do gateway) e mantém o firewall num lugar só. |
| Rede do container sem masquerade e forward de saída bloqueado | O honeypot não vira plataforma de ataque, nem por `wget` de um atacante, nem por encaminhamento SSH (`forwarding = false` no Cowrie também). |
| SSH administrativo na 22022, aceito só pela interface `wt0` | A porta administrativa não aparece na internet; só quem está na malha NetBird (grupo admin) chega nela. |
| Egress do host restrito por usuário (`meta skuid`) | Mesmo se alguém fugir do container como uid 999, não tem DNS, HTTP nem nada para fora. |
| Agente Wazuh fala com a central só pela NetBird | Portas 1514/1515 seguem fechadas na internet, como já é na VPS principal. |

### 2.2 Portas e fluxos

| Origem | Destino | Porta | Interface | Regra |
|---|---|---|---|---|
| Internet | Cowrie | TCP 22 → 2222 | pública | aceito (DNAT) |
| Malha NetBird (admins) | sshd real | TCP 22022 | wt0 | aceito |
| Internet | WireGuard NetBird | UDP 51820 | pública | aceito (conexão P2P) |
| Qualquer outra entrada | host | * | * | DROP |
| Container Cowrie | qualquer destino | * | br-cowrie | DROP + log `velar-egress-drop:` |
| Host (root, systemd-resolve, _apt…) | resolvedores | UDP/TCP 53 | pública | aceito |
| Host (root, timesync/chrony) | servidores NTP | UDP 123 | pública | aceito |
| Host (root, _apt) | repositórios, registro Docker, NetBird mgmt | TCP 80/443 | pública | aceito |
| Host (root) | STUN/TURN NetBird | UDP 3478 | pública | aceito |
| Host | Wazuh manager | TCP 1514/1515 | wt0 | aceito |
| Host | qualquer outro peer da malha | * | wt0 | DROP + log |
| Qualquer outra saída | * | * | * | DROP + log |

Observação: o egress para 80/443 não é restrito por domínio (o nftables não
vê nomes). A restrição é por usuário: só `root` e `_apt` saem por essas
portas. Se for preciso apertar mais, a próxima etapa é um proxy de saída com
lista de domínios (apt-cacher-ng ou squid) — fora da fase 1.

### 2.3 Controles fora da VPS (obrigatórios)

1. **ACL da NetBird**: o peer do honeypot fica num grupo `honeypot` com uma
   única política: `honeypot → wazuh-manager`, TCP 1514 e 1515. Nenhuma
   política do grupo `honeypot` para outros grupos. Política `admins →
   honeypot`, TCP 22022, para administração. Sem isso, o firewall local é a
   única barreira, e ele cai junto com um root comprometido.
2. **Chave de setup da NetBird de uso único** e com validade curta, ligada ao
   grupo `honeypot`.
3. **Agente Wazuh com nome e grupo próprios** (`honeypot-cowrie-01`, grupo
   `honeypot`), para que as regras e a fase 3 tratem eventos desse agente como
   não confiáveis.

## 3. Ameaças e riscos

| # | Ameaça / risco | Impacto | Mitigação | Risco residual |
|---|---|---|---|---|
| R1 | Fuga do Cowrie (bug no Python/Twisted) para o container | Atacante executa código como uid 999 no container | uid 999, rootfs só-leitura, `cap_drop: ALL`, `no-new-privileges`, `pids_limit`, limites de memória/CPU; imagem atualizada | Baixo |
| R2 | Fuga do container para o host (bug de kernel/runc) | Root no host do honeypot | Kernel e Docker atualizados (`unattended-upgrades`); VPS descartável: se houver indício, **destruir e recriar**, não limpar | Médio, aceito: a VPS não tem nada de valor |
| R3 | Pivot do honeypot para a malha NetBird / VPS principal | Acesso a outros peers, à central Wazuh | ACL da NetBird (2.3), output do nftables só para 1514/1515 do manager, nenhuma chave da VPS principal no honeypot | Baixo |
| R4 | Ataque à central Wazuh pelo canal do agente (agente comprometido envia mensagens maliciosas, explora bug do `wazuh-remoted`) | Comprometer a central | Manter o manager atualizado; tratar o agente do honeypot como não confiável; comandos remotos e active response desligados nesse agente | Médio, aceito e monitorado |
| R5 | Eventos forjados (root no honeypot injeta logs falsos) | Alertas falsos; na fase 3, bloqueio de IPs inocentes | Regras escopadas no agente/grupo honeypot; fase 3 com lista de exceções, TTL e limite de quantidade (seção 5.3) | Baixo |
| R6 | Honeypot usado como plataforma de ataque (wget, túneis SSH, proxy) | Abuso contra terceiros, denúncia ao provedor, suspensão da conta | `forwarding = false` no Cowrie; container sem masquerade e forward de saída em DROP; log das tentativas e alertas 100520 (container) e 100521 (host) | Baixo |
| R7 | Malware armazenado em `downloads/` | Execução acidental, alarme de antivírus do provedor | Arquivos gravados por uid 999 sem bit de execução; nunca executar na VPS; análise só por hash (VirusTotal etc.) ou em sandbox separada; limite de 10 MB por arquivo; limpeza após 30 dias | Baixo |
| R8 | Disco cheio (logs, tty, downloads) | Honeypot para, agente para de enviar | Rotação diária do Cowrie + limpeza por cron (14 dias de log, 30 de downloads); limite de log do Docker; alerta de disco do Wazuh | Baixo |
| R9 | Fingerprinting do honeypot (banner, chaves que mudam, filesystem padrão) | Atacantes evitam o honeypot; menos dados | Hostname e sensor próprios; chaves de host persistidas no volume; personalizar `honeyfs`/`userdb` numa fase posterior | Aceito |
| R10 | Injeção via campos do atacante (usuário, senha, comando) em painéis e na página pública | XSS no site, quebra de dashboards | Todo campo vindo do Cowrie é texto não confiável: escapar na renderização; a página pública só mostra agregados vindos de um JSON gerado no servidor | Baixo |
| R11 | LGPD: IP é dado pessoal; senhas tentadas podem ser credenciais vazadas de pessoas reais | Exposição indevida, risco jurídico/reputacional | Página pública só com agregados ou IPs mascarados em /24; senhas só no top N com frequência mínima e filtro; retenção limitada (seção 6) | Baixo |
| R12 | Termos de uso do provedor proíbem honeypot ou malware armazenado | Suspensão da conta sem aviso | Confirmar os termos **antes** de contratar (pendência do usuário); conta separada sem cobrança de outros serviços | Depende do provedor |
| R13 | Bloqueio automático (fase 3) atinge clientes legítimos (CGNAT, IPs compartilhados) | Clientes sem acesso ao site | Exceções, TTL curto (24 h), só bloquear com evento de nível ≥ 8 ou repetição; revisão semanal | Médio, por isso a fase é opcional |
| R14 | Lock-out do administrador ao aplicar o firewall | Perder acesso à VPS | `hardening.sh` faz checagens prévias e agenda rollback automático em 5 min, desfeito só por `--confirm` numa sessão nova pela NetBird; console do provedor como último recurso | Baixo |

## 4. Fases e critérios de pronto

### Fase 1: honeypot no ar e endurecido

Passos: contratar a VPS (Debian 12 ou Ubuntu 24.04), instalar Docker e
NetBird, entrar na malha com chave de uso único, rodar
`hardening/hardening.sh`, confirmar, subir `cowrie/docker-compose.yml`.

Pronto quando:

- [ ] Termos de uso do provedor revisados, sem cláusula que proíba honeypot.
      O chamado ao suporte é opcional (texto pronto em
      [provedor-vultr.md](provedor-vultr.md)); se for enviado, a resposta fica
      guardada lá.
- [ ] `ssh -p 22 root@<ip-publico>` de fora cai no Cowrie, e o IP de origem
      aparece correto em `cowrie.json`.
- [ ] `nmap -p- <ip-publico>` de fora mostra só a 22 (e a UDP 51820).
- [ ] SSH administrativo só funciona por `ssh -p 22022 <user>@<ip-netbird>`;
      pela internet a 22022 não responde; senha recusada.
- [ ] De dentro do container (`docker exec` não existe na imagem distroless:
      testar com o comando `wget` dentro de uma sessão do Cowrie e com
      `nsenter` no host), nenhuma conexão sai; o log `velar-egress-drop:`
      aparece no kernel.
- [ ] No host, `sudo -u nobody curl https://example.com` falha;
      `apt update` funciona.
- [ ] Do honeypot, `nc -vz <outro-peer-netbird> 22` falha; para o manager
      1514 conecta.
- [ ] `hardening.sh --confirm` executado; o nftables volta após reboot.
- [x] Imagem do Cowrie fixada por digest em `cowrie/docker-compose.yml`
      (Cowrie 3.1.12, `sha256:c1eb55a0…f284`).

### Fase 2: agente e regras no Wazuh

Depende da central recriada a partir do backup (SEC-06, etapa 7).

Pronto quando:

- [ ] Agente `honeypot-cowrie-01` registrado pela NetBird (1515) e ativo
      (`agent_control -l` na central).
- [ ] `wazuh/rules/cowrie_rules.xml` instalado em
      `/var/ossec/etc/rules/` e `wazuh-logtest` com cada linha de
      `wazuh/samples/cowrie-samples.json` retorna a regra e o nível esperados
      (tabela em `wazuh/README.md`).
- [ ] Um login real no Cowrie gera o alerta 100502 no dashboard em menos de
      1 minuto.
- [ ] Bloco `<localfile>` de `wazuh/agent/ossec-localfile.xml` aplicado no
      agente; comandos remotos e active response desligados nesse agente.
- [ ] Volume de alertas de nível 3 avaliado após 7 dias; se poluir, baixar
      100501 para nível 0 e manter só a correlação 100510.
- [ ] Lacre de integridade instalado (`integrity/install.sh`) e alertas
      100525 chegando à central todo dia; `velar-integrity.sh verify` sem
      problemas e com os `manifest_sha256` iguais aos da central.

### Fase 3 (opcional): active response para a VPS principal

O bloqueio **não** acontece no honeypot (bloquear lá esvaziaria o próprio
honeypot). A central Wazuh, ao ver alertas do grupo `honeypot`, alimenta uma
blocklist aplicada na VPS principal.

Desenho:

1. Script de active response executado **no agente da VPS principal**
   (`<location>` = id desse agente), disparado pelas regras 100502, 100503,
   100504, 100505 e 100510. O script lê `data.src_ip` do alerta (o JSON do
   Cowrie usa `src_ip`, não o campo estático `srcip`).
2. O IP vai para um set do nftables com `timeout 24h` na VPS principal.
3. **Lista de exceções** checada antes de bloquear: IPs/redes da VELAR,
   faixa da NetBird (100.64.0.0/10), resolvedores e serviços de monitoramento
   usados pelo site, redes RFC 1918/6598, e um arquivo editável de exceções
   manuais.
4. Limites: no máximo N bloqueios por hora (ex.: 200); acima disso, alerta
   e para de bloquear (protege contra R5).
5. Cada bloqueio gera log auditável; revisão semanal das entradas.

Pronto quando: um IP de teste que faz login no honeypot é bloqueado na VPS
principal em < 2 min, sai do bloqueio após o TTL, e um IP da lista de exceções
nunca é bloqueado (teste automatizado com evento sintético).

### Fase 4: página pública com estatísticas agregadas

1. Um job na **VPS principal** (nunca no honeypot, que não tem rota para lá)
   consulta o Wazuh indexer uma vez por dia e gera um JSON agregado:
   tentativas por dia, top países (GeoIP), top usuários, top senhas com
   frequência mínima, top comandos normalizados, número de amostras de
   malware (só hash truncado e família, se conhecida).
2. IPs só aparecem agregados por /24 (`203.0.113.0/24`) ou nem aparecem.
3. Atraso de pelo menos 24 h (não servir de radar em tempo real).
4. O site renderiza esse JSON escapando todo texto (R10).

Base pronta: `relatorio/gerar.py` já faz a agregação e o mascaramento (redes
/24, senhas com frequência mínima, texto do atacante neutralizado) e aborta se
achar um IPv4 sem máscara na saída. O mesmo script gera o relatório mensal
de ameaças para o portfólio.

Pronto quando: a página está no ar, nenhum IP completo aparece no HTML nem no
JSON público (teste automatizado procurando IPv4 sem máscara), e o JSON é
regenerado diariamente.

## 5. Operação

### 5.1 Retenção (LGPD)

| Dado | Onde | Retenção |
|---|---|---|
| `cowrie.json` bruto | VPS honeypot | 14 dias (cron) |
| Sessões tty | VPS honeypot | 14 dias |
| Downloads (malware) | VPS honeypot | 30 dias; só o hash vai para a central |
| Alertas e eventos | Wazuh (VPS principal) | Política de retenção da central (definir; sugestão 90 dias) |
| Agregados públicos | Site | Indefinida (não têm dado pessoal) |

Base legal sugerida: legítimo interesse (segurança da informação). Registrar
no inventário de tratamento da VELAR. Isto não é parecer jurídico.

### 5.2 Evidências e integridade

Os registros servem para estudo e também como evidência. Para provar que não
foram alterados, `integrity/velar-integrity.sh` lacra todo dia (00:20 UTC) o
SHA-256 de cada log rotacionado, sessão tty e download, num manifesto
encadeado ao anterior. A linha de cada lacre vai para o Wazuh (regra 100525),
e o hash fica guardado fora da VPS. O `verify` refaz a cadeia e os hashes, e a
comparação com a central fecha a prova. Detalhes e como preservar um caso
além dos 14 dias: [integrity/README.md](../integrity/README.md).

### 5.3 Resposta a comprometimento do honeypot

Sinais: alerta 100521 (egress bloqueado no host ou na malha, fora do container), processos
estranhos, agente Wazuh parado, mudança no nftables.

Ação: remover o peer da NetBird e revogar a chave do agente na central;
destruir a VPS; recriar a partir deste repositório. Não tentar limpar.

### 5.4 Atualização

`unattended-upgrades` para o sistema; imagem do Cowrie revisada mensalmente
(atualizar o digest fixado, `docker compose pull && docker compose up -d`).

## 6. Custo

Provedor provável: **Vultr, São Paulo, Cloud Compute Regular 1 GB**
(`vc2-1c-1gb`: 1 vCPU, 1 GB, 25 GB SSD, 1 TB de tráfego), **US$ 7,50/mês**,
cobrado por hora (US$ 0,01/h). Sem Auto Backups (+20%): a VPS é descartável e
se recria a partir deste repositório. IP no Brasil para a vitrine mostrar os
ataques que chegam ao país. Conta separada da VPS principal: uma suspensão por
denúncia não atinge o site nem os clientes.

Comparação (16/12/2026; Vultr e Linode pela API pública oficial, Azure pela
API de preços com IP e disco estimados):

| Opção | US$/mês | Observação |
|---|---|---|
| Linode (Akamai), São Paulo, Nanode 1 GB | 7,00 | alternativa equivalente |
| Vultr, São Paulo, Regular 1 GB | 7,50 | escolhida (provável) |
| Vultr ou Linode fora do Brasil | 5,00 | perde os dados de ataques ao Brasil |
| Azure, Brazil South, B1s | ~17–19 | VM 12,26 + IP e disco |
| Oracle Always Free | 0 | recolhe VMs ociosas; risco de sumir |

Consumo: Cowrie ~150 MB de RAM; o agente Wazuh, ~50 MB. Tráfego de entrada de
um honeypot SSH costuma ficar bem abaixo de 1 TB/mês. Sem outros custos
(NetBird e Wazuh já existem).

## 7. Pendências que dependem do usuário

1. Confirmar a escolha da Vultr (seção 6), criar a conta e ler os termos de
   uso. O chamado ao suporte é opcional.
2. Criar a VPS (Debian 12 ou Ubuntu 24.04, 1 vCPU / 1 GB) e a chave SSH do
   administrador.
3. Na NetBird: criar o grupo `honeypot`, as políticas da seção 2.3 e uma chave
   de setup de uso único.
4. Na central Wazuh (após a recriação SEC-06): gerar a senha/chave de registro
   do agente e informar o IP NetBird do manager.
5. Depois de instalar as regras na central de produção, repetir o
   `wazuh-logtest` (já validado localmente na mesma versão; ver seção 8).

## 8. Validação local (2026-12-16)

Feita em containers no PC do administrador, sem nenhuma VPS:

| Verificação | Como | Resultado |
|---|---|---|
| `hardening.sh` | `shellcheck -x -S style` (koalaman/shellcheck:stable) | limpo, depois de trocar 3 `cmd \| grep -q` por substituição de comando (com `pipefail`, o SIGPIPE dava falso negativo) |
| Regras do nftables | `hardening.sh --render` + `nft -c` no Debian 12 | sintaxe aceita |
| Regras do Wazuh | `wazuh-logtest` no `wazuh/wazuh-manager:4.14.9`, a mesma versão da central | as 18 amostras dispararam a regra e o nível esperados, inclusive a correlação 100510 |
| Lacre de integridade | `velar-integrity.sh` no Debian 12 com arquivos simulados; shellcheck | 3 lacres encadeados verificaram limpo; arquivo adulterado gerou `result: alert`; log apagado contou como removido; troca de um manifesto quebrou a cadeia; regras 100525 (nível 3) e 100526 (nível 12) conferidas no `wazuh-logtest` |
| Cowrie | `docker compose up` com o digest fixado e um "atacante" via SSH | sobe com `read_only` e `cap_drop: ALL`; grava `cowrie.json` com `eventid`, `username`, `password`, `input` e `src_ip`, os campos que as regras usam |

Desde o mesmo dia, essas verificações rodam a cada commit no GitHub Actions
(`.github/workflows/testes.yml`, detalhes em `tests/README.md`): as regras do
Wazuh são testadas como código, com a regra esperada de cada amostra
versionada em `wazuh/samples/expected/`.

Ainda não coberto, e só verificável na VPS: o DNAT da 22 e o bloqueio de
saída na prática (critérios da fase 1), o registro do agente pela NetBird e
o alerta chegando ao dashboard (fase 2).
