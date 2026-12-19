# Registro da implantação (fase 1)

Execução real do [roteiro de implantação](implantacao.md), com as diferenças em
relação a ele e o que foi conferido. Horários em UTC.

## Resumo

| Item | Valor |
|---|---|
| Data | 17/12/2026, entre 00:03 e 02:45 UTC (noite de 16/12 em Brasília) |
| Provedor / plano | Vultr, Shared CPU `vc2-1c-1gb` (1 vCPU, 1 GB, 25 GB SSD), São Paulo |
| Custo | US$ 7,50/mês, sem Auto Backups e sem DDoS Protection |
| Sistema | Debian 12 (bookworm), kernel 6.1.0-59 após o `full-upgrade` |
| Acesso | porta 22 pública = Cowrie; sshd real na 22022, só pela NetBird |
| Versão do repositório | `d1ec2cf`, copiada por `git archive` para `/opt/velar-honeypot` (arquivo `.versao`) |
| Componentes | Docker 29.10.2, Compose v5.8.1, NetBird 0.85.1, Cowrie 3.1.12 (digest `c1eb55a0…`) |

## Diferenças em relação ao roteiro

1. **Debian 12, não 13.** A Vultr oferece o Debian 13 como padrão; ficou o 12,
   versão em que o `nft -c` e os testes do projeto foram validados.
2. **Chave SSH dedicada.** Foi criada uma chave só para o honeypot,
   instalada pela senha de root da Vultr uma única vez. Após a etapa 5 o login por senha
   e o login de root ficam desligados (`AllowUsers velar`, só chave). Na conta
   Vultr ficou cadastrada só essa chave.
3. **Nomes na NetBird.** A conta já usa o prefixo `velar-`: grupo de
   administradores `velar-admin` (o roteiro diz `admins`) e grupo novo
   `velar-honeypot` (o roteiro diz `honeypot`). Política criada:
   `VELAR SSH honeypot`, `velar-admin` → `velar-honeypot`, TCP 22022, **um
   sentido só**. A política padrão "All" está desligada; nenhuma política tem
   `velar-honeypot` como origem.
4. **Sem central Wazuh.** A central temporária do SEC-06 foi apagada e ainda não
   há outra. Como o `hardening.sh` exige `WAZUH_MANAGER_IP`, foi usado
   `192.0.2.1` (TEST-NET-1, endereço de documentação, nunca roteado): a
   liberação de saída 1514/1515 não leva a lugar nenhum. A política
   `honeypot-para-wazuh` não foi criada. A etapa 7 do roteiro fica pendente.
5. **Repositório por `git archive`**, não por `git clone`: evita token do GitHub
   na VPS e não leva o `.git`.
6. **Setup key** de uso único, validade de 1 dia, grupo automático
   `velar-honeypot`, colada pelo administrador direto no terminal da VPS (sem
   eco, via `read -s`), nunca em chat.

## Checagens

| Checagem | Resultado |
|---|---|
| `hardening.sh` checagens prévias | ok: `publica=enp1s0 netbird=wt0 admin=velar:22022` |
| `--confirm` por sessão nova pela NetBird (22022) | ok: rollback cancelado, `/etc/nftables.conf` + `nftables.service` habilitado |
| Porta 22 pública | abre e cai no Cowrie (conexão de teste aparece em `cowrie.json` com o IP externo real) |
| Porta 22022 pública | fechada (teste TCP de fora falha) |
| Saída do container | `urlopen('http://example.com')` de dentro do Cowrie falha; linhas `velar-egress-drop` no log do kernel |
| Portas escutando no host | só `sshd` 22022 e o DNS local da NetBird |
| Lacre de integridade | `velar-integrity.timer` ativo |
| Retenção LGPD | `velar-cowrie-retention.timer` ativo |
| **Reinício** | após `systemctl reboot`: `nftables`, `docker`, `netbird` e o Cowrie voltaram sozinhos; 22 pública = Cowrie, 22022 pública fechada, saída do container bloqueada |
| Primeira troca diária do log (00:00 UTC de 18/12) | ok: arquivo antigo `cowrie.json.2026-12-17`, no formato que o painel espera; ao vivo e painel passaram sozinhos para o `cowrie.json` novo, com sessões de depois da meia-noite UTC |
| Sentinel: pausa de duas horas no enviador (18/12, 15:05 a 17:07 UTC) | ok: na volta, uma execução leu e enviou 158 eventos, sem pendência nem erro, e a seguinte enviou mais 9. A tabela foi de 39.535 para 39.704 linhas, todas com `EventId` distinto (0 repetidas). A diferença de 169 é 158 + 9 eventos mais uma pulsação do enviador por execução. As horas da pausa ficaram cheias (15h: 58 eventos, 16h: 95), e os 153 eventos de 15:00 a 17:00 chegaram juntos às 17:09 |

Primeiro acesso real: poucos minutos depois de o Cowrie subir, um robô
(cliente `SSH-2.0-Go`) entrou no shell falso como `ubuntu` com senha de
dicionário e rodou `echo xsec`, teste típico para saber se o shell responde.
Ficou sem saída para a internet.

Observação: depois do boot, `nft list tables` mostra também as tabelas
`ip filter/mangle/nat` criadas pela NetBird (iptables-nft). Isso não abre nada:
no nftables um `drop` em qualquer cadeia base é final, então a política da
tabela `inet velar` continua valendo.

## Acompanhamento ao vivo

Sem central Wazuh, os eventos ficam só na VPS (`/srv/cowrie/log/`). Para ver em
tempo real, há um script em `/home/velar/ao-vivo.sh` (cópia de [`cowrie/ao-vivo.sh`](../cowrie/ao-vivo.sh)) (`tail -F` do
`cowrie.json` formatado com `jq`: conexões, logins, comandos, downloads):

```bash
ssh -t honeypot 'sudo bash /home/velar/ao-vivo.sh'
```

Integração com Grafana Cloud foi descartada por enquanto: a da Vultr só mostra
métricas da máquina, e enviar dados exigiria nova saída no firewall.

Desde 17/12 há também um painel local no PC do administrador, em
[`painel/`](../painel/README.md). Ele mostra de onde vêm os ataques, as sessões
ao vivo e o histórico por IP, e só responde em `127.0.0.1`. Lê o mesmo
`cowrie.json` pelo `ssh` da NetBird e não grava os eventos em disco. O README do
painel explica como abrir e os cuidados de LGPD.

## Laboratório no Microsoft Sentinel (17 a 20/12)

Os eventos também vão do PC ao Microsoft Sentinel. Arquitetura, criação e
custos: [sentinel/README.md](sentinel/README.md). Nada mudou na VPS: o
enviador lê o log pelo mesmo `ssh` da NetBird que o painel usa.

| Quando (UTC) | O que foi feito |
|---|---|
| 18/12, ~01:50 | `az login` do administrador; criados o grupo `rg-velar-honeypot-lab` (Brasil Sul), o workspace com retenção de 30 dias e teto diário de 0,03 GB, as tabelas `VelarHoneypot_CL` e `VelarHoneypotHash_CL`, o Sentinel, a regra de coleta e o aplicativo do Entra só com certificado (até 15/06/2027) e só com permissão de enviar à regra de coleta |
| 18/12, ~01:52 | Primeiro envio: 27.151 eventos (dia 17/12 inteiro), todos com `EventId` distinto, nenhum descartado pela regra de coleta |
| 18/12, 02:11 | Tarefa agendada "VELAR honeypot Sentinel" a cada 15 minutos, com o administrador logado; primeira execução sem erro |
| 18/12, ~02:20 | Orçamento de R$ 15 por mês no grupo do laboratório (o da assinatura nasceria estourado com o gasto do SEC-06); orçamento órfão do SEC-06 apagado |
| 18/12, 02:33 | Regras R1 a R3 e automação da Outlaw publicadas; na primeira execução, 10 incidentes, dois deles da Outlaw, com a etiqueta e as tarefas |
| 18/12, ~03:10 | Regras R4 a R7 e workbook "Honeypot VELAR" publicados |
| 18/12, 03:25 | Consulta de hashes no VirusTotal ligada no enviador; espera a chave do administrador |
| 19/12, 21:55 | Triagem dos dois incidentes da Outlaw de 17/12 (no Defender, 5 e 7): fechados como True Positive, comentário só com /24, contagens e hash |
| 19/12, ~21:57 | Conferido no portal do Defender: o Defender XDR guarda os dados em repouso nos **EUA** (fora do Brasil, como previsto; por isso os incidentes só levam /24). O workspace `law-velar-honeypot-lab` está conectado como principal, em `brazilsouth` |
| 19/12, 22:47 | Regras R1 a R3 republicadas com a correção do dia do evento: a consulta olha 14 dias de chegadas (antes, 2) e dá um alerta por chave por dia do evento, mesmo que o dia chegue atrasado. A publicação não recria o alerta de 18/12 que faltou |
| 19/12, 23:15 | Correção do enviador na main: leitura sem nenhum arquivo do Cowrie falha como `LeituraVazia`, em vez de contar como leitura feita |
| 20/12, 19:03 | Enviador volta a ler a VPS depois de 12 horas sem conexão e para na cota diária própria (24,4 MB e 63.728 eventos no dia UTC); às 21:03 a fila tinha 13,5 mil eventos. A cota é por dia UTC |
| 20/12 | Cópia pública (`velar-honeypot-portfolio`) sincronizada com o painel, o Sentinel e o caso Outlaw, sem IPs reais nem dados da conta |

Conferências feitas: as fixtures de cada regra rodaram no próprio Sentinel
(10 de 10 certas, só com IPs de documentação); todas as 11 consultas do
workbook rodam; o texto dos alertas publicados tem 74 endereços, todos em /24,
nenhum IP completo.

## Ocorrências

| Quando (UTC) | O que houve | Resolução |
|---|---|---|
| 17/12, ~17:03 | A NetBird do PC do administrador pediu login de novo (`netbird status`: `NeedsLogin`). O ao vivo caiu com `client_loop: send disconnect: Connection reset`, e o PC deixou de alcançar a porta 22022. O honeypot seguiu no ar e gravando. | Por volta das 18:26: `netbird up` no PC, com o login SSO feito pelo administrador; ao vivo e painel reabertos. Nada mudou na VPS. |
| 19/12, ~21:40 | O portal do Defender recusou a conta Microsoft pessoal pelo endereço padrão (`AADSTS500200`). | Entrar por `security.microsoft.com/?tid=<ID do diretório>`; o ID sai de `az account show --query tenantId`. |
| 19/12, 19:33 a 22:56 | A NetBird do PC estava pedindo login (`NeedsLogin`, conferido às 22:39) e o enviador falhou 27 vezes com `SemConexao`. Às 20:26 uma execução registrou "ok" com 0 linhas sem ter chegado à VPS. | A leitura voltou às 23:00 e enviou cerca de 75,5 mil eventos, do ponto salvo, até as 06:18 de 20/12. A execução "ok" sem leitura virou erro (PR 10); a posição salva não mudou, então nada se perdeu. |
| 20/12, 06:27 a 18:56 | Nova queda de conexão com a VPS: 101 execuções com `SemConexao` e nenhum evento lido. | A conexão voltou às 19:03 e o enviador leu 16.855 linhas do ponto salvo. O envio parou na cota diária, com a fila para o próximo dia UTC. |

Se o ao vivo ou o painel caírem de novo com `Connection reset`, o primeiro passo é
`netbird status` no PC.

## Pendências

- Etapa 7 (agente Wazuh) quando houver central; então trocar
  `WAZUH_MANAGER_IP` em `/root/honeypot.env`, rodar o `hardening.sh` de novo e
  criar a política NetBird `velar-honeypot` → central, TCP 1514/1515.
- Remover do `/root/.ssh/authorized_keys` da VPS a chave pessoal antiga, que a
  Vultr instalou no deploy (sem efeito hoje, porque o root não entra por SSH).
- Sentinel: salvar a chave do VirusTotal.
- O enviador parou duas vezes em 24 h (19 e 20/12) por falta de conexão com a
  VPS. A primeira foi a NetBird do PC pedindo login; ver se o PC pode manter o
  login.
- Opcional: alerta no Zabbix se o honeypot cair.
