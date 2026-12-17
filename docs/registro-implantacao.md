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

## Pendências

- Etapa 7 (agente Wazuh) quando houver central; então trocar
  `WAZUH_MANAGER_IP` em `/root/honeypot.env`, rodar o `hardening.sh` de novo e
  criar a política NetBird `velar-honeypot` → central, TCP 1514/1515.
- Remover do `/root/.ssh/authorized_keys` da VPS a chave pessoal antiga, que a
  Vultr instalou no deploy (sem efeito hoje, porque o root não entra por SSH).
- Opcional: alerta no Zabbix se o honeypot cair.
