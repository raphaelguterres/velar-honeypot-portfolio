# velar-honeypot

[![testes](https://github.com/raphaelguterres/velar-honeypot-portfolio/actions/workflows/testes.yml/badge.svg)](https://github.com/raphaelguterres/velar-honeypot-portfolio/actions/workflows/testes.yml)

> Cópia pública do repositório de operação. Endereços, nomes de máquina e
> detalhes de acesso do ambiente real foram retirados ou trocados; o código,
> as regras, os testes e a documentação são os mesmos.

Honeypot SSH (Cowrie) da VELAR Cyber numa VPS barata e descartável, com os
eventos indo para a central Wazuh pela malha NetBird. Especificação completa,
riscos e critérios de pronto: [docs/especificacao.md](docs/especificacao.md).
Passo a passo de instalação: [docs/implantacao.md](docs/implantacao.md).
Registro da implantação real (17/12/2026): [docs/registro-implantacao.md](docs/registro-implantacao.md).

![Arquitetura da fase 1: atacantes na porta 22 caem no Cowrie isolado, saída bloqueada pelo nftables, administração só pela NetBird](docs/arquitetura.svg)

## Estrutura

| Pasta | Conteúdo |
|---|---|
| `cowrie/` | `docker-compose.yml` (Cowrie sem root, rootfs só-leitura) e `cowrie.cfg` mínimo com saída JSON |
| `hardening/` | `hardening.sh` (sshd só na NetBird, nftables com egress bloqueado), `daemon.json` do Docker, `honeypot.env.example` |
| `wazuh/` | trecho do `ossec.conf` do agente, regras 100500–100526 e amostras para `wazuh-logtest` ([detalhes](wazuh/README.md)) |
| `relatorio/` | gerador do relatório mensal de ameaças, com mascaramento LGPD ([detalhes](relatorio/README.md)) |
| `tests/` | testes em container, rodados a cada commit pelo GitHub Actions ([detalhes](tests/README.md)) |
| `integrity/` | lacre diário de integridade das evidências, com hash encadeado e âncora no Wazuh ([detalhes](integrity/README.md)) |

## Instalação (fase 1, resumo)

Na VPS nova (Debian 12 ou Ubuntu 24.04), como root, pelo console ou SSH:

1. Instale o Docker com o plugin Compose e a NetBird; conecte a NetBird com a
   chave de setup de uso único do grupo `honeypot`.
2. Clone este repositório, copie `hardening/honeypot.env.example` para
   `/root/honeypot.env` (`chmod 600`) e preencha.
3. `sudo ./hardening/hardening.sh /root/honeypot.env`
4. Em até 5 minutos, numa sessão **nova** pela NetBird
   (`ssh -p 22022 <user>@<ip-netbird>`): `sudo ./hardening/hardening.sh --confirm`.
   Sem isso o firewall anterior volta sozinho.
5. `cd cowrie && docker compose up -d`
6. `sudo ./integrity/install.sh` (lacre diário das evidências desde o primeiro dia)

A porta 22 pública chega ao Cowrie por DNAT do nftables (não por `ports:` do
Compose): o Docker roda com `"iptables": false` e o IP real do atacante é
preservado. Por isso o Cowrie só fica acessível depois do passo 3.

## LGPD

IP é dado pessoal. Nada de IP completo em material público: só agregados ou
/24. Retenção na VPS: 14 dias de log, 30 de downloads (timer
`velar-cowrie-retention`).
