# Provedor: Vultr

Status: Vultr é o provedor provável (São Paulo, Regular 1 GB, US$ 7,50/mês;
comparação na seção 6 da especificação). O chamado abaixo é **opcional**: serve
só para ter por escrito que o uso é aceito. Se enviar, registre abaixo a data,
o número do chamado e a resposta do suporte, na íntegra.

## Chamado para o suporte (em inglês)

**Assunto:** Pre-deployment question: SSH honeypot (inbound only) for security research

> Hello,
>
> Before deploying, I'd like to confirm that the following use is acceptable
> under Vultr's Terms of Service and Acceptable Use Policy.
>
> I run a small cybersecurity company and plan to deploy one Cloud Compute
> instance (1 vCPU / 1 GB, Debian 12) as an **SSH honeypot**, using the
> open-source project Cowrie. Its purpose is defensive research: record
> login attempts and commands from attackers and forward those events to our
> own SIEM (Wazuh), so we can study attack patterns and protect our
> production servers.
>
> How it is set up:
>
> - **Inbound only.** Port 22 accepts connections and presents a fake shell.
>   Nothing on the instance scans, probes or connects to third-party systems.
> - **Outbound traffic is blocked by default.** An nftables firewall drops
>   every connection initiated from inside the honeypot container and logs
>   the attempt. The host can only reach DNS, NTP, OS package mirrors and
>   our own SIEM over a private WireGuard mesh. The fake shell's wget/curl
>   cannot reach the internet, so the instance cannot be used for DDoS,
>   spam or downloading malware from third parties.
> - **Isolation.** The honeypot runs in an unprivileged, read-only container
>   with no Linux capabilities. The instance has no credentials for any
>   other system and will be rebuilt from scratch if it is ever compromised.
> - **Abuse handling.** We monitor the instance and will respond to any abuse
>   report within 24 hours.
>
> Questions:
>
> 1. Is running an inbound-only SSH honeypot like this permitted on Vultr?
> 2. Is it acceptable to keep files that attackers upload (e.g. malware
>    samples sent via SCP/SFTP) stored on the instance, for analysis only and
>    never executed or redistributed?
> 3. Are there any conditions or notifications you require from us?
>
> Thank you,
> [nome]
> [empresa / site]

## Resposta do suporte

- Data:
- Número do chamado:
- Resposta (colar na íntegra):
