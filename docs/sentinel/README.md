# Honeypot no Microsoft Sentinel

Laboratório que leva os eventos do honeypot SSH (Cowrie) para o Microsoft
Sentinel, detecta as campanhas com regras KQL mapeadas no MITRE ATT&CK e gera
incidentes para triagem no portal do Defender.
Triagem: [triagem.md](triagem.md). Dados pessoais: [lgpd.md](lgpd.md).

O IP completo do atacante só existe na tabela do workspace. Incidentes,
alertas, comentários, workbook e documentos levam só a rede /24.

## Arquitetura

```
Atacantes ──porta 22──▶ Cowrie (VPS Vultr, saída bloqueada)
                           │  /srv/cowrie/log/cowrie.json (rotação diária 00:00 UTC)
                           │
                 ssh pela NetBird (o honeypot não tem chave nem rota para fora)
                           │
PC do usuário ─────────────┘
  enviador (Agendador de Tarefas, a cada 15 min, só com o usuário logado)
  ├─ lê só o que é novo, do ponto salvo (SQLite em data/sentinel/)
  ├─ tira os IPs do próprio usuário (excluir.txt) e os campos sensíveis
  │  (senha, mensagem, IP de destino)
  ├─ calcula país, provedor (DB-IP local) e a rede /24
  ├─ token do Entra por certificado (chave privada só no PC)
  └─ Logs Ingestion API ──▶ DCR ──▶ workspace (Brasil Sul, 30 dias)
                                     ├─ VelarHoneypot_CL     (eventos)
                                     └─ VelarHoneypotHash_CL (veredito do VirusTotal)
Sentinel
  ├─ regras R1 a R7 (KQL) ──▶ alertas; R1, R2, R3 e R7 viram incidentes no Defender
  ├─ regra de automação: hash da Outlaw ganha a etiqueta e 4 tarefas de triagem
  └─ workbook "Honeypot VELAR" (11 painéis, sem IP completo)
VirusTotal ◀── só o hash do arquivo, nunca o arquivo nem o IP
```

| Regra | Detecta | ATT&CK | Gera |
|---|---|---|---|
| R1 | chave SSH gravada em `authorized_keys` (com `chattr`, também trava de arquivo) | T1098.004, T1222.002 | incidente |
| R2 | o mesmo arquivo, ou o mesmo HASSH com os mesmos comandos, em 3 ou mais IPs no dia | T1078, T1059.004 | incidente |
| R3 | upload por SCP/SFTP ou download com URL | T1105 | incidente |
| R4 | 3 ou mais comandos de reconhecimento na sessão | T1082 | só alerta |
| R5 | 10 ou mais logins do mesmo IP em 2 minutos | T1110.001 | só alerta |
| R6 | login aceito seguido de comando | T1078, T1059.004 | só alerta |
| R7 | enviador vivo e sem pendência, mas nenhum evento do Cowrie em 1 hora | operacional | incidente |

R1 a R3 alertam uma vez por chave (hash ou comando) por dia UTC do evento
(`EventTime`), na execução que recebe a primeira chegada daquele dia, mesmo
atrasada. R4 a R6 dão no máximo um resultado por rede /24 por hora e aparecem no
workbook, não no portal. As mesmas detecções de R1 e R4 existem como regras do Wazuh
(100506 a 100512, em [wazuh/](../../wazuh/README.md)).

## Arquivos

| Caminho | O que é |
|---|---|
| `sentinel/enviador.py` | o enviador agendado (leitura, transformação, fila, envio, pulsação, VirusTotal) |
| `sentinel/azure/implantar.py` | cria, ajusta e apaga os recursos; publica regras e workbook |
| `sentinel/regras/` | as consultas `.kql`, o catálogo, os corpos ARM e as fixtures |
| `sentinel/workbook.py` | o workbook |
| `sentinel/consultar.py` | consulta KQL pelo `az rest`, só leitura, resultado só no terminal |
| `sentinel/gerar-certificado.ps1`, `agendar.ps1`, `verificar.ps1` | certificado, tarefa agendada e conferência dos recursos |

Segredos e configuração ficam em `%USERPROFILE%\.velar-sentinel\` (só o
usuário tem acesso): `config.json`, a chave privada e o certificado, e a chave
do VirusTotal (`virustotal.key`). Nada disso vai para o repositório.

## Como criar

Tudo roda num terminal visível, depois do `az login` feito pelo usuário.
Cada passo de `implantar.py` aceita `--simular`, que mostra os comandos e os
corpos sem executar nada.

1. Conferir a região do Defender do tenant (security.microsoft.com >
   Configurações > Microsoft Defender XDR > Conta) e anotar: ela é fixada uma
   vez e não muda.
2. Gerar o certificado do aplicativo (chave RSA 3072, 180 dias):
   `powershell -ExecutionPolicy Bypass -File sentinel\gerar-certificado.ps1`
3. Criar grupo, workspace, tabelas, Sentinel, DCR, aplicativo e orçamento:
   `python -I sentinel\azure\implantar.py criar --assinatura <id> --cert <cert.pem>`.
   A saída são os valores do `config.json` (nenhum é segredo).
4. Registrar a tarefa agendada:
   `powershell -ExecutionPolicy Bypass -File sentinel\agendar.ps1` (`-Simular` primeiro).
5. Conferir tudo, só leitura:
   `powershell -ExecutionPolicy Bypass -File sentinel\verificar.ps1 -Assinatura <id>`
6. Rodar as fixtures das regras no workspace (só leitura, IPs de documentação):
   `python -I sentinel\regras\fixtures.py`
7. Publicar regras, automação e workbook:
   `python -I sentinel\azure\implantar.py regras --assinatura <id>`.
   Para republicar só o que mudou, `--apenas R4,R5,automacao,workbook`:
   republicar uma regra pode fazê-la rodar na hora e repetir alertas.
8. VirusTotal (opcional): criar a conta e salvar a chave com
   `Get-Clipboard | Set-Content -NoNewline -Encoding ascii "$env:USERPROFILE\.velar-sentinel\virustotal.key"`.
   Sem o arquivo, o passo é pulado.

**Prazo do primeiro dia.** O enviador alcança até 14 dias de atraso: a
retenção do honeypot apaga cada log rotacionado uns 15 dias depois. O dia
17/12/2026 foi enviado na criação, em 17/12, dentro do prazo (o arquivo sairia
da VPS em 01/01/2027).

## Como apagar

1. `python -I sentinel\azure\implantar.py apagar --assinatura <id>` apaga o
   orçamento e o grupo de recursos (workspace, Sentinel, regras, workbook, DCR).
2. Apagar o aplicativo do Entra: `az ad app delete --id <appId>`.
3. Tirar a tarefa: `Unregister-ScheduledTask -TaskName "VELAR honeypot Sentinel"`.
4. Apagar `%USERPROFILE%\.velar-sentinel\` e `data\sentinel\`.

Incidentes e alertas que já foram ao portal do Defender ficam lá por até 180
dias, sem IP completo, e a Microsoft não documenta como apagá-los antes.

## Custos

- Workspace novo com Sentinel: 31 dias de avaliação gratuita (até 10 GB/dia).
- Depois, R$ 50,48 por GB (Pay-as-you-go, Brasil Sul, tarifa de 08/12/2026).
- Volume medido em 18/12/2026: o dia 17/12 inteiro deu 12,2 MB (27 mil
  eventos); nas horas calmas, cerca de 1,8 MB por dia. Isso dá de R$ 3 a
  R$ 18 por mês, conforme o volume de ataques.
- Pico em 20/12/2026: de 00:00 a 06:00 UTC chegaram 61,8 mil eventos de 51 IPs
  (10 mil sessões, quase todas com login aceito e um comando). Até as 21:03
  UTC o enviador contou 24,4 MB no dia, perto da cota diária dele. Nesse
  ritmo, um mês custaria cerca de R$ 37, acima do orçamento de R$ 15; o teto
  de 0,03 GB por dia limita o pior caso a uns R$ 45 por mês.
- Proteções: teto diário de 0,03 GB no workspace (no máximo uns R$ 1,51 por
  dia; ao bater, a ingestão para até 22:00 UTC), cota diária própria no
  enviador e orçamento de R$ 15 por mês no grupo do laboratório, com aviso ao
  dono da assinatura.

## Limites

- Só envia com o PC ligado e o usuário logado. Com o PC desligado, nada se
  perde: a execução seguinte continua do ponto salvo, até 14 dias de atraso.
- Se a NetBird do PC pedir login de novo, a leitura falha (a pulsação sai com
  pendência -1) até o usuário entrar; o atraso se recupera sozinho. Uma leitura
  que volta sem nenhum arquivo do Cowrie também conta como falha
  (`LeituraVazia` no registro).
- R7 não dispara com o PC desligado nem com o teto diário atingido: sem
  pulsação, não há do que concluir.
- A R2 conta os IPs dentro de um dia UTC: uma campanha dividida pela meia-noite,
  com menos de 3 IPs em cada dia, não alerta.
- A gestão do Sentinel pelo portal do Azure termina em 31/03/2027; o portal do
  Defender continua e não exige licença E5.
- A API pública do VirusTotal não é para uso comercial: serve ao laboratório e
  ao caso.
