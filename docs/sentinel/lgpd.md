# Nota de LGPD do laboratório no Sentinel

IP é dado pessoal. Esta nota diz para que o laboratório trata os dados dos
atacantes, o que sai do PC, onde cada dado fica e o que pode ser público.

## Finalidade e base legal

- **Finalidade:** segurança da informação. Estudar ataques reais a um servidor
  SSH de isca, detectar campanhas e produzir indicadores e recomendações de
  defesa.
- **Base legal:** legítimo interesse do controlador em segurança (LGPD, art.
  7º, IX). O tratamento é o mínimo necessário: só eventos de quem se conectou
  sem autorização a um servidor que não oferece serviço a ninguém.
- **Controlador:** a VELAR Cyber (o usuário).
- **Operador:** a Microsoft (Azure Monitor, Microsoft Sentinel e Defender XDR).
  O VirusTotal recebe só hashes de arquivos, que não são dado pessoal.

## O que é enviado e o que não é

| Enviado à tabela do workspace | Nunca enviado |
|---|---|
| IP de origem e rede /24 | senha tentada |
| país e provedor (calculados no PC) | mensagem crua do Cowrie |
| usuário tentado, comando digitado (até 4.096 caracteres) | IP e porta de destino |
| versão do cliente SSH, HASSH, impressão da chave | listas de algoritmos do kex |
| hash, nome e destino de arquivos; URL e URL mascarada | conteúdo de arquivos |
| horário, sessão, duração | eventos dos IPs do próprio usuário (lista de exclusão, aplicada antes de tudo) |

## Onde cada dado fica

| Dado | Onde | Por quanto tempo |
|---|---|---|
| Eventos, com IP completo (`VelarHoneypot_CL`) | workspace no Brasil Sul | 30 dias |
| Veredito do VirusTotal (`VelarHoneypotHash_CL`) | workspace no Brasil Sul | 30 dias |
| Processamento das regras do Sentinel | uma região dos EUA (regra da Microsoft para workspaces fora da Europa e de Israel) | durante o processamento |
| Incidentes e alertas de R1, R2, R3 e R7, sem IP completo | região do Defender do tenant (não há Brasil entre as opções) | 180 dias |
| Alertas de R4 a R6, sem IP completo | tabela `SecurityAlert` do workspace | 30 dias |
| Fila e estado do enviador | PC do usuário, `data/sentinel/` | 15 dias depois do envio |
| Log original | VPS do honeypot | 14 dias |

Nenhuma regra mapeia entidade IP nem Host, e nenhum detalhe do alerta leva o
IP completo. O teste `tests/test_sentinel_regras.py` garante isso nas regras;
no primeiro dia, a conferência dos alertas publicados achou 74 endereços, todos
em /24.

## Acesso

Só o usuário: o workspace está numa assinatura dele, o aplicativo do Entra só
tem permissão de enviar à regra de coleta, e a chave privada do certificado e
a chave do VirusTotal ficam numa pasta do PC que só ele acessa.

## Exclusões

- Na tabela: a retenção de 30 dias apaga sozinha; apagar o grupo de recursos
  apaga tudo na hora ([README](README.md), "Como apagar").
- Um IP específico pode ser expurgado da tabela pela API de purge do Log
  Analytics, se alguém pedir.
- Incidentes e alertas no Defender ficam até 180 dias e a Microsoft não
  documenta como apagá-los antes. Por isso eles nunca levam IP completo.

## O que pode ser público

Só agregados ou redes /24: contagens, países, provedores, hashes, comandos,
técnicas ATT&CK. Nunca IP completo, nem em print: capturas de tela passam pelo
mesmo filtro. Os documentos em `docs/sentinel/` e `docs/casos/` são testados
por `tests/test_sentinel_docs.py`, que falha se aparecer um IP completo fora
das faixas de documentação (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
