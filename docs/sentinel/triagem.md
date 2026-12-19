# Triagem dos incidentes do honeypot

Roteiro de N1 para os incidentes e alertas do laboratório no Sentinel. A
triagem é feita pela pessoa no portal do Defender (security.microsoft.com >
Incidentes), com as consultas abaixo em Investigação e resposta > Busca
avançada, ou pelo `sentinel/consultar.py` no PC.

**Regra de ouro.** Incidente, alerta, comentário e tarefa ficam 180 dias no
Defender, fora do Brasil. Neles, só rede /24 (por exemplo, `203.0.113.0/24`)
ou o identificador da sessão. O IP completo fica só na tabela
`VelarHoneypot_CL`: pode ser consultado, nunca copiado para o incidente.

Tudo aqui é honeypot: não há sistema real afetado. A pergunta da triagem não é
"fomos comprometidos?", e sim "o que este atacante fez, e isso é novo?".

## Consultas de apoio

Do hash do incidente aos IPs da tabela (o resultado fica na tela, não vai para
o incidente):

```kql
VelarHoneypot_CL
| where FileSha256 == "<hash>"
| summarize Sessoes = dcount(SessionId) by SrcIp, SrcNet, Country, AsnLabel
```

O que uma sessão fez, em ordem:

```kql
VelarHoneypot_CL
| where SessionId == "<sessão>"
| summarize arg_min(TimeGenerated, *) by EventId
| project EventTime, EventType, Username, Command, DestFile, FileSha256, UrlMasked
| sort by EventTime asc
```

Veredito do VirusTotal de um hash:

```kql
VelarHoneypotHash_CL
| where FileSha256 == "<hash>"
| summarize arg_max(LookupTime, *) by FileSha256
| project VtMalicious, VtSuspicious, VtUndetected, VtLabel, VtFirstSeen, NotFound
```

## R1: persistência por chave SSH

1. Abrir a entidade FileHash. O hash da Outlaw
   (`a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2`) já vem
   com a etiqueta **Outlaw** e as 4 tarefas da automação.
2. Conferir o veredito no VirusTotal (consulta acima). Hash sem veredito: anotar
   como chave nova.
3. Nos detalhes do alerta: redes de origem, quantos IPs e sessões, usuários,
   comandos de reconhecimento, se houve `chattr` (T1222.002).
4. Abrir uma sessão e conferir a sequência: reconhecimento, troca da chave,
   trava com `chattr`.
5. Classificar e fechar (ver "Como classificar").

## R2: campanha em vários IPs

1. Ver o tipo da chave nos detalhes: `arquivo` (mesmo hash) ou `comandos`
   (mesmo HASSH com a mesma sequência).
2. Contar redes, países e provedores: muitas redes de um provedor só costumam
   ser uma botnet em VPS alugadas.
3. Se o hash também gerou R1 ou R3, citar os números desses incidentes no
   comentário: são o mesmo ator.

## R3: transferência de arquivo

1. Upload (SCP/SFTP) ou download com URL? A URL com host IP aparece só
   mascarada (`UrlMasked`); a entidade URL leva só nome de host.
2. Conferir o hash no VirusTotal. `NotFound` quer dizer que ninguém enviou o
   arquivo ainda: anotar como indicador novo. Nunca baixar nem executar o
   arquivo.
3. O egress do honeypot é bloqueado: download por URL quase sempre falha
   (`file_download.failed`). Isso é esperado, não é falha do sensor.

## R7: sensor silencioso

Este é operacional, não ataque.

1. No PC: `ssh honeypot` funciona? Se a NetBird pedir login, o usuário entra.
2. Na VPS, pela NetBird: o contêiner do Cowrie está de pé e o log está
   crescendo?
3. Se o Cowrie caiu, subir de novo e registrar a causa no registro da
   implantação. Classificar como **True positive > Other** (falha do sensor) e
   fechar com a causa no comentário.

## R4 a R6 (só alertas)

Não viram incidente: aparecem no workbook e na tabela `SecurityAlert`.

```kql
SecurityAlert
| where AlertName startswith "VELAR HP"
| summarize arg_max(TimeGenerated, *) by SystemAlertId
| summarize Alertas = count() by AlertName, bin(TimeGenerated, 1d)
```

Um pico de R5 (tentativa de senhas) ou de R6 (login seguido de comando) num
dia é o sinal para procurar campanha nova em R2.

## Como classificar

Nomes como aparecem no portal do Defender (classificação > determinação):

| Situação | Classificação |
|---|---|
| Ataque real contra o honeypot (R1, R2, R3) | True positive > Malicious user activity |
| Teste do próprio usuário (IP fora da lista de exclusão) | Informational, expected activity > Security test |
| Sensor parado (R7) | True positive > Other, com a causa no comentário |
| Regra disparou sem o comportamento | False positive > Not malicious, e abrir a correção da regra |

**O que comentar:** redes /24, sessão, hash, técnicas, veredito do VirusTotal
e ligação com outros incidentes. Nunca IP completo, senha nem a chave pública
inteira.

**Quando fechar:** depois de conferir o hash, ligar a campanha e registrar o
que é novo. Sem fato novo, fechar no mesmo dia.

## Modelo de relatório semanal

```
Semana de DD/MM a DD/MM

Volume: N sessões, N IPs distintos, N redes /24, N países.
Incidentes: N abertos, N fechados; tempo mediano até a primeira ação e até fechar.
Campanhas: <hash ou HASSH>, N IPs, N redes, veredito do VirusTotal, técnicas.
Novidades: hashes sem veredito, chaves novas, comandos novos.
Saúde do envio: pulsações, leituras que falharam, atraso p95.
Ações: regras ajustadas, indicadores registrados.
```

Os números saem do workbook "Honeypot VELAR".
