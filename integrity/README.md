# Lacre diário de integridade

Prova que as evidências do honeypot (logs, sessões gravadas e downloads) não
foram alteradas depois de coletadas.

## Como funciona

1. Todo dia às 00:20 UTC, `velar-integrity.timer` roda `velar-integrity.sh seal`.
2. O script calcula o SHA-256 de cada arquivo ainda não lacrado:
   - `cowrie.json.AAAA-MM-DD`, já rotacionado (o Cowrie rotaciona em UTC, no
     primeiro evento depois da meia-noite);
   - `tty/` e `downloads/`, arquivos que não mudam desde antes de hoje.
3. Grava um manifesto em `/var/lib/velar-integrity/manifests/` com os hashes e
   o **hash do manifesto anterior**, formando uma cadeia: apagar ou trocar
   qualquer manifesto quebra a sequência.
4. Escreve uma linha JSON em `/var/log/velar-integrity.json`. O agente Wazuh
   leva essa linha à central pela NetBird (regra 100525, nível 3), e o
   `manifest_sha256` de cada dia fica guardado **fora da VPS**.
5. Também refaz o hash dos arquivos lacrados nos últimos 13 dias. Se algum
   mudou, a linha sai com `"result":"alert"` (regra 100526, nível 12).

Quem tomar o honeypot com root pode calar o passo 5, mas não consegue mudar
o que já chegou à central. A prova está na comparação com a central, não no
host.

## Instalação

Logo depois de subir o Cowrie (fase 1), para lacrar desde o primeiro dia:

```bash
sudo ./integrity/install.sh
sudo systemctl start velar-integrity.service   # primeiro lacre, opcional
```

Lacres feitos antes do agente Wazuh existir também sobem para a central,
porque o `localfile` usa `only-future-events=no`.

## Verificar (por exemplo, antes de usar uma sessão como evidência)

```bash
sudo velar-integrity.sh verify
```

O comando imprime `seq`, o nome e o `manifest_sha256` de cada manifesto, e
termina com erro se a cadeia estiver quebrada ou se algum arquivo existente
não bater com o lacre. Arquivo apagado pela retenção de 14 dias (LGPD) conta
como "removido", não como problema.

Depois, compare cada `manifest_sha256` com o alerta 100525 do mesmo `seq` na
central (Discover: `rule.id:100525`). Se tudo bater, os arquivos são os
mesmos que existiam na data do lacre.

## Preservar uma evidência além dos 14 dias

A retenção apaga os arquivos brutos. Para guardar um caso, antes do prazo
copie para fora da VPS o arquivo, o manifesto que o lacrou e o alerta 100525
correspondente. Com os três, qualquer pessoa refaz a prova com `sha256sum`.
