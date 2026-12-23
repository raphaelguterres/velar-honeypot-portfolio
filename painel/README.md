# Painel local do honeypot

Mostra no PC, ao vivo, de onde o honeypot está sendo atacado: mapa-múndi
pintado pelo número de IPs de cada país, linha do tempo das sessões, totais
do período, técnicas MITRE ATT&CK, listas de países, provedores, usuários, senhas e comandos, um terminal ao vivo com as
mesmas linhas do `cowrie/ao-vivo.sh`, as sessões mais recentes e o
histórico de cada IP. Períodos de 24 h, 7 dias e 14 dias (o que o Cowrie
guarda). Só usa a biblioteca padrão do Python 3.11 ou mais novo.

Nada muda no honeypot: o painel só lê os logs pelo mesmo acesso de
administração (SSH pela NetBird).

## Como abrir

Dois cliques em **Painel do honeypot** na Área de Trabalho, ou:

```powershell
cd C:\workspace\velar-honeypot
python painel\servidor.py
```

O programa abre o navegador sozinho. Deixe a janela do console aberta:
fechá-la encerra o painel e apaga tudo da memória. O console também mostra o
link de acesso daquela execução, caso o navegador não abra.

Requisitos: NetBird ligada neste PC e o alias `honeypot` no `~/.ssh/config`,
como no atalho "Honeypot ao vivo". Os comandos remotos usam `sudo`, porque os
logs do Cowrie são do uid 999; o `ssh` roda com `BatchMode=yes`, então o
`sudo` do usuário no honeypot não pode pedir senha.

Opções: `--porta N` (padrão: uma livre ao acaso), `--host-ssh` (padrão
`honeypot`), `--ssh` (caminho do cliente; padrão o OpenSSH do Windows),
`--bases` (pasta das bases DB-IP) e `--sem-navegador`.

Na tela: clique num país (no mapa ou na lista) para filtrar o resumo, as
listas e as sessões (o mapa continua com todos os países) e de novo para
tirar o filtro; clique numa sessão para ver o histórico daquele IP, com as
50 sessões mais recentes dele (Esc fecha). Os horários aparecem no fuso de Brasília, com o UTC ao passar o
mouse.

A linha do tempo conta as sessões pela hora em que começaram: uma barra por
hora em 24 h, a cada 3 horas em 7 dias e a cada 6 horas em 14 dias. A soma das
barras é o total de sessões do resumo. Passe o mouse, ou use Tab e as setas,
para ver os números de cada barra; "Ver em tabela" mostra todos.

## Etiquetas MITRE ATT&CK

Cada sessão mostra as técnicas vistas nela, com os critérios das regras do
Wazuh (`wazuh/rules/`) e do Sentinel (`sentinel/regras/`):

| Técnica | Quando aparece |
| --- | --- |
| T1110 Força bruta | login recusado |
| T1078 Contas válidas | login aceito pelo honeypot |
| T1059.004 Shell Unix | pelo menos um comando |
| T1082 Descoberta do sistema | 3 ou mais comandos de reconhecimento na sessão |
| T1105 Transferência de ferramentas | envio por SCP/SFTP ou download com URL |
| T1098.004 Chave SSH autorizada | gravação em `authorized_keys` |
| T1222.002 Permissões de arquivo | uso de `chattr` |

Dois casos seguem o Sentinel, mais estrito que o Wazuh: arquivo criado por
redirecionamento (`echo x > y`) não conta como T1105, e só ler o
`authorized_keys` não conta como T1098.004. As etiquetas são indício
automático, não a conclusão de uma análise.

## Bases de país e provedor (uma vez por mês)

A geolocalização é feita neste PC, com as bases gratuitas DB-IP Lite. Nenhum
IP é mandado para serviço de terceiros. Para baixar a versão do mês:

```powershell
python painel\atualizar-bases.py
```

As bases ficam em `painel/bases/`, fora do Git. O painel avisa quando elas
passam de 45 dias; sem elas, funciona com país e provedor desconhecidos.

## Mapa

`web/mapa.svg` é gerado do Natural Earth 1:110m e já está no repositório. Só
é preciso regenerá-lo se o mapa de origem mudar:

```powershell
# GeoJSON de origem (não vai para o Git):
# https://raw.githubusercontent.com/nvkelso/natural-earth-vector/master/geojson/ne_110m_admin_0_countries.geojson
python painel\gerar-mapa.py ne_110m_admin_0_countries.geojson painel\web\mapa.svg
```

Países pequenos demais para a escala (Hong Kong, Singapura e outros) aparecem
em "Fora do mapa", embaixo do mapa, e também na lista de países.

## Garantias de segurança

- **Servidor local:** escuta só em `127.0.0.1`, numa porta exclusiva; recusa
  pedido cujo `Host` não seja `127.0.0.1:<porta>` (contra DNS rebinding); só
  aceita `GET`, sem cabeçalhos CORS; um token aleatório por execução vai no
  link e vira cookie `HttpOnly; SameSite=Strict`, e sem ele nada responde.
- **Navegador:** CSP estrita (`default-src 'self'`), sem script nem estilo
  inline. Tudo o que vem do honeypot entra na tela como texto: nada de
  `innerHTML`, `eval` ou HTML montado com dado de atacante. URLs capturadas
  aparecem como texto, nunca como link. Um teste confere isso a cada commit.
- **Coleta:** o `ssh` é chamado com lista de argumentos, sem shell no PC, e
  com comandos remotos fixos (`ls`, `cat` e `tail` dos logs, mais a lista de
  IPs internos). Nomes de arquivo só entram se casarem com o padrão dos logs
  rotacionados; nenhum dado de atacante vai para a linha de comando.
- **Memória:** os eventos ficam só na memória; nada é gravado em disco. Cada
  sessão guarda até 500 comandos de até 4 KB, e há um teto de 200 MB de
  comandos guardados (passou dele, a tela avisa).
- **Nada é executado:** comandos e arquivos capturados só são mostrados.

## Atribuição

- IP Geolocation by DB-IP (<https://db-ip.com>), licença CC BY 4.0. A
  atribuição aparece no rodapé da tela.
- Mapa: Natural Earth (<https://www.naturalearthdata.com>), domínio público.

## LGPD

A tela mostra o IP completo dos atacantes, que é dado pessoal. Ela é só para
uso interno neste PC: não publique, não compartilhe captura de tela e não
mostre em apresentação pública. Para material público, use o relatório
mensal (`relatorio/`), que mostra só a rede /24.

## Testes

`tests/test_painel_*.py` (`python -m unittest discover -s tests -v`), rodados
no CI junto com os demais.
