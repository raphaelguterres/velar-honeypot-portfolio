# Testes

Tudo roda em container, sem tocar em nenhuma VPS. O GitHub Actions
(`.github/workflows/testes.yml`) roda os mesmos comandos a cada commit.

| Teste | Comando (na raiz do repositório) | O que prova |
|---|---|---|
| Regras do Wazuh | `bash tests/logtest.sh` | cada amostra de `wazuh/samples/` dispara a regra listada em `wazuh/samples/expected/<arquivo>.ids`, no `wazuh-manager` 4.14.9, a versão da central |
| Firewall | `docker run --rm --cap-add NET_ADMIN -v "$PWD:/src:ro" debian:12-slim bash /src/tests/nft.sh` | o `hardening.sh --render` gera regras com DNAT, policy drop e o log de saída, e o `nft -c` aceita a sintaxe |
| Lacre de integridade | `docker run --rm -v "$PWD:/src:ro" debian:12-slim bash /src/tests/integrity.sh` | cadeia de lacres, adulteração detectada, retenção tratada como remoção, manifesto trocado quebra a cadeia |
| Relatório | `python3 -m unittest discover -s tests -v` | o gerador não vaza IP completo nem senha rara, neutraliza Markdown do atacante e filtra o período |
| Estático | shellcheck, XML e `docker compose config` (ver o workflow) | scripts sem armadilhas de shell, XML válido, Compose válido |

No Git Bash do Windows, ponha `MSYS_NO_PATHCONV=1` antes dos comandos
`docker run` (o `tests/logtest.sh` já faz isso sozinho).

## Nova regra ou nova amostra

1. Acrescente a linha de log em `wazuh/samples/<arquivo>`.
2. Acrescente o ID da regra esperada, na mesma posição, em
   `wazuh/samples/expected/<arquivo>.ids`.
3. Rode `bash tests/logtest.sh`. Ele mostra a diferença se uma amostra cair
   na regra errada.
