# Relatório de ameaças

`gerar.py` transforma os `cowrie.json` num relatório em Markdown: números do
período, tentativas por dia, técnicas MITRE ATT&CK, usuários, senhas, redes de
origem, comandos e arquivos capturados. Só usa a biblioteca padrão do Python.

```bash
# Na VPS (ou numa copia dos logs), relatorio de dezembro:
sudo python3 relatorio/gerar.py /srv/cowrie/log/cowrie.json* \
  --desde 2026-12-01 --ate 2026-12-31 > relatorio-2026-12.md
```

Opções: `--top N` (padrão 10), `--min-senha N` (padrão 3), `--titulo` e
`--excluir IP_OU_REDE` (repetível): tira das contagens origens internas, como
os testes do próprio administrador. O relatório informa quantos eventos saíram,
sem mostrar os endereços.

## Proteções (LGPD e texto do atacante)

- **IP:** nenhum IP completo sai no relatório, só a rede /24. IPs dentro de
  comandos viram `x.x.x.x`. Antes de imprimir, o script procura IPv4 sem
  máscara na própria saída e aborta se achar.
- **Senhas:** só entram as vistas pelo menos `--min-senha` vezes. Uma senha
  rara pode ser credencial vazada de uma pessoa real.
- **Texto do atacante:** vai sempre dentro de `código`, sem crases, com `|`
  escapado e sem caracteres de controle. URLs e hashes longos são mascarados.
  Um comando malicioso não consegue quebrar a tabela nem injetar Markdown.

## Uso no portfólio

Um relatório por mês, publicado no repositório ou no site, é o "relatório de
investigação" que gestores de SOC pedem. Acrescente à mão a análise: o que
mudou em relação ao mês anterior, campanhas reconhecíveis e o que as amostras
de malware são (pelo hash no VirusTotal).

Os testes ficam em `tests/test_relatorio.py`
(`python3 -m unittest discover -s tests -v`) e rodam no CI.
