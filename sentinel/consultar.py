"""Roda uma consulta KQL no workspace do laboratório pelo `az rest` (sem extensão do az).

    python -I sentinel\\consultar.py "VelarHoneypot_CL | summarize count() by EventType"

Usa o login do `az` da pessoa. O resultado aparece só no terminal local: uma
consulta que devolva IP completo não vai para chat, doc, commit nem captura de tela.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

GRUPO = "rg-velar-honeypot-lab"
WORKSPACE = "law-velar-honeypot-lab"
API = "https://api.loganalytics.io"


def az(*argv: str) -> str:
    programa = shutil.which("az") or "az"
    # O az é Python: sem isso, no Windows ele escreve na página de código do sistema e os acentos quebram a leitura
    ambiente = {**os.environ, "PYTHONIOENCODING": "utf-8"}
    return subprocess.run([programa, *argv], capture_output=True, text=True, encoding="utf-8", errors="replace",
                          env=ambiente, check=True).stdout


def consultar(kql: str) -> dict:
    workspace = az("monitor", "log-analytics", "workspace", "show", "--resource-group", GRUPO,
                   "--workspace-name", WORKSPACE, "--query", "customerId", "-o", "tsv").strip()
    with tempfile.TemporaryDirectory() as pasta:
        corpo = Path(pasta) / "consulta.json"
        corpo.write_text(json.dumps({"query": kql}), encoding="utf-8")
        resposta = az("rest", "--method", "post", "--url", f"{API}/v1/workspaces/{workspace}/query",
                      "--resource", API, "--body", f"@{corpo}")
    return json.loads(resposta)


def tabela(resultado: dict) -> str:
    linhas = []
    for t in resultado.get("tables", []):
        nomes = [c["name"] for c in t["columns"]]
        dados = [["" if v is None else str(v) for v in linha] for linha in t["rows"]]
        larguras = [max([len(n)] + [len(l[i]) for l in dados]) for i, n in enumerate(nomes)]
        linhas.append("  ".join(n.ljust(w) for n, w in zip(nomes, larguras)))
        linhas.append("  ".join("-" * w for w in larguras))
        linhas += ["  ".join(v.ljust(w) for v, w in zip(l, larguras)) for l in dados]
    return "\n".join(linhas)


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        print(tabela(consultar(argv[0])))
    except subprocess.CalledProcessError as erro:
        print(f"falhou: {erro.stderr.strip()[:500]}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main(sys.argv[1:]))
