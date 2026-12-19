"""Fixtures das regras: a consulta roda sobre um datatable, com a hora fixa.

    python -I sentinel\\regras\\fixtures.py      (roda cada fixture no workspace, pelo login do az)

As fixtures só usam redes de documentação (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24, 2001:db8::/32).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

if not __package__:  # rodando como script
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from sentinel import esquema  # noqa: E402
from sentinel.regras import catalogo, renderizar  # noqa: E402
from sentinel.regras.catalogo import Fixture, Regra  # noqa: E402

TABELA = "VelarHoneypot_CL"
LINHA_AGORA = "let Agora = now();"
_NULO = {"datetime": "datetime(null)", "int": "int(null)", "real": "real(null)", "boolean": "bool(null)",
         "string": '""'}
_KQL_TIPO = {"boolean": "bool"}


def _literal(valor, tipo: str) -> str:
    if valor is None:
        return _NULO[tipo]
    if tipo == "datetime":
        return f"datetime({valor})"
    if tipo == "boolean":
        return "true" if valor else "false"
    if tipo in ("int", "real"):
        return repr(valor)
    return json.dumps(str(valor), ensure_ascii=False)


def datatable(eventos: tuple[dict, ...]) -> str:
    colunas = (("TimeGenerated", "datetime"), *esquema.COLUNAS)
    cabecalho = ", ".join(f"{n}:{_KQL_TIPO.get(t, t)}" for n, t in colunas)
    linhas = [", ".join(_literal(ev.get(n), t) for n, t in colunas) for ev in eventos]
    return f"datatable({cabecalho})[\n    " + ",\n    ".join(linhas) + "\n]"


def consulta_fixture(regra: Regra, fixture: Fixture | None = None) -> str:
    fixture = fixture or regra.fixtures[0]
    texto = renderizar.consulta(regra)
    if texto.count(LINHA_AGORA) != 1 or texto.count(TABELA) != 1:
        raise ValueError(f"{regra.codigo}: a consulta precisa ter uma linha '{LINHA_AGORA}' e uma tabela {TABELA}")
    texto = texto.replace(LINHA_AGORA, f"let Agora = datetime({fixture.agora or catalogo.AGORA_FIXTURE});")
    return texto.replace(TABELA, f"({datatable(fixture.eventos)})")


def main() -> int:
    from sentinel import consultar

    falhas = 0
    for regra in catalogo.REGRAS:
        for fixture in regra.fixtures:
            resultado = consultar.consultar(consulta_fixture(regra, fixture) + "\n| count")
            linhas = resultado["tables"][0]["rows"][0][0]
            ok = linhas == fixture.esperado
            falhas += not ok
            print(f"{'OK  ' if ok else 'FALHOU'} {regra.codigo} {fixture.nome}: {linhas} (esperado {fixture.esperado})")
    return 1 if falhas else 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
