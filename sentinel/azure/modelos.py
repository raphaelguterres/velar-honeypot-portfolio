"""Corpos JSON dos recursos do Azure: tabelas, DCR e orçamento.

As colunas vêm de sentinel/esquema.py: esquema, DCR e tabela nunca divergem.
"""

from __future__ import annotations

from datetime import date

from sentinel import esquema

REGIAO = "brazilsouth"
TABELA = "VelarHoneypot_CL"
TABELA_HASH = "VelarHoneypotHash_CL"
STREAM = "Custom-VelarHoneypot"
STREAM_HASH = "Custom-VelarHoneypotHash"
RETENCAO_DIAS = 30
DESTINO = "law"


def _colunas(colunas) -> list[dict]:
    return [{"name": nome, "type": tipo} for nome, tipo in colunas]


def modelo_tabela(nome: str, colunas) -> dict:
    return {
        "properties": {
            "schema": {"name": nome, "columns": _colunas((("TimeGenerated", "datetime"), *colunas))},
            "plan": "Analytics",
            "retentionInDays": RETENCAO_DIAS,
            "totalRetentionInDays": RETENCAO_DIAS,
        }
    }


def _transformacao(filtro: str, colunas) -> str:
    nomes = ", ".join(["TimeGenerated"] + [n for n, _t in colunas])
    return f"source | where {filtro} | extend TimeGenerated = now() | project {nomes}"


def modelo_dcr(workspace_id: str) -> dict:
    filtro_principal = f'Sensor == "{esquema.SENSOR}" and EventId matches regex "^h1_[0-9a-f]{{64}}$"'
    filtro_hash = 'FileSha256 matches regex "^[0-9a-f]{64}$"'
    return {
        "location": REGIAO,
        "kind": "Direct",
        "properties": {
            "streamDeclarations": {
                STREAM: {"columns": _colunas(esquema.COLUNAS)},
                STREAM_HASH: {"columns": _colunas(esquema.COLUNAS_HASH)},
            },
            "destinations": {"logAnalytics": [{"workspaceResourceId": workspace_id, "name": DESTINO}]},
            "dataFlows": [
                {"streams": [STREAM], "destinations": [DESTINO],
                 "transformKql": _transformacao(filtro_principal, esquema.COLUNAS),
                 "outputStream": f"Custom-{TABELA}"},
                {"streams": [STREAM_HASH], "destinations": [DESTINO],
                 "transformKql": _transformacao(filtro_hash, esquema.COLUNAS_HASH),
                 "outputStream": f"Custom-{TABELA_HASH}"},
            ],
        },
    }


def modelo_orcamento(valor: int, hoje: date, emails: tuple[str, ...] = ()) -> dict:
    """Orçamento mensal. Sem e-mail no repositório: avisa o Owner da assinatura.

    `emails` existe só para o caso de a API exigir um contato; vem do terminal, nunca de arquivo.
    """
    def aviso(tipo: str, limite: int) -> dict:
        corpo = {"enabled": True, "operator": "GreaterThanOrEqualTo", "threshold": limite,
                 "thresholdType": tipo, "contactRoles": ["Owner"]}
        if emails:
            corpo["contactEmails"] = list(emails)
        return corpo

    return {
        "properties": {
            "category": "Cost",
            "amount": valor,
            "timeGrain": "Monthly",
            "timePeriod": {"startDate": f"{hoje:%Y-%m}-01T00:00:00Z"},
            "notifications": {
                "real80": aviso("Actual", 80),
                "real100": aviso("Actual", 100),
                "previsto100": aviso("Forecasted", 100),
            },
        }
    }
