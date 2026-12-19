"""Corpos ARM das regras agendadas e da regra de automação do Sentinel (api 2024-03-01)."""

from __future__ import annotations

from sentinel.regras import catalogo
from sentinel.regras.catalogo import Regra

MARCA_CONTEXTO = "//@contexto"


def consulta(regra: Regra) -> str:
    """A consulta da regra, com a parte comum (contexto.kql) incluída."""
    texto = (catalogo.PASTA / regra.arquivo).read_text(encoding="utf-8")
    if MARCA_CONTEXTO in texto:
        if texto.count(MARCA_CONTEXTO) != 1:
            raise ValueError(f"{regra.arquivo}: mais de uma marca {MARCA_CONTEXTO}")
        comum = (catalogo.PASTA / "contexto.kql").read_text(encoding="utf-8").rstrip("\n")
        texto = texto.replace(MARCA_CONTEXTO, comum)
    return texto


def _tecnicas_mae(tecnicas: tuple[str, ...]) -> list[str]:
    # A API GA não garante o campo de subtécnica: vai só a técnica-mãe; a subtécnica fica na descrição.
    vistas: list[str] = []
    for t in tecnicas:
        mae = t.split(".")[0]
        if mae not in vistas:
            vistas.append(mae)
    return vistas


def regra_arm(regra: Regra) -> dict:
    propriedades = {
        "displayName": f"VELAR HP - {regra.nome}",
        "description": regra.descricao,
        "severity": regra.severidade,
        "enabled": True,
        "query": consulta(regra),
        "queryFrequency": regra.frequencia,
        "queryPeriod": regra.periodo,
        "triggerOperator": "GreaterThan",
        "triggerThreshold": 0,
        "suppressionEnabled": regra.supressao is not None,
        "suppressionDuration": regra.supressao or "PT1H",
        "tactics": list(regra.taticas),
        "techniques": _tecnicas_mae(regra.tecnicas),
        "eventGroupingSettings": {"aggregationKind": "AlertPerResult"},
        "incidentConfiguration": {
            "createIncident": regra.cria_incidente,
            # Quem agrupa alertas em incidentes é o motor de correlação do Defender.
            "groupingConfiguration": {"enabled": False, "reopenClosedIncident": False,
                                      "lookbackDuration": "PT5H", "matchingMethod": "AllEntities"},
        },
        "customDetails": dict(regra.detalhes),
        "entityMappings": [
            {"entityType": e.tipo,
             "fieldMappings": [{"identifier": i, "columnName": c} for i, c in e.campos.items()]}
            for e in regra.entidades
        ],
    }
    # A API recusa listas vazias nesses campos (entityMappings exige de 1 a 5 itens)
    for campo in ("entityMappings", "tactics", "techniques"):
        if not propriedades[campo]:
            del propriedades[campo]
    if regra.descricao_dinamica:
        propriedades["alertDetailsOverride"] = {"alertDescriptionFormat": "{{Descricao}}"}
    return {"kind": "Scheduled", "properties": propriedades}


TAREFAS = (
    ("Conferir o hash no VirusTotal", "Abrir a entidade FileHash e conferir o veredito (só o hash, nunca o IP)."),
    ("Ver IPs e comandos na tabela (KQL)", "Consultar VelarHoneypot_CL pelas sessões do incidente. O IP completo "
                                           "fica só na tabela: não copiar para o incidente nem para comentários."),
    ("Classificar o incidente", "Honeypot: atividade maliciosa real, sem impacto. Classificar e fechar."),
    ("Registrar no caso", "Anotar data, redes /24, hash e técnicas no caso escrito (docs)."),
)


def modelo_automacao() -> dict:
    acoes = [{"order": 1, "actionType": "ModifyProperties",
              "actionConfiguration": {"labels": [{"labelName": "Outlaw", "labelType": "User"}]}}]
    acoes += [{"order": i, "actionType": "AddIncidentTask",
               "actionConfiguration": {"title": titulo, "description": descricao}}
              for i, (titulo, descricao) in enumerate(TAREFAS, start=2)]
    return {
        "properties": {
            "displayName": "VELAR HP - Outlaw: etiqueta e tarefas de triagem",
            "order": 1,
            "triggeringLogic": {
                "isEnabled": True,
                "triggersOn": "Incidents",
                "triggersWhen": "Created",
                "conditions": [{"conditionType": "Property",
                                "conditionProperties": {"propertyName": "FileHashValue", "operator": "Equals",
                                                        "propertyValues": [catalogo.HASH_OUTLAW]}}],
            },
            "actions": acoes,
        }
    }
