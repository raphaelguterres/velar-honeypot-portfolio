"""Workbook "Honeypot VELAR" do Sentinel (seção 7.5 do desenho).

Nenhum painel mostra IP completo: SrcIp só aparece dentro de dcount(). A origem
vai por país, provedor e rede /24.
"""

from __future__ import annotations

import json

from sentinel.azure.modelos import REGIAO

GUID = "6a8c2e4f-3b1d-4c9a-9e7f-1d3b5a7c9e39"
API = "2022-04-01"
TABELA = "VelarHoneypot_CL"
COWRIE = f'{TABELA}\n| where EventType startswith "cowrie."\n| summarize arg_min(TimeGenerated, *) by EventId\n'
ALERTAS = 'SecurityAlert\n| where AlertName startswith "VELAR HP"\n| summarize arg_max(TimeGenerated, *) by SystemAlertId\n'
INCIDENTES = ('SecurityIncident\n| summarize arg_max(TimeGenerated, *) by IncidentNumber\n'
              '| where Title startswith "VELAR HP"\n')

# (título, visualização, consulta)
PAINEIS: tuple[tuple[str, str, str], ...] = (
    ("Eventos do Cowrie por hora (EventTime)", "timechart",
     COWRIE + "| summarize Eventos = count() by bin(EventTime, 1h)"),
    ("Sessões e IPs distintos por dia", "barchart",
     COWRIE + "| summarize Sessoes = dcount(SessionId), IPs = dcount(SrcIp) by bin(EventTime, 1d)"),
    ("Origem por país (IPs distintos)", "barchart",
     COWRIE + '| where isnotempty(Country)\n| summarize IPs = dcount(SrcIp) by Country\n| top 15 by IPs'),
    ("Origem por provedor (IPs distintos)", "barchart",
     COWRIE + '| where isnotempty(AsnLabel)\n| summarize IPs = dcount(SrcIp) by AsnLabel\n| top 15 by IPs'),
    ("Campanhas por arquivo, com o veredito do VirusTotal", "table",
     COWRIE + '| where isnotempty(FileSha256)\n'
     '| summarize IPs = dcount(SrcIp), Redes = dcount(SrcNet), Sessoes = dcount(SessionId),\n'
     '    Primeiro = min(EventTime), Ultimo = max(EventTime) by FileSha256\n'
     '| join kind=leftouter (VelarHoneypotHash_CL | summarize arg_max(LookupTime, *) by FileSha256\n'
     '    | project FileSha256, VtMalicious, VtLabel, NotFound) on FileSha256\n'
     '| project-away FileSha2561\n| top 20 by IPs'),
    ("Campanhas por HASSH (cliente SSH)", "table",
     COWRIE + '| where isnotempty(Hassh)\n'
     '| summarize IPs = dcount(SrcIp), Redes = dcount(SrcNet), Sessoes = dcount(SessionId) by Hassh\n'
     '| top 20 by IPs'),
    ("Técnicas ATT&CK dos alertas (inclui R4 a R6, que não viram incidente)", "barchart",
     ALERTAS + '| mv-expand Tecnica = todynamic(Techniques) to typeof(string)\n'
     '| summarize Alertas = count() by Tecnica\n| sort by Alertas desc'),
    ("Incidentes por dia", "barchart",
     INCIDENTES + "| summarize Incidentes = count() by bin(CreatedTime, 1d)"),
    ("Tempo até a primeira ação e até fechar (minutos)", "table",
     INCIDENTES + '| extend PrimeiraAcao = datetime_diff("minute", FirstModifiedTime, CreatedTime),\n'
     '    Fechamento = datetime_diff("minute", ClosedTime, CreatedTime)\n'
     '| summarize Incidentes = count(), Fechados = countif(isnotnull(ClosedTime)),\n'
     '    MedianaPrimeiraAcao = percentile(PrimeiraAcao, 50), MedianaFechamento = percentile(Fechamento, 50) by Title'),
    ("Saúde do envio: pulsações por dia", "table",
     f'{TABELA}\n| where EventType == "velar.sender.heartbeat"\n'
     '| summarize Pulsacoes = count(), LeiturasQueFalharam = countif(SenderBacklog == -1),\n'
     '    PendenciaMaxima = max(SenderBacklog), UltimaPulsacao = max(TimeGenerated) by Dia = bin(TimeGenerated, 1d)\n'
     '| sort by Dia desc'),
    ("Saúde do envio: atraso entre EventTime e chegada (minutos)", "timechart",
     COWRIE + '| extend Atraso = datetime_diff("minute", TimeGenerated, EventTime)\n'
     '| summarize p50 = percentile(Atraso, 50), p95 = percentile(Atraso, 95) by bin(TimeGenerated, 1h)'),
)


def _item_consulta(indice: int, titulo: str, visualizacao: str, consulta: str) -> dict:
    return {
        "type": 3,
        "name": f"painel-{indice}",
        "content": {
            "version": "KqlItem/1.0",
            "query": consulta,
            "size": 0,
            "title": titulo,
            "timeContext": {"durationMs": 604800000},  # 7 dias
            "queryType": 0,
            "resourceType": "microsoft.operationalinsights/workspaces",
            "visualization": visualizacao,
        },
    }


def modelo_workbook(workspace_id: str) -> dict:
    itens = [{"type": 1, "name": "cabecalho", "content": {"json": (
        "## Honeypot VELAR\n"
        "Cowrie (SSH) num VPS isolado. Nenhum painel mostra IP completo: a origem vai por país, "
        "provedor e rede /24. O IP completo fica só na tabela VelarHoneypot_CL.")}}]
    itens += [_item_consulta(i, *p) for i, p in enumerate(PAINEIS, start=1)]
    dados = {
        "version": "Notebook/1.0",
        "items": itens,
        "fallbackResourceIds": [workspace_id],
        "$schema": "https://github.com/Microsoft/Application-Insights-Workbooks/blob/master/schema/workbook.json",
    }
    return {
        "location": REGIAO,
        "kind": "shared",
        "properties": {
            "displayName": "Honeypot VELAR",
            "serializedData": json.dumps(dados, ensure_ascii=False),
            "category": "sentinel",
            "sourceId": workspace_id,
        },
    }
