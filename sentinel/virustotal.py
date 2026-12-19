"""Enriquecimento pelo VirusTotal: só o hash sai do PC.

Consulta `GET /api/v3/files/<sha256>` com a chave da API pública (4 por minuto,
500 por dia). Nunca envia arquivo nem IP. A chave fica num arquivo fora do
repositório (`%USERPROFILE%\\.velar-sentinel\\virustotal.key`) e nunca vai para o
registro de execução.

A API pública não é para uso comercial: serve ao laboratório e ao caso.
"""

from __future__ import annotations

import http.client
import json
import re
import time
from datetime import datetime, timezone

HOST = "www.virustotal.com"
TEMPO_REDE = 30
INTERVALO = 15  # segundos entre consultas: 4 por minuto
POR_EXECUCAO = 4  # a cada 15 minutos: até 384 por dia, abaixo do limite de 500
_SHA = re.compile(r"[0-9a-f]{64}")
_CHAVE = re.compile(r"[0-9a-f]{64}")


class Limite(Exception):
    """O VirusTotal respondeu 429: para por agora, o resto fica para depois."""


class ErroVirusTotal(Exception):
    """Resposta inesperada do VirusTotal (só o status, nunca o corpo)."""


def _iso(quando: datetime) -> str:
    return quando.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def ler_chave(caminho) -> str | None:
    """A chave do arquivo, ou None se ele não existe. Formato inválido levanta ValueError."""
    try:
        chave = open(caminho, encoding="utf-8").read().strip()
    except FileNotFoundError:
        return None
    if not _CHAVE.fullmatch(chave):
        raise ValueError("a chave do VirusTotal precisa ter 64 caracteres hexadecimais")
    return chave


def consultar(sha256: str, chave: str, agora: datetime, fabrica_conexao=None) -> dict:
    if not isinstance(sha256, str) or not _SHA.fullmatch(sha256):
        raise ValueError("sha256 inválido")
    conexao = (fabrica_conexao or (lambda: http.client.HTTPSConnection(HOST, timeout=TEMPO_REDE)))()
    try:
        conexao.request("GET", f"/api/v3/files/{sha256}", headers={"x-apikey": chave, "accept": "application/json"})
        resposta = conexao.getresponse()
        corpo = resposta.read()
    finally:
        conexao.close()
    linha = {"FileSha256": sha256, "VtMalicious": None, "VtSuspicious": None, "VtUndetected": None,
             "VtLabel": None, "VtFirstSeen": None, "LookupTime": _iso(agora), "NotFound": False}
    if resposta.status == 404:
        linha["NotFound"] = True
        return linha
    if resposta.status == 429:
        raise Limite()
    if resposta.status != 200:
        raise ErroVirusTotal(f"HTTP {resposta.status}")
    atributos = json.loads(corpo).get("data", {}).get("attributes", {})
    estatisticas = atributos.get("last_analysis_stats") or {}
    primeira = atributos.get("first_submission_date")
    linha.update({
        "VtMalicious": estatisticas.get("malicious"),
        "VtSuspicious": estatisticas.get("suspicious"),
        "VtUndetected": estatisticas.get("undetected"),
        "VtLabel": (atributos.get("popular_threat_classification") or {}).get("suggested_threat_label"),
        "VtFirstSeen": _iso(datetime.fromtimestamp(primeira, timezone.utc)) if isinstance(primeira, int) else None,
    })
    return linha


def rodar_consultas(estado, chave: str, agora: datetime, *, limite: int = POR_EXECUCAO, dormir=time.sleep,
                    consultar=consultar) -> int:
    """Consulta os hashes novos e põe as linhas na fila "hash". Devolve quantos consultou."""
    feitos = 0
    for indice, sha256 in enumerate(estado.hashes_para_consultar(agora, limite)):
        if indice:
            dormir(INTERVALO)
        try:
            linha = consultar(sha256, chave, agora)
        except Limite:
            break
        estado.enfileirar([linha], fluxo="hash")
        estado.registrar_consulta(sha256, agora, linha["NotFound"])
        feitos += 1
    return feitos
