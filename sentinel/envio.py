"""Envio da fila à Logs Ingestion API, em lotes de até 950.000 bytes.

Adaptado de velarcyber-website/infra/grafana-telemetry-pilot/siem/export_sentinel_events.py.
Lote aceito sai da fila; lote ambíguo fica e é reenviado depois (as consultas
deduplicam por EventId). Nenhum status, mensagem ou corpo de resposta é guardado.
"""

from __future__ import annotations

import http.client
import re
import time
from contextlib import suppress
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Callable
from urllib.parse import urlsplit

LIMITE_LOTE = 950_000
MAX_ESPERA = 60
TEMPO_REDE = 30


RECUSA_POR_CONTEUDO = (400, 413)  # o lote em si foi recusado; 401/403 sao de acesso e param tudo


@dataclass(frozen=True)
class Tentativa:
    status: str
    codigo: int | None = None
    retry_after: tuple = ()


@dataclass(frozen=True)
class ResumoEnvio:
    enviados: int
    lotes: int
    parou: str | None
    descartados: int = 0


def caminho_stream(dcr_id: str, stream: str) -> str:
    return f"/dataCollectionRules/{dcr_id}/streams/{stream}?api-version=2023-01-01"


def montar_lote(pares: list[tuple[str, str]]) -> bytes:
    return ("[" + ",".join(corpo for _id, corpo in pares) + "]").encode("utf-8")


def enviar_lote(conexao, caminho: str, lote: bytes, token: str) -> Tentativa:
    try:
        try:
            conexao.connect()
        except (OSError, http.client.HTTPException):
            return Tentativa("connection_failed")
        try:
            conexao.request("POST", caminho, body=lote,
                            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
            resposta = conexao.getresponse()
        except (OSError, http.client.HTTPException):
            return Tentativa("ambiguous_delivery")
        try:
            codigo = resposta.status
            with suppress(OSError, http.client.HTTPException):
                resposta.read(64 * 1024)
            if codigo == 204:
                return Tentativa("accepted", codigo)
            if codigo == 429:
                return Tentativa("throttled", codigo, tuple(resposta.headers.get_all("Retry-After", []) or ()))
            if codigo == 408 or codigo >= 500 or 200 <= codigo < 300:
                return Tentativa("ambiguous_delivery", codigo)
            return Tentativa("rejected", codigo)
        finally:
            with suppress(OSError):
                resposta.close()
    finally:
        with suppress(OSError):
            conexao.close()


def espera(retry_after: tuple, padrao: float) -> float | None:
    if not retry_after:
        return padrao
    if len(retry_after) != 1:
        return None
    valor = retry_after[0].strip()
    if re.fullmatch(r"[0-9]+", valor):
        segundos = valor.lstrip("0") or "0"
        if len(segundos) > len(str(MAX_ESPERA)):
            return None
        atraso = float(int(segundos))
    else:
        try:
            quando = parsedate_to_datetime(valor)
        except (TypeError, ValueError, OverflowError):
            return None
        if quando.tzinfo is None:
            return None
        atraso = (quando - datetime.now(timezone.utc)).total_seconds()
    atraso = max(padrao, atraso)
    return atraso if atraso <= MAX_ESPERA else None


class Enviador:
    def __init__(self, estado, *, endpoint: str, dcr_id: str, stream: str, fluxo: str,
                 obter_token: Callable[[], str], limite_bytes_dia: int, limite_eventos_dia: int,
                 tentativas: int = 3, espera_padrao: float = 5, fabrica_conexao=None, dormir=time.sleep) -> None:
        self.estado = estado
        self.caminho = caminho_stream(dcr_id, stream)
        self.fluxo = fluxo
        self._obter_token = obter_token
        self.limite_bytes_dia = limite_bytes_dia
        self.limite_eventos_dia = limite_eventos_dia
        self.tentativas = tentativas
        self.espera_padrao = espera_padrao
        host = urlsplit(endpoint).hostname
        self._fabrica = fabrica_conexao or (lambda: http.client.HTTPSConnection(host, timeout=TEMPO_REDE))
        self._dormir = dormir
        self._token: str | None = None

    def _enviar_com_tentativas(self, lote: bytes) -> Tentativa:
        resultado = Tentativa("connection_failed")
        for indice in range(self.tentativas):
            if self._token is None:
                self._token = self._obter_token()
            resultado = enviar_lote(self._fabrica(), self.caminho, lote, self._token)
            if resultado.status not in ("connection_failed", "throttled") or indice + 1 == self.tentativas:
                return resultado
            atraso = espera(resultado.retry_after, self.espera_padrao)
            if atraso is None:
                return resultado
            self._dormir(atraso)
        return resultado

    def _dividir(self, pares: list[tuple[str, str]], agora: datetime) -> tuple[int, list[str], str | None]:
        """Manda as metades de um lote recusado; devolve (enviados, ids recusados sozinhos, parada)."""
        enviados, recusados = 0, []
        meio = len(pares) // 2
        for parte in (pares[:meio], pares[meio:]):
            resultado = self._enviar_com_tentativas(montar_lote(parte))
            if resultado.status == "accepted":
                self.estado.marcar_enviados([i for i, _c in parte], agora)
                enviados += len(parte)
            elif resultado.status == "rejected" and resultado.codigo in RECUSA_POR_CONTEUDO:
                if len(parte) == 1:
                    recusados.append(parte[0][0])
                    continue
                mais, rec, parou = self._dividir(parte, agora)
                enviados += mais
                recusados += rec
                if parou:
                    return enviados, recusados, parou
            else:
                return enviados, recusados, resultado.status
        return enviados, recusados, None

    def enviar_pendentes(self, agora: datetime) -> ResumoEnvio:
        enviados = lotes = 0
        descartados = self.estado.descartar_grandes(LIMITE_LOTE, self.fluxo)
        while True:
            pares = self.estado.pendentes(LIMITE_LOTE, self.fluxo)
            if not pares:
                return ResumoEnvio(enviados, lotes, None, descartados)
            lote = montar_lote(pares)
            if not self.estado.reservar_cota(agora.astimezone(timezone.utc).date(), len(lote), len(pares),
                                             self.limite_bytes_dia, self.limite_eventos_dia):
                return ResumoEnvio(enviados, lotes, "cota", descartados)
            resultado = self._enviar_com_tentativas(lote)
            if (resultado.status == "rejected" and resultado.codigo in RECUSA_POR_CONTEUDO
                    and len(pares) > 1):
                # um registro envenenado nao trava a fila: divide ate isola-lo. So descarta se
                # outra parte foi aceita, o que prova que a recusa e do registro, nao geral.
                mais, recusados, parou = self._dividir(pares, agora)
                enviados += mais
                if mais == 0:
                    return ResumoEnvio(enviados, lotes, parou or "rejected", descartados)
                lotes += 1
                self.estado.descartar(recusados)
                descartados += len(recusados)
                if parou:
                    return ResumoEnvio(enviados, lotes, parou, descartados)
                continue
            if resultado.status != "accepted":
                return ResumoEnvio(enviados, lotes, resultado.status, descartados)
            self.estado.marcar_enviados([i for i, _c in pares], agora)
            enviados += len(pares)
            lotes += 1
