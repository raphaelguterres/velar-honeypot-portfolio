"""Transforma uma linha do cowrie.json no registro enviado ao Sentinel.

Nunca sai: password, message, dst_ip, listas de algoritmos do kex. Linha que
nao der para ler vira None, sem derrubar quem chamou.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import json
from datetime import datetime, timezone
from urllib.parse import urlsplit

from painel import modelo
from sentinel import esquema

# campo do Cowrie -> coluna, so para textos simples
_TEXTOS = {
    "username": "Username",
    "version": "ClientVersion",
    "hassh": "Hassh",
    "fingerprint": "KeyFingerprint",
    "shasum": "FileSha256",
    "destfile": "DestFile",
    "filename": "FileName",
}


def event_id(linha: bytes) -> str:
    return esquema.PREFIXO_ID + hashlib.sha256(linha.rstrip(b"\r\n")).hexdigest()


def rede(ip: str) -> str | None:
    try:
        endereco = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return None
    prefixo = 24 if endereco.version == 4 else 48
    return str(ipaddress.ip_network(f"{endereco}/{prefixo}", strict=False))


def _numero_ipv4(parte: str) -> int | None:
    if re.fullmatch(r"0[xX][0-9a-fA-F]+", parte):
        return int(parte, 16)
    if re.fullmatch(r"0[0-7]+", parte):
        return int(parte, 8)
    if re.fullmatch(r"[0-9]+", parte):
        return int(parte)
    return None


def _ipv4_numerico(host: str) -> str | None:
    """Host que o resolvedor le como IPv4 (como inet_aton): decimal, hexa, octal, 1 a 4 partes."""
    partes = host.split(".")
    if not 1 <= len(partes) <= 4:
        return None
    numeros = [_numero_ipv4(p) for p in partes]
    if None in numeros:
        return None
    *altos, ultimo = numeros
    bits = 32 - 8 * len(altos)
    if any(n > 255 for n in altos) or ultimo >= 2 ** bits:
        return None
    valor = (int.from_bytes(bytes(altos), "big") << bits if altos else 0) + ultimo
    return str(ipaddress.IPv4Address(valor))


_IPV4_NO_NOME = re.compile(r"(?<![0-9])([0-9]{1,3})[.-]([0-9]{1,3})[.-]([0-9]{1,3})[.-]([0-9]{1,3})(?![0-9])")


def _sem_ip_no_nome(host: str) -> tuple[str, bool]:
    """Troca o IPv4 escrito dentro de um nome (203.0.113.5.nip.io, 203-0-113-5.sslip.io) pela rede."""
    achou = False

    def trocar(m: re.Match) -> str:
        nonlocal achou
        numeros = [int(g) for g in m.groups()]
        if any(n > 255 for n in numeros):
            return m.group(0)
        achou = True
        return f"[{rede('.'.join(map(str, numeros)))}]"

    return _IPV4_NO_NOME.sub(trocar, host), achou


def mascarar_url(url: str) -> str:
    """Host IP vira a rede entre colchetes e o esquema e desarmado; host nome fica igual."""
    try:
        partes = urlsplit(url)
        host = partes.hostname
        porta = partes.port
    except (ValueError, TypeError):
        return ""
    if not partes.scheme or not host:
        return ""
    limpo = host.rstrip(".")
    rede_host = rede(limpo) or rede(_ipv4_numerico(limpo) or "")
    if rede_host is not None:
        local = f"[{rede_host}]"
    else:
        local, achou = _sem_ip_no_nome(limpo)
        if not achou:
            return url
    esquema_url = partes.scheme.lower().replace("t", "x", 2) if partes.scheme.lower().startswith("http") else partes.scheme
    local += f":{porta}" if porta is not None else ""
    resto = partes.path + (f"?{partes.query}" if partes.query else "") + (f"#{partes.fragment}" if partes.fragment else "")
    return f"{esquema_url}://{local}{resto}"


def _horario_iso(quando: datetime) -> str:
    texto = quando.astimezone(timezone.utc).isoformat()
    return texto.replace("+00:00", "Z")


def _texto(valor) -> str | None:
    return valor[: esquema.LIMITE_TEXTO] if isinstance(valor, str) and valor != "" else None


def _montar(evento: dict, linha: bytes, geo) -> dict | None:
    eventid = evento.get("eventid")
    if not isinstance(eventid, str) or eventid not in esquema.EVENTOS_ENVIADOS:
        return None
    ip = evento.get("src_ip")
    rede_ip = rede(ip) if isinstance(ip, str) else None
    if rede_ip is None:
        return None
    if evento.get("sensor") != esquema.SENSOR:
        return None
    if modelo.ler_horario(evento.get("timestamp")) is None:
        return None
    r = {
        "EventTime": evento["timestamp"],
        "EventId": event_id(linha),
        "EventType": eventid,
        "Sensor": esquema.SENSOR,
        "SrcIp": str(ipaddress.ip_address(ip)),
        "SrcNet": rede_ip,
    }
    sessao = _texto(evento.get("session"))
    if sessao:
        r["SessionId"] = sessao
    porta = evento.get("src_port")
    if isinstance(porta, int) and not isinstance(porta, bool):
        r["SrcPort"] = porta
    for campo, coluna in _TEXTOS.items():
        valor = _texto(evento.get(campo))
        if valor is not None:
            r[coluna] = valor
    comando = evento.get("input")
    if isinstance(comando, str):
        r["Command"] = comando[: esquema.LIMITE_COMANDO]
        r["CommandTruncated"] = len(comando) > esquema.LIMITE_COMANDO
    url = _texto(evento.get("url"))
    if url is not None:
        r["Url"] = url
        r["UrlMasked"] = mascarar_url(url)
    duracao = evento.get("duration_ms")
    if isinstance(duracao, (int, float)) and not isinstance(duracao, bool):
        r["DurationSeconds"] = duracao / 1000
    if geo is not None:
        pais = geo.pais(r["SrcIp"])
        if pais:
            r["Country"] = pais
        provedor = geo.provedor(r["SrcIp"])
        if provedor is not None:
            r["AsnLabel"] = provedor.rotulo()
    return r


def registro(linha: bytes, geo=None) -> dict | None:
    try:
        evento = json.loads(linha.decode("utf-8"))
        if not isinstance(evento, dict):
            return None
        r = _montar(evento, linha, geo)
        if r is not None:
            # o registro tem que sair como JSON valido em UTF-8 (sem NaN nem surrogate solto),
            # senao trava a fila ou faz a API recusar o lote inteiro
            json.dumps(r, ensure_ascii=False, allow_nan=False).encode("utf-8")
        return r
    except Exception:  # noqa: BLE001 - linha hostil nunca derruba a execucao
        return None


def pulsacao(agora: datetime, enviados: int, pendentes: int) -> dict:
    horario = _horario_iso(agora.replace(microsecond=0))
    return {
        "EventTime": horario,
        "EventId": event_id(f"{esquema.EVENTO_PULSACAO}|{_horario_iso(agora)}".encode()),
        "EventType": esquema.EVENTO_PULSACAO,
        "Sensor": esquema.SENSOR,
        "SenderSent": enviados,
        "SenderBacklog": pendentes,
    }
