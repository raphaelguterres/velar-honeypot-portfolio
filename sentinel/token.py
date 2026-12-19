"""Token do Entra ID por certificado: asserção JWT (PS256) assinada com o openssl.

Adaptado de velarcyber-website/infra/grafana-telemetry-pilot/siem/collect_sentinel_vps.py.
A chave privada nunca sai do arquivo: quem assina e o openssl.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import re
import subprocess
import time
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlencode
from uuid import uuid4

AUTORIDADE = "login.microsoftonline.com"
ESCOPO = "https://monitor.azure.com//.default"
TEMPO_REDE = 30
MAX_CERTIFICADO = 64 * 1024
MAX_RESPOSTA = 64 * 1024
MAX_TOKEN = 16 * 1024
_BEARER = re.compile(r"[A-Za-z0-9._~+/=-]+")


@dataclass(frozen=True)
class Credencial:
    tenant_id: str
    client_id: str
    certificado_der: Path
    chave_pem: Path
    openssl: str


def b64url(dados: bytes) -> str:
    return base64.urlsafe_b64encode(dados).decode("ascii").rstrip("=")


def _secao(dados: dict) -> str:
    return b64url(json.dumps(dados, separators=(",", ":")).encode("ascii"))


def _caminho_token(c: Credencial) -> str:
    return f"/{c.tenant_id}/oauth2/v2.0/token"


def _openssl(c: Credencial, argumentos: list[str], entrada: bytes | None = None) -> bytes:
    return subprocess.run([c.openssl, *argumentos], input=entrada, capture_output=True,
                          timeout=10, check=True).stdout


def validar_certificado(c: Credencial) -> None:
    publica_cert = _openssl(c, ["x509", "-inform", "DER", "-in", str(c.certificado_der), "-noout", "-pubkey"])
    publica_chave = _openssl(c, ["pkey", "-in", str(c.chave_pem), "-pubout"])
    if not publica_cert or publica_cert.strip() != publica_chave.strip():
        raise ValueError("o certificado não confere com a chave privada")
    _openssl(c, ["x509", "-inform", "DER", "-in", str(c.certificado_der), "-noout", "-checkend", "0"])


def assercao_cliente(c: Credencial, agora: int | None = None) -> str:
    certificado = Path(c.certificado_der).read_bytes()
    if not certificado or len(certificado) > MAX_CERTIFICADO:
        raise ValueError("certificado ausente ou grande demais")
    agora = int(time.time()) if agora is None else agora
    cabecalho = {"alg": "PS256", "typ": "JWT", "x5t#S256": b64url(hashlib.sha256(certificado).digest())}
    dados = {
        "aud": f"https://{AUTORIDADE}{_caminho_token(c)}",
        "iss": c.client_id,
        "sub": c.client_id,
        "jti": str(uuid4()),
        "nbf": agora,
        "iat": agora,
        "exp": agora + 300,
    }
    assinado = f"{_secao(cabecalho)}.{_secao(dados)}"
    assinatura = _openssl(c, ["dgst", "-sha256", "-sign", str(c.chave_pem), "-sigopt", "rsa_padding_mode:pss",
                              "-sigopt", "rsa_pss_saltlen:digest"], assinado.encode("ascii"))
    return f"{assinado}.{b64url(assinatura)}"


def obter_token(c: Credencial, fabrica_conexao=None) -> str:
    corpo = urlencode({
        "client_id": c.client_id,
        "scope": ESCOPO,
        "grant_type": "client_credentials",
        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        "client_assertion": assercao_cliente(c),
    })
    fabrica = fabrica_conexao or (lambda: http.client.HTTPSConnection(AUTORIDADE, timeout=TEMPO_REDE))
    with closing(fabrica()) as conexao:
        conexao.request("POST", _caminho_token(c), corpo, {"Content-Type": "application/x-www-form-urlencoded"})
        with closing(conexao.getresponse()) as resposta:
            if resposta.status != 200:
                raise ValueError(f"pedido de token recusado (HTTP {resposta.status})")
            bruto = resposta.read(MAX_RESPOSTA + 1)
    if len(bruto) > MAX_RESPOSTA:
        raise ValueError("resposta do token grande demais")
    try:
        valor = json.loads(bruto)["access_token"]
    except (ValueError, KeyError, TypeError):
        raise ValueError("resposta do token inválida") from None
    if not isinstance(valor, str) or len(valor) > MAX_TOKEN or not _BEARER.fullmatch(valor):
        raise ValueError("resposta do token inválida")
    return valor
