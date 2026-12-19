"""Geolocalizacao local de IPv4 com as bases DB-IP Lite (CC BY 4.0).

Nada sai do PC: as bases ficam em painel/bases/ (fora do Git) e a busca e
feita em memoria, por busca binaria nas faixas ordenadas.
"""

from __future__ import annotations

import csv
import gzip
import ipaddress
import re
import sys
from array import array
from bisect import bisect_right
from dataclasses import dataclass
from datetime import date
from pathlib import Path

ATRIBUICAO = "IP Geolocation by DB-IP"
_NOME = re.compile(r"^dbip-(country|asn)-lite-(\d{4})-(\d{2})\.csv\.gz$")


@dataclass(frozen=True)
class Provedor:
    asn: int
    nome: str

    def rotulo(self) -> str:
        return f"AS{self.asn} {self.nome}"


def _numero(ip: str) -> int | None:
    try:
        return int(ipaddress.IPv4Address(ip))
    except ValueError:  # AddressValueError herda de ValueError
        return None


class _Faixas:
    """Faixas IPv4 [inicio, fim] em ordem crescente, com um valor por faixa."""

    def __init__(self) -> None:
        self.inicios = array("L")
        self.fins = array("L")
        self.valores: list = []

    def buscar(self, n: int):
        i = bisect_right(self.inicios, n) - 1
        if i >= 0 and n <= self.fins[i]:
            return self.valores[i]
        return None


def _ler(arquivo: Path, valor) -> _Faixas:
    """Le um CSV gz da DB-IP (sem cabecalho), so as linhas IPv4."""
    faixas = _Faixas()
    with gzip.open(arquivo, "rt", encoding="utf-8", newline="") as f:
        for linha in csv.reader(f):
            if len(linha) < 3 or ":" in linha[0]:
                continue
            inicio, fim = _numero(linha[0]), _numero(linha[1])
            if inicio is None or fim is None:
                continue
            try:
                v = valor(linha)
            except (ValueError, IndexError):
                continue
            faixas.inicios.append(inicio)
            faixas.fins.append(fim)
            faixas.valores.append(v)
    return faixas


def _valor_pais(linha: list[str]) -> str:
    return sys.intern(linha[2].strip())


def _valor_asn(linha: list[str], cache: dict) -> Provedor:
    chave = (int(linha[2]), linha[3].strip())
    provedor = cache.get(chave)
    if provedor is None:
        provedor = cache[chave] = Provedor(*chave)
    return provedor


class BaseIP:
    def __init__(self, arquivo_pais: Path | None, arquivo_asn: Path | None) -> None:
        self.arquivo_pais = Path(arquivo_pais) if arquivo_pais else None
        self.arquivo_asn = Path(arquivo_asn) if arquivo_asn else None
        self._pais = _ler(self.arquivo_pais, _valor_pais) if self.arquivo_pais else None
        cache: dict = {}
        self._asn = (_ler(self.arquivo_asn, lambda linha: _valor_asn(linha, cache))
                     if self.arquivo_asn else None)

    @classmethod
    def da_pasta(cls, pasta: Path) -> BaseIP:
        """Usa as bases mais novas de pais e de ASN que estiverem na pasta."""
        mais_novas: dict[str, tuple[tuple[int, int], Path]] = {}
        if Path(pasta).is_dir():
            for arq in Path(pasta).iterdir():
                m = _NOME.match(arq.name)
                if not m or not arq.is_file():
                    continue
                tipo, chave = m.group(1), (int(m.group(2)), int(m.group(3)))
                if tipo not in mais_novas or chave > mais_novas[tipo][0]:
                    mais_novas[tipo] = (chave, arq)
        pais = mais_novas.get("country")
        asn = mais_novas.get("asn")
        return cls(pais[1] if pais else None, asn[1] if asn else None)

    @property
    def disponivel(self) -> bool:
        return self._pais is not None and self._asn is not None

    def pais(self, ip: str) -> str | None:
        n = _numero(ip)
        if n is None or self._pais is None:
            return None
        codigo = self._pais.buscar(n)
        return None if codigo in (None, "ZZ") else codigo

    def provedor(self, ip: str) -> Provedor | None:
        n = _numero(ip)
        if n is None or self._asn is None:
            return None
        return self._asn.buscar(n)

    def mes(self) -> date | None:
        """Dia 1 do mes da base de paises (vem do nome do arquivo)."""
        if self.arquivo_pais is None:
            return None
        m = _NOME.match(self.arquivo_pais.name)
        return date(int(m.group(2)), int(m.group(3)), 1) if m else None

    def idade_dias(self, hoje: date) -> int | None:
        mes = self.mes()
        return None if mes is None else (hoje - mes).days
