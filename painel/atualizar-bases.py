#!/usr/bin/env python3
"""Baixa as bases DB-IP Lite do mes (pais e ASN) para painel/bases/.

Rodar a mao, uma vez por mes:  python painel\\atualizar-bases.py
Nunca roda sozinho. Licenca das bases: CC BY 4.0 (IP Geolocation by DB-IP,
https://db-ip.com).
"""

from __future__ import annotations

import argparse
import gzip
import os
import sys
import tempfile
import urllib.error
import urllib.request
from datetime import date
from pathlib import Path

URL = "https://download.db-ip.com/free/dbip-{tipo}-lite-{ano:04d}-{mes:02d}.csv.gz"
TIPOS = ("country", "asn")
MINIMO_LINHAS = 1000
PASTA_PADRAO = Path(__file__).resolve().parent / "bases"


def nomes_do_mes(ano: int, mes: int) -> list[tuple[str, str]]:
    return [(URL.format(tipo=t, ano=ano, mes=mes), f"dbip-{t}-lite-{ano:04d}-{mes:02d}.csv.gz")
            for t in TIPOS]


def mes_anterior(ano: int, mes: int) -> tuple[int, int]:
    return (ano - 1, 12) if mes == 1 else (ano, mes - 1)


def _baixar(url: str, destino: Path) -> None:
    """Baixa para um temporario, confere o gzip inteiro e so entao renomeia."""
    fd, tmp = tempfile.mkstemp(dir=destino.parent, prefix=".baixando-", suffix=".gz")
    try:
        with os.fdopen(fd, "wb") as saida, urllib.request.urlopen(url, timeout=120) as resp:
            while bloco := resp.read(1 << 16):
                saida.write(bloco)
        with gzip.open(tmp, "rt", encoding="utf-8") as f:
            linhas = sum(1 for _ in f)
        if linhas < MINIMO_LINHAS:
            raise ValueError(f"{destino.name}: so {linhas} linhas, esperado >= {MINIMO_LINHAS}")
        os.replace(tmp, destino)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _apagar_antigas(pasta: Path, tipo: str) -> None:
    """Mantem so a base mais nova de cada tipo."""
    arquivos = sorted(pasta.glob(f"dbip-{tipo}-lite-*.csv.gz"))
    for arq in arquivos[:-1]:
        arq.unlink()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--pasta", type=Path, default=PASTA_PADRAO)
    args = ap.parse_args(argv)
    args.pasta.mkdir(parents=True, exist_ok=True)
    hoje = date.today()
    for ano, mes in ((hoje.year, hoje.month), mes_anterior(hoje.year, hoje.month)):
        try:
            for url, nome in nomes_do_mes(ano, mes):
                destino = args.pasta / nome
                if destino.exists():
                    print(f"ja existe: {nome}")
                    continue
                print(f"baixando {url}")
                _baixar(url, destino)
            break
        except urllib.error.HTTPError as erro:
            if erro.code != 404:
                raise
            print(f"{ano:04d}-{mes:02d} ainda nao publicado; tentando o mes anterior")
    else:
        print("nenhuma base encontrada", file=sys.stderr)
        return 1
    for tipo in TIPOS:
        _apagar_antigas(args.pasta, tipo)
    print("ok. IP Geolocation by DB-IP (https://db-ip.com), licenca CC BY 4.0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
