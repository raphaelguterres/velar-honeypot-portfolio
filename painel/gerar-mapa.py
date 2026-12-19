#!/usr/bin/env python3
"""Gera painel/web/mapa.svg a partir do Natural Earth 1:110m (dominio publico).

Uso: python painel/gerar-mapa.py ne_110m_admin_0_countries.geojson painel/web/mapa.svg

Projecao equirretangular, sem a Antartida. Cada pais leva o codigo ISO de duas
letras do campo ISO_A2_EH (o ISO_A2 vem -99 para Franca, Noruega e outros);
o que nao tem codigo vira um path sem data-iso.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ESCALA = 2.0
LAT_MAX = 85.0
LAT_MIN = -60.0
LARGURA = 720
ALTURA = 290
_ISO = re.compile(r"^[A-Z]{2}$")


def projetar(lon: float, lat: float) -> tuple[float, float]:
    lat = min(max(lat, LAT_MIN), LAT_MAX)
    return ((lon + 180) * ESCALA, (LAT_MAX - lat) * ESCALA)


def _anel(anel: list) -> str:
    pontos = [projetar(p[0], p[1]) for p in anel]
    if len(pontos) > 1 and pontos[0] == pontos[-1]:
        pontos.pop()  # o GeoJSON repete o primeiro ponto; o Z ja fecha
    if len(pontos) < 3:
        return ""
    (x0, y0), *resto = pontos
    return " ".join([f"M{x0:.1f} {y0:.1f}", *(f"L{x:.1f} {y:.1f}" for x, y in resto), "Z"])


def caminho(geometria: dict) -> str:
    tipo = geometria.get("type")
    if tipo == "Polygon":
        poligonos = [geometria["coordinates"]]
    elif tipo == "MultiPolygon":
        poligonos = geometria["coordinates"]
    else:
        return ""
    return " ".join(a for poligono in poligonos for anel in poligono if (a := _anel(anel)))


def gerar_svg(geojson: dict) -> str:
    itens = []
    for f in geojson.get("features", []):
        props = f.get("properties") or {}
        iso = str(props.get("ISO_A2_EH") or "")
        if iso == "AQ":
            continue
        d = caminho(f.get("geometry") or {})
        if d:
            itens.append((iso if _ISO.match(iso) else "~", str(props.get("NAME") or ""), d))
    itens.sort()
    linhas = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {LARGURA} {ALTURA}" '
              'class="mapa" aria-label="Mapa-múndi da origem dos ataques">']
    for iso, _nome, d in itens:
        if iso == "~":
            linhas.append(f'<path class="pais sem-codigo" d="{d}"/>')
        else:
            linhas.append(f'<path class="pais" data-iso="{iso}" d="{d}"/>')
    linhas.append("</svg>")
    return "\n".join(linhas) + "\n"


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    origem, saida = Path(argv[0]), Path(argv[1])
    svg = gerar_svg(json.loads(origem.read_text(encoding="utf-8")))
    saida.parent.mkdir(parents=True, exist_ok=True)
    saida.write_text(svg, encoding="utf-8", newline="\n")
    print(f"{saida}: {svg.count('data-iso=')} paises com codigo, {len(svg.encode()) // 1024} KB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
