"""Testes do gerador do mapa do painel: python3 -m unittest discover -s tests -v"""

import importlib.util
import unittest
import xml.dom.minidom
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]


def carregar_script(nome):
    spec = importlib.util.spec_from_file_location(
        nome.removesuffix(".py").replace("-", "_"), RAIZ / "painel" / nome)
    modulo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modulo)
    return modulo


mapa = carregar_script("gerar-mapa.py")


def feature(iso, nome, geometria):
    return {"type": "Feature", "properties": {"ISO_A2_EH": iso, "NAME": nome}, "geometry": geometria}


GEOJSON = {"type": "FeatureCollection", "features": [
    feature("BR", "Brazil", {"type": "Polygon", "coordinates": [
        [[-50, -10], [-40, -10], [-40, 0], [-50, 0], [-50, -10]]]}),
    feature("-99", "Somaliland", {"type": "MultiPolygon", "coordinates": [
        [[[44, 9], [46, 9], [46, 11], [44, 9]]],
        [[[47, 10], [48, 10], [48, 11], [47, 10]]]]}),
    feature("AQ", "Antarctica", {"type": "Polygon", "coordinates": [
        [[-180, -90], [180, -90], [180, -70], [-180, -90]]]}),
]}


class TestGerarMapa(unittest.TestCase):
    def test_projecao(self):
        self.assertEqual(mapa.projetar(-180, 85), (0.0, 0.0))
        self.assertEqual(mapa.projetar(180, -60), (720.0, 290.0))
        self.assertEqual(mapa.projetar(0, 0), (360.0, 170.0))
        self.assertEqual(mapa.projetar(0, -90), (360.0, 290.0))  # corta no LAT_MIN

    def test_svg_tem_paises_e_pula_antartida(self):
        svg = mapa.gerar_svg(GEOJSON)
        self.assertIn('viewBox="0 0 720 290"', svg)
        self.assertIn('data-iso="BR"', svg)
        self.assertNotIn('data-iso="AQ"', svg)
        self.assertEqual(svg.count("<path"), 2)

    def test_sem_codigo_sem_data_iso(self):
        svg = mapa.gerar_svg(GEOJSON)
        self.assertIn('class="pais sem-codigo"', svg)
        self.assertEqual(svg.count("data-iso="), 1)

    def test_svg_e_xml_valido_sem_script(self):
        svg = mapa.gerar_svg(GEOJSON)
        xml.dom.minidom.parseString(svg)
        self.assertNotIn("<script", svg)


if __name__ == "__main__":
    unittest.main()
