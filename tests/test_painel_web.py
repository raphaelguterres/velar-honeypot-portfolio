"""Testes estaticos da tela do painel: python3 -m unittest discover -s tests -v"""

import re
import unittest
import xml.dom.minidom
from pathlib import Path

WEB = Path(__file__).resolve().parents[1] / "painel" / "web"
PROIBIDOS = ("innerHTML", "outerHTML", "insertAdjacentHTML", "eval(", "new Function", "document.write")


class TestTela(unittest.TestCase):
    def test_sem_html_perigoso_no_navegador(self):  # (RF 1)
        for arq in ("app.js", "index.html"):
            texto = (WEB / arq).read_text(encoding="utf-8")
            for proibido in PROIBIDOS:
                self.assertNotIn(proibido, texto, f"{proibido} em {arq}")
        self.assertNotIn('setAttribute("style"', (WEB / "app.js").read_text(encoding="utf-8"))

    def test_sem_script_inline_nem_eventos_no_html(self):  # (RF 1)
        html = (WEB / "index.html").read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"<script(?![^>]*\bsrc=)", html))
        self.assertIsNone(re.search(r"\son[a-z]+\s*=", html))
        self.assertIsNone(re.search(r"\sstyle\s*=", html))
        self.assertNotIn("javascript:", html)
        self.assertEqual(html.count("<!--MAPA-->"), 1)

    def test_atribuicao_db_ip(self):
        html = (WEB / "index.html").read_text(encoding="utf-8")
        self.assertIn("IP Geolocation by DB-IP", html)
        self.assertIn("https://db-ip.com", html)
        self.assertIn("Natural Earth", html)

    def test_mapa_svg(self):
        doc = xml.dom.minidom.parse(str(WEB / "mapa.svg"))
        paths = doc.getElementsByTagName("path")
        self.assertGreaterEqual(sum(1 for p in paths if p.getAttribute("data-iso")), 170)
        texto = (WEB / "mapa.svg").read_text(encoding="utf-8")
        self.assertNotIn("<script", texto)
        self.assertIsNone(re.search(r"\son[a-z]+\s*=", texto))

    def test_ids_usados_pelo_script_existem_na_pagina(self):
        html = (WEB / "index.html").read_text(encoding="utf-8")
        for ident in re.findall(r'\$\("([\w-]+)"\)', (WEB / "app.js").read_text(encoding="utf-8")):
            self.assertIn(f'id="{ident}"', html)

    def test_estilo_tem_as_classes_do_mapa(self):
        css = (WEB / "estilo.css").read_text(encoding="utf-8")
        for nivel in range(6):
            self.assertRegex(css, rf"\.n{nivel}\b", f".n{nivel} em estilo.css")


if __name__ == "__main__":
    unittest.main()
