"""Nenhum IP completo nos documentos do Sentinel e dos casos: python3 -m unittest discover -s tests -v"""

import ipaddress
import re
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
DOCUMENTACAO = [ipaddress.ip_network(r) for r in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
# IPv4 que não é seguido de "/" (rede, como 203.0.113.0/24, pode aparecer); um ponto
# depois só descarta o achado quando vem outro número (4.14.9.1.2 não é IP)
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d|/)")


def documentos():
    return sorted([*RAIZ.glob("docs/sentinel/*.md"), *RAIZ.glob("docs/casos/*.md")])


def ips_fora_da_documentacao(texto):
    fora = []
    for achado in IPV4.findall(texto):
        try:
            ip = ipaddress.ip_address(achado)
        except ValueError:
            continue  # quatro números que não são IP (versão, data)
        if not any(ip in rede for rede in DOCUMENTACAO):
            fora.append(achado)
    return fora


class TestDocumentos(unittest.TestCase):
    def test_ha_documentos(self):
        nomes = {p.name for p in documentos()}
        self.assertLessEqual({"README.md", "triagem.md", "lgpd.md"}, nomes)

    def test_nenhum_ip_completo_nos_documentos(self):
        for caminho in documentos():
            fora = ips_fora_da_documentacao(caminho.read_text(encoding="utf-8"))
            self.assertEqual(fora, [], caminho.relative_to(RAIZ))

    def test_detector(self):
        self.assertEqual(ips_fora_da_documentacao("8.8.8.8 e 203.0.113.7 e 45.9.0.0/24 e 4.14.9"), ["8.8.8.8"])
        # IP no fim da frase, antes do ponto final, também conta (revisão final, I4)
        self.assertEqual(ips_fora_da_documentacao("a origem foi 8.8.4.4. Depois, 1.2.3.4, e 9.9.9.9:22"),
                         ["8.8.4.4", "1.2.3.4", "9.9.9.9"])


if __name__ == "__main__":
    unittest.main()
