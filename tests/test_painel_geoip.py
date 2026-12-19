"""Testes da geolocalizacao local do painel: python3 -m unittest discover -s tests -v"""

import gzip
import importlib.util
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ))
from painel import geoip  # noqa: E402


def carregar_script(nome):
    """Carrega um script do painel com hifen no nome (nao importavel direto)."""
    spec = importlib.util.spec_from_file_location(
        nome.removesuffix(".py").replace("-", "_"), RAIZ / "painel" / nome)
    modulo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modulo)
    return modulo


def gravar_gz(pasta, nome, linhas):
    with gzip.open(Path(pasta) / nome, "wt", encoding="utf-8", newline="") as f:
        f.write("\n".join(linhas) + "\n")


PAIS = [
    "0.0.0.0,0.255.255.255,ZZ",
    "1.0.0.0,1.0.0.255,AU",
    "1.0.1.0,1.0.3.255,CN",
    "2001:200::,2001:200:ffff::,JP",
    "8.8.8.0,8.8.8.255,US",
]
ASN = [
    '1.0.0.0,1.0.0.255,13335,"Cloudflare, Inc."',
    '2001:200::,2001:200:ffff::,2500,"WIDE Project"',
    '8.8.8.0,8.8.8.255,15169,"Google LLC"',
]


class TestBaseIP(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.pasta = Path(tmp.name)
        gravar_gz(self.pasta, "dbip-country-lite-2026-12.csv.gz", PAIS)
        gravar_gz(self.pasta, "dbip-asn-lite-2026-12.csv.gz", ASN)
        self.base = geoip.BaseIP.da_pasta(self.pasta)

    def test_pais_nas_bordas(self):
        base = self.base
        self.assertTrue(base.disponivel)
        self.assertEqual(base.pais("1.0.0.0"), "AU")
        self.assertEqual(base.pais("1.0.0.255"), "AU")
        self.assertEqual(base.pais("1.0.1.0"), "CN")
        self.assertEqual(base.pais("1.0.3.255"), "CN")
        self.assertIsNone(base.pais("1.0.4.0"))
        self.assertIsNone(base.pais("0.1.2.3"))  # ZZ = reservado
        self.assertEqual(base.pais("8.8.8.8"), "US")

    def test_provedor_com_virgula_no_nome(self):
        self.assertEqual(self.base.provedor("1.0.0.1"), geoip.Provedor(13335, "Cloudflare, Inc."))
        self.assertEqual(self.base.provedor("1.0.0.1").rotulo(), "AS13335 Cloudflare, Inc.")
        self.assertIsNone(self.base.provedor("1.0.4.1"))

    def test_ip_invalido_ou_ipv6(self):
        for ip in ("", "abc", "1.2.3", "2001:db8::1", "2001:200::1"):
            self.assertIsNone(self.base.pais(ip), ip)
            self.assertIsNone(self.base.provedor(ip), ip)

    def test_sem_bases(self):
        with tempfile.TemporaryDirectory() as vazia:
            base = geoip.BaseIP.da_pasta(Path(vazia))
        self.assertFalse(base.disponivel)
        self.assertIsNone(base.pais("1.0.0.1"))
        self.assertIsNone(base.provedor("1.0.0.1"))
        self.assertIsNone(base.mes())
        self.assertIsNone(base.idade_dias(date(2026, 12, 17)))

    def test_escolhe_a_base_mais_nova_e_idade(self):
        gravar_gz(self.pasta, "dbip-country-lite-2026-11.csv.gz", ["1.0.0.0,1.0.0.255,BR"] * 3)
        base = geoip.BaseIP.da_pasta(self.pasta)
        self.assertEqual(base.mes(), date(2026, 12, 1))
        self.assertEqual(base.idade_dias(date(2027, 1, 20)), 50)
        self.assertEqual(base.pais("1.0.0.1"), "AU")  # veio da base de 2026-12


class TestAtualizarBases(unittest.TestCase):
    def test_nomes_do_mes_e_mes_anterior(self):
        atualizar = carregar_script("atualizar-bases.py")
        self.assertEqual(atualizar.nomes_do_mes(2026, 12), [
            ("https://download.db-ip.com/free/dbip-country-lite-2026-12.csv.gz",
             "dbip-country-lite-2026-12.csv.gz"),
            ("https://download.db-ip.com/free/dbip-asn-lite-2026-12.csv.gz",
             "dbip-asn-lite-2026-12.csv.gz"),
        ])
        self.assertEqual(atualizar.mes_anterior(2027, 1), (2026, 12))
        self.assertEqual(atualizar.mes_anterior(2026, 12), (2026, 11))


if __name__ == "__main__":
    unittest.main()
