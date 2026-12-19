"""Testes do esquema e da transformacao do enviador ao Sentinel: python3 -m unittest discover -s tests -v"""

import json
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ))
from sentinel import esquema, transformar  # noqa: E402
from painel.geoip import Provedor  # noqa: E402

HASH_OUTLAW = "a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2"
BASE = {"src_ip": "203.0.113.45", "src_port": 51234, "dst_ip": "10.0.0.5", "dst_port": 2222,
        "session": "a1b2c3d4e5f6", "sensor": "velar-hp01", "protocol": "ssh",
        "uuid": "37443e5a-f9c2-11f1-93b6-9a8f34b2ce82", "timestamp": "2026-12-17T08:35:27.219150Z"}
LOGIN = {**BASE, "eventid": "cowrie.login.success", "username": "root", "password": "segredo",
         "message": "login attempt [root/segredo] succeeded"}
NOMES = {nome for nome, _tipo in esquema.COLUNAS}


def linha(evento):
    return json.dumps(evento).encode()


def ev(eventid, **campos):
    return {**BASE, "eventid": eventid, "message": "x", **campos}


AMOSTRAS = [
    LOGIN,
    ev("cowrie.session.connect"),
    ev("cowrie.session.closed", duration_ms=61234),
    ev("cowrie.login.failed", username="admin", password="123"),
    ev("cowrie.client.version", version="SSH-2.0-Go"),
    ev("cowrie.client.kex", hassh="0a07365cc01fa9fc82608ba4019af499", hasshAlgorithms="a;b;c",
       kexAlgs=["curve25519-sha256"], keyAlgs=["ssh-ed25519"], encCS=["aes128-ctr"], macCS=["hmac-sha2-256"],
       compCS=["none"], langCS=[]),
    ev("cowrie.client.fingerprint", username="root", fingerprint="aa:bb", key="AAAA", type="ssh-rsa"),
    ev("cowrie.command.input", input="uname -a"),
    ev("cowrie.session.file_download", destfile="/home/superset/.ssh/authorized_keys",
       outfile="var/lib/cowrie/downloads/" + HASH_OUTLAW, shasum=HASH_OUTLAW, duplicate=False),
    ev("cowrie.session.file_download.failed", url="http://198.51.100.7/x.sh"),
    ev("cowrie.session.file_upload", destfile="/tmp/a", filename="a", outfile="x", shasum=HASH_OUTLAW,
       url="/tmp/a", duplicate=False),
]


class GeoFalso:
    def pais(self, ip):
        return "BR"

    def provedor(self, ip):
        return Provedor(64500, "Exemplo Telecom")


class TestEsquema(unittest.TestCase):
    def test_colunas_e_eventos(self):
        self.assertEqual(len(esquema.EVENTOS_ENVIADOS), 11)
        self.assertIn("cowrie.session.file_download.failed", esquema.EVENTOS_ENVIADOS)
        self.assertNotIn("TimeGenerated", NOMES)
        self.assertEqual(esquema.COLUNAS[0], ("EventTime", "datetime"))
        tipos = {t for _n, t in esquema.COLUNAS + esquema.COLUNAS_HASH}
        self.assertTrue(tipos <= {"string", "int", "real", "boolean", "datetime"})


class TestRegistro(unittest.TestCase):
    def test_login_vira_registro_sem_senha(self):
        r = transformar.registro(linha(LOGIN))
        texto = json.dumps(r)
        self.assertEqual(r["EventType"], "cowrie.login.success")
        self.assertEqual(r["Username"], "root")
        self.assertEqual(r["SrcIp"], "203.0.113.45")
        self.assertEqual(r["SrcNet"], "203.0.113.0/24")
        self.assertEqual(r["SrcPort"], 51234)
        self.assertEqual(r["Sensor"], "velar-hp01")
        self.assertEqual(r["SessionId"], "a1b2c3d4e5f6")
        self.assertEqual(r["EventTime"], "2026-12-17T08:35:27.219150Z")
        self.assertTrue(r["EventId"].startswith("h1_") and len(r["EventId"]) == 67)
        for proibido in ("segredo", "10.0.0.5", "message", "password"):
            self.assertNotIn(proibido, texto)

    def test_evento_fora_da_lista_nao_sai(self):
        for eid in ("cowrie.command.success", "cowrie.command.failed", "cowrie.client.size",
                    "cowrie.session.params", "cowrie.log.closed"):
            self.assertIsNone(transformar.registro(linha(ev(eid))), eid)

    def test_comando_cortado(self):
        r = transformar.registro(linha(ev("cowrie.command.input", input="a" * 5000)))
        self.assertEqual(len(r["Command"]), 4096)
        self.assertIs(r["CommandTruncated"], True)
        r = transformar.registro(linha(ev("cowrie.command.input", input="ls")))
        self.assertEqual(r["Command"], "ls")
        self.assertIs(r["CommandTruncated"], False)

    def test_kex_so_hassh(self):
        r = transformar.registro(linha(AMOSTRAS[5]))
        self.assertEqual(r["Hassh"], "0a07365cc01fa9fc82608ba4019af499")
        texto = json.dumps(r)
        for proibido in ("kexAlgs", "curve25519", "aes128-ctr", "hasshAlgorithms"):
            self.assertNotIn(proibido, texto)

    def test_gravacao_de_chave(self):
        r = transformar.registro(linha(AMOSTRAS[8]))
        self.assertEqual(r["FileSha256"], HASH_OUTLAW)
        self.assertEqual(r["DestFile"], "/home/superset/.ssh/authorized_keys")
        self.assertNotIn("Url", r)
        self.assertNotIn("UrlMasked", r)

    def test_download_com_url_de_ip(self):
        r = transformar.registro(linha(AMOSTRAS[9]))
        self.assertEqual(r["Url"], "http://198.51.100.7/x.sh")
        self.assertEqual(r["UrlMasked"], "hxxp://[198.51.100.0/24]/x.sh")

    def test_url_com_ip_mascarada(self):
        self.assertEqual(transformar.mascarar_url("http://198.51.100.7:8080/x.sh"),
                         "hxxp://[198.51.100.0/24]:8080/x.sh")
        self.assertEqual(transformar.mascarar_url("https://[2001:db8:abcd:12::1]/a"),
                         "hxxps://[2001:db8:abcd::/48]/a")
        self.assertEqual(transformar.mascarar_url("http://bad.example/x.sh"), "http://bad.example/x.sh")
        self.assertEqual(transformar.mascarar_url("::nada::"), "")

    def test_url_com_ip_disfarcado_mascarada(self):
        # decimal, hexa, octal, ponto final e IP dentro do nome (nip.io, sslip.io): nenhum IP completo sobra
        casos = {
            "http://3405803777/x.sh": "hxxp://[203.0.113.0/24]/x.sh",
            "http://0xCB007105/x": "hxxp://[203.0.113.0/24]/x",
            "http://0313.0.0161.5/x": "hxxp://[203.0.113.0/24]/x",
            "http://203.0.113.5./x": "hxxp://[203.0.113.0/24]/x",
            "http://203.0.113.5.nip.io/x": "hxxp://[203.0.113.0/24].nip.io/x",
            "http://203-0-113-5.sslip.io:81/x": "hxxp://[203.0.113.0/24].sslip.io:81/x",
        }
        for url, esperado in casos.items():
            self.assertEqual(transformar.mascarar_url(url), esperado, url)
        for url in ("http://bad.example/x.sh", "http://cdn1.example/a", "http://1.example/b"):
            self.assertEqual(transformar.mascarar_url(url), url)

    def test_rede(self):
        self.assertEqual(transformar.rede("203.0.113.45"), "203.0.113.0/24")
        self.assertEqual(transformar.rede("2001:db8:abcd:12::1"), "2001:db8:abcd::/48")
        self.assertIsNone(transformar.rede("lixo"))

    def test_malformado_descartado(self):
        for bruta in (b"{nao json", b"[]", b"\xff\xfe", b"", b"null",
                      linha({**LOGIN, "src_ip": "x"}), linha({**LOGIN, "src_ip": 7}),
                      linha({**LOGIN, "sensor": "outro"}), linha({**LOGIN, "timestamp": "ontem"}),
                      linha({**LOGIN, "eventid": 7}), b'{"eventid": ' + b"[" * 100000):
            self.assertIsNone(transformar.registro(bruta), bruta[:40])
        r = transformar.registro(linha({**LOGIN, "src_port": "abc", "username": ["lista"]}))
        self.assertNotIn("SrcPort", r)
        self.assertNotIn("Username", r)

    def test_linha_que_nao_vira_json_valido_descartada(self):
        # surrogate solto quebra o encode em UTF-8; NaN vira JSON inválido e a API recusa o lote
        surrogate = linha(LOGIN).replace(b'"root"', b'"x\\ud800y"')
        self.assertIn(b"ud800", surrogate)
        nan = linha(ev("cowrie.session.closed")).rstrip(b"}\n") + b', "duration_ms": NaN}\n'
        infinito = nan.replace(b"NaN", b"Infinity")
        for bruta in (surrogate, nan, infinito):
            self.assertIsNone(transformar.registro(bruta), bruta[-60:])

    def test_texto_livre_tem_teto(self):
        grande = "a" * 1_000_000
        r = transformar.registro(linha(ev("cowrie.session.file_download", url="http://x.example/" + grande,
                                          destfile="/tmp/" + grande, shasum="0" * 64)))
        self.assertEqual(len(r["Url"]), esquema.LIMITE_TEXTO)
        self.assertEqual(len(r["DestFile"]), esquema.LIMITE_TEXTO)
        r = transformar.registro(linha({**LOGIN, "username": grande}))
        self.assertEqual(len(r["Username"]), esquema.LIMITE_TEXTO)

    def test_unicode_passa(self):
        r = transformar.registro(linha(ev("cowrie.command.input", input="echo 'olá ✓'")))
        self.assertEqual(r["Command"], "echo 'olá ✓'")

    def test_event_id_estavel(self):
        self.assertEqual(transformar.event_id(b"x\n"), transformar.event_id(b"x"))
        self.assertEqual(transformar.event_id(b"x\r\n"), transformar.event_id(b"x"))
        self.assertNotEqual(transformar.event_id(b"x"), transformar.event_id(b"y"))
        self.assertEqual(transformar.registro(linha(LOGIN))["EventId"], transformar.event_id(linha(LOGIN)))

    def test_colunas_do_registro_estao_no_esquema(self):
        for evento in AMOSTRAS:
            r = transformar.registro(linha(evento))
            self.assertIsNotNone(r, evento["eventid"])
            self.assertTrue(set(r) <= NOMES, set(r) - NOMES)
            self.assertNotIn("password", json.dumps(r))

    def test_duracao_em_segundos(self):
        r = transformar.registro(linha(AMOSTRAS[2]))
        self.assertAlmostEqual(r["DurationSeconds"], 61.234)

    def test_geo(self):
        r = transformar.registro(linha(LOGIN), GeoFalso())
        self.assertEqual(r["Country"], "BR")
        self.assertEqual(r["AsnLabel"], "AS64500 Exemplo Telecom")
        r = transformar.registro(linha(LOGIN))
        self.assertNotIn("Country", r)
        self.assertNotIn("AsnLabel", r)


class TestPulsacao(unittest.TestCase):
    def test_pulsacao(self):
        agora = datetime(2026, 12, 18, 12, 0, 5, tzinfo=timezone.utc)
        p = transformar.pulsacao(agora, 10, 3)
        self.assertEqual(p["EventType"], "velar.sender.heartbeat")
        self.assertEqual((p["SenderSent"], p["SenderBacklog"]), (10, 3))
        self.assertEqual(p["EventTime"], "2026-12-18T12:00:05Z")
        self.assertEqual(p["Sensor"], "velar-hp01")
        self.assertRegex(p["EventId"], r"^h1_[0-9a-f]{64}$")
        self.assertEqual(p["EventId"], transformar.pulsacao(agora, 0, 0)["EventId"])
        self.assertTrue(set(p) <= NOMES)


if __name__ == "__main__":
    unittest.main()
