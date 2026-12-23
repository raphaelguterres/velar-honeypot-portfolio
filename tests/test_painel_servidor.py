"""Testes do servidor local do painel: python3 -m unittest discover -s tests -v"""

import http.client
import json
import re
import socket
import sys
import tempfile
import threading
import time
import unittest
from datetime import date, datetime, timezone
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ))
from painel import geoip, modelo, servidor  # noqa: E402
from painel.geoip import Provedor  # noqa: E402

AGORA = datetime(2026, 12, 17, 5, 0, tzinfo=timezone.utc)
TOKEN = "token-de-teste-123"


def ev(eid, sessao="s1", ip="203.0.113.45", ts="2026-12-17T04:16:44.000001Z", **campos):
    return json.dumps({"eventid": eid, "session": sessao, "src_ip": ip, "timestamp": ts, **campos})


class BaseFalsa:
    disponivel = True

    def pais(self, ip):
        return "NL"

    def provedor(self, ip):
        return Provedor(64500, "Exemplo")

    def mes(self):
        return date(2026, 10, 1)

    def idade_dias(self, hoje):
        return (hoje - date(2026, 10, 1)).days


class ColetorFalso:
    estado = "conectado"
    avisos = ["aviso da coleta"]

    def __init__(self):
        self.janelas_carregadas = {"24h"}
        self.pedidas = []

    def carregar_historico(self, janela):
        self.pedidas.append(janela)
        self.janelas_carregadas = self.janelas_carregadas | {janela}
        return True


class Resposta:
    def __init__(self, r):
        self.status = r.status
        self._cabecalhos = r.headers
        self._corpo = r.read()
        r.close()

    def getheader(self, nome):
        return self._cabecalhos.get(nome)

    def read(self):
        return self._corpo


class TestServidor(unittest.TestCase):
    def setUp(self, coletor=None):
        self.painel = modelo.Painel(BaseFalsa())
        self.iniciar(self.painel, coletor, BaseFalsa())

    def iniciar(self, painel, coletor, base):
        """Sobe um servidor de teste; self.pedir passa a falar com ele."""
        self.servidor = servidor.criar_servidor(painel, coletor, base, token=TOKEN, relogio=lambda: AGORA)
        self.porta = self.servidor.porta
        fio = threading.Thread(target=self.servidor.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        fio.start()
        self.addCleanup(fio.join, 5)
        self.addCleanup(self.servidor.server_close)
        self.addCleanup(self.servidor.shutdown)

    def pedir(self, caminho, metodo="GET", host=None, cookie=True):
        conexao = http.client.HTTPConnection("127.0.0.1", self.porta, timeout=5)
        self.addCleanup(conexao.close)
        cabecalhos = {"Host": host or f"127.0.0.1:{self.porta}"}
        if cookie:
            cabecalhos["Cookie"] = f"painel={TOKEN}"
        conexao.request(metodo, caminho, headers=cabecalhos)
        return Resposta(conexao.getresponse())

    def abrir_sse(self):
        conexao = http.client.HTTPConnection("127.0.0.1", self.porta, timeout=3)
        self.addCleanup(conexao.close)
        conexao.request("GET", "/api/eventos",
                        headers={"Host": f"127.0.0.1:{self.porta}", "Cookie": f"painel={TOKEN}"})
        resposta = conexao.getresponse()
        self.addCleanup(resposta.close)
        self.assertEqual(resposta.getheader("Content-Type"), "text/event-stream; charset=utf-8")
        return resposta

    @staticmethod
    def proxima_data(resposta):
        while True:
            linha = resposta.readline().decode()
            if not linha:
                raise AssertionError("o fluxo SSE terminou")
            if linha.startswith("data: "):
                return linha[len("data: "):].strip()

    def test_terminal_entrega_as_linhas_novas(self):
        self.painel.adicionar_linha(ev("cowrie.session.connect"))
        self.painel.adicionar_linha(ev("cowrie.login.success", username="root", password="1"))
        r = json.loads(self.pedir("/api/terminal?desde=1").read())
        self.assertEqual([(l["seq"], l["tipo"]) for l in r["linhas"]], [(2, "LOGIN OK")])
        self.assertEqual(r["ultimo"], 2)
        self.assertEqual(json.loads(self.pedir("/api/terminal").read())["ultimo"], 2)

    def test_terminal_recusa_desde_invalido(self):
        for caminho in ("/api/terminal?desde=abc", "/api/terminal?desde=-1", "/api/terminal?desde=" + "9" * 20):
            self.assertEqual(self.pedir(caminho).status, 400, caminho)

    def test_terminal_exige_token(self):
        self.assertEqual(self.pedir("/api/terminal", cookie=False).status, 401)

    def test_recusa_host_errado(self):
        for host in (f"localhost:{self.porta}", "exemplo.invalid", f"127.0.0.1:{self.porta + 1}"):
            self.assertEqual(self.pedir("/api/estado?janela=24h", host=host).status, 421, host)

    def test_exige_token(self):
        self.assertEqual(self.pedir("/api/estado?janela=24h", cookie=False).status, 401)
        self.assertEqual(self.pedir("/?t=errado", cookie=False).status, 401)
        self.assertEqual(self.pedir("/?t=t%C3%A9rr%C3%A1d%C3%B5", cookie=False).status, 401)
        r = self.pedir(f"/?t={TOKEN}", cookie=False)
        self.assertEqual(r.status, 303)
        self.assertEqual(r.getheader("Location"), "/")
        self.assertIn(f"painel={TOKEN}", r.getheader("Set-Cookie"))
        self.assertIn("HttpOnly", r.getheader("Set-Cookie"))
        self.assertIn("SameSite=Strict", r.getheader("Set-Cookie"))
        self.assertEqual(self.pedir("/api/estado?janela=24h").status, 200)

    def test_so_get(self):
        for metodo in ("POST", "PUT", "DELETE", "PATCH", "HEAD", "INVENTADO"):
            self.assertEqual(self.pedir("/api/estado?janela=24h", metodo=metodo).status, 405, metodo)

    def test_cabecalhos_de_seguranca(self):  # (RF 1)
        r = self.pedir("/api/estado?janela=24h")
        self.assertEqual(r.getheader("Content-Type"), "application/json; charset=utf-8")
        self.assertEqual(r.getheader("X-Content-Type-Options"), "nosniff")
        self.assertEqual(r.getheader("Content-Security-Policy"), servidor.CSP)
        self.assertIn("script-src 'self'", r.getheader("Content-Security-Policy"))
        self.assertEqual(r.getheader("X-Frame-Options"), "DENY")
        self.assertEqual(r.getheader("Referrer-Policy"), "no-referrer")
        self.assertEqual(r.getheader("Cache-Control"), "no-store")
        pagina = self.pedir("/").read().decode()
        self.assertIn("<svg", pagina)
        self.assertIsNone(re.search(r"<script(?![^>]*\bsrc=)", pagina))
        self.assertEqual(self.pedir("/", cookie=False).getheader("X-Frame-Options"), "DENY")

    def test_texto_de_atacante_volta_como_json(self):  # (RF 1)
        self.painel.adicionar_linha(ev("cowrie.login.failed", username="<script>alert(1)</script>",
                                       password="x"))
        corpo = self.pedir("/api/ip?ip=203.0.113.45").read().decode()
        self.assertNotIn("&lt;", corpo)
        self.assertEqual(json.loads(corpo)["sessoes"][0]["logins"][0]["usuario"], "<script>alert(1)</script>")

    def test_estado_avisa_sem_bases(self):  # (spec, 9: painel sem as bases)
        with tempfile.TemporaryDirectory() as vazia:
            sem_bases = geoip.BaseIP.da_pasta(Path(vazia))
        self.iniciar(modelo.Painel(sem_bases), None, sem_bases)
        estado = json.loads(self.pedir("/api/estado?janela=24h").read())
        self.assertEqual(estado["base"], {"disponivel": False, "mes": None, "idade_dias": None})
        self.assertIn("Sem bases de geolocalização: rode python painel\\atualizar-bases.py", estado["avisos"])
        self.assertEqual(estado["mapa"], {})

    def test_estado_filtra_por_pais_menos_o_mapa(self):  # (spec, 2: o clique filtra a tela)
        self.painel.adicionar_linha(ev("cowrie.login.failed", username="root", password="x"))
        outro = json.loads(self.pedir("/api/estado?janela=24h&pais=US").read())
        self.assertEqual((outro["pais"], outro["resumo"]["sessoes"], outro["rankings"]["senhas"]), ("US", 0, []))
        self.assertEqual(outro["mapa"], {"NL": 1})
        self.assertEqual(sum(x["sessoes"] for x in outro["linha_do_tempo"]["itens"]), 0)
        nl = json.loads(self.pedir("/api/estado?janela=24h&pais=NL").read())
        self.assertEqual((nl["resumo"]["sessoes"], nl["rankings"]["senhas"]), (1, [["x", 1]]))
        self.assertEqual(sum(x["sessoes"] for x in nl["linha_do_tempo"]["itens"]), 1)
        self.assertIn(nl["tecnicas"][0]["id"], ("T1110", "T1078"))
        self.assertIsNone(json.loads(self.pedir("/api/estado?janela=24h").read())["pais"])
        self.assertEqual(self.pedir("/api/estado?janela=24h&pais=usa").status, 400)

    def test_surrogate_sozinho_nao_derruba_a_api(self):  # (RF 1, RF 2)
        sozinho = chr(0xD800)  # o JSON do Cowrie pode trazer um surrogate escapado e sem par
        self.painel.adicionar_linha(ev("cowrie.login.failed", username="root", password=sozinho))
        self.painel.adicionar_linha(ev("cowrie.command.input", input="echo " + sozinho))
        for caminho in ("/api/estado?janela=24h", "/api/sessoes?janela=24h", "/api/ip?ip=203.0.113.45"):
            self.assertEqual(self.pedir(caminho).status, 200, caminho)
        detalhe = json.loads(self.pedir("/api/ip?ip=203.0.113.45").read())
        self.assertEqual(detalhe["sessoes"][0]["logins"][0]["senha"], sozinho)
        self.assertEqual(detalhe["sessoes"][0]["comandos"], ["echo " + sozinho])

    def test_parametros_invalidos(self):
        for caminho in ("/api/estado?janela=1y", "/api/sessoes?janela=24h&pagina=abc",
                        "/api/sessoes?janela=24h&pagina=0", "/api/sessoes?janela=24h&pais=bra",
                        "/api/ip?ip=1.2.3", "/api/ip"):
            self.assertEqual(self.pedir(caminho).status, 400, caminho)
        for caminho in ("/nao-existe", "/../servidor.py", "/mapa.svg", "/index.html"):
            self.assertEqual(self.pedir(caminho).status, 404, caminho)
        self.assertEqual(self.pedir("/api/ip?ip=192.0.2.200").status, 404)
        self.assertEqual(self.pedir("/app.js").status, 200)
        sessoes = json.loads(self.pedir("/api/sessoes?janela=7d&pais=NL&pagina=2").read())
        self.assertEqual((sessoes["total"], sessoes["pagina"]), (0, 2))

    def test_sse_envia_versao(self):
        resposta = self.abrir_sse()
        self.assertTrue(self.proxima_data(resposta).startswith("0-"))
        self.painel.adicionar_linha(ev("cowrie.session.connect"))
        self.assertEqual(self.proxima_data(resposta), "1-sem coleta")

    def test_porta_exclusiva(self):
        outro = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(outro.close)
        outro.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        with self.assertRaises(OSError):
            outro.bind(("127.0.0.1", self.porta))

    def test_estado_avisa_base_velha(self):
        estado = json.loads(self.pedir("/api/estado?janela=24h").read())
        self.assertEqual(estado["base"], {"disponivel": True, "mes": "2026-10-01", "idade_dias": 77})
        self.assertTrue(any("atualizar-bases.py" in aviso for aviso in estado["avisos"]))
        self.assertEqual((estado["estado"], estado["carregando"], estado["janela"]), ("sem coleta", False, "24h"))
        self.assertEqual(estado["agora"], "2026-12-17T05:00:00.000000Z")


class TestServidorComColetor(TestServidor):
    def setUp(self):
        self.coletor = ColetorFalso()
        super().setUp(self.coletor)

    def test_janela_nova_dispara_carga(self):
        primeiro = json.loads(self.pedir("/api/estado?janela=7d").read())
        self.assertTrue(primeiro["carregando"])
        limite = time.monotonic() + 5
        while "7d" not in self.coletor.pedidas and time.monotonic() < limite:
            time.sleep(0.01)
        self.assertEqual(self.coletor.pedidas, ["7d"])
        estado = json.loads(self.pedir("/api/estado?janela=24h").read())
        self.assertEqual((estado["estado"], estado["carregando"]), ("conectado", False))
        self.assertIn("aviso da coleta", estado["avisos"])

    # os testes herdados sem coletor nao se aplicam aqui
    test_sse_envia_versao = test_estado_avisa_base_velha = None


if __name__ == "__main__":
    unittest.main()

