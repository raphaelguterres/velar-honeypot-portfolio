"""Testes do envio em lotes à Logs Ingestion API (servidor falso local): python3 -m unittest discover -s tests -v"""

import http.client
import json
import socket
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ))
from sentinel import envio, estado  # noqa: E402

AGORA = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
DCR = "dcr-" + "a" * 32


class ApiFalsa:
    """Servidor local que responde com a lista de status programada (o último se repete)."""

    def __init__(self, respostas):
        self.respostas = respostas if callable(respostas) else list(respostas)
        self.pedidos = []
        api = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                corpo = self.rfile.read(int(self.headers["Content-Length"]))
                api.pedidos.append((self.path, dict(self.headers), corpo))
                if callable(api.respostas):
                    status, extra = api.respostas(corpo)
                else:
                    status, extra = api.respostas.pop(0) if len(api.respostas) > 1 else api.respostas[0]
                self.send_response(status)
                for nome, valor in extra.items():
                    self.send_header(nome, valor)
                texto = b"" if status == 204 else b'{"erro": "203.0.113.45"}'
                self.send_header("Content-Length", str(len(texto)))
                self.end_headers()
                self.wfile.write(texto)

            def log_message(self, *_a):
                pass

        self.servidor = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.porta = self.servidor.server_address[1]
        threading.Thread(target=self.servidor.serve_forever, daemon=True).start()

    def conexao(self):
        return http.client.HTTPConnection("127.0.0.1", self.porta, timeout=5)

    def fechar(self):
        self.servidor.shutdown()
        self.servidor.server_close()


def porta_fechada():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    porta = s.getsockname()[1]
    s.close()
    return lambda: http.client.HTTPConnection("127.0.0.1", porta, timeout=2)


def reg(n, tamanho=400):
    return {"EventId": "h1_" + f"{n:064x}", "Command": "x" * tamanho}


class TestEnvio(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.est = estado.Estado(Path(self.tmp.name) / "e.db").__enter__()
        self.esperas = []

    def tearDown(self):
        self.est.__exit__(None, None, None)
        self.tmp.cleanup()

    def enviador(self, fabrica, **kw):
        opcoes = dict(endpoint="https://x.brazilsouth-1.ingest.monitor.azure.com", dcr_id=DCR,
                      stream="Custom-VelarHoneypot", fluxo="principal", obter_token=lambda: "t",
                      limite_bytes_dia=10**9, limite_eventos_dia=10**6, fabrica_conexao=fabrica,
                      dormir=self.esperas.append)
        opcoes.update(kw)
        return envio.Enviador(self.est, **opcoes)

    def test_caminho_stream(self):
        self.assertEqual(envio.caminho_stream(DCR, "Custom-VelarHoneypot"),
                         f"/dataCollectionRules/{DCR}/streams/Custom-VelarHoneypot?api-version=2023-01-01")

    def test_aceito_marca_enviados(self):
        api = ApiFalsa([(204, {})])
        self.addCleanup(api.fechar)
        self.est.enfileirar([reg(1), reg(2), reg(3)])
        r = self.enviador(api.conexao).enviar_pendentes(AGORA)
        self.assertEqual((r.enviados, r.lotes, r.parou), (3, 1, None))
        self.assertEqual(self.est.quantos_pendentes(), 0)
        caminho, cabecalhos, corpo = api.pedidos[0]
        self.assertIn("/streams/Custom-VelarHoneypot", caminho)
        self.assertEqual(cabecalhos["Authorization"], "Bearer t")
        self.assertEqual(cabecalhos["Content-Type"], "application/json")
        self.assertEqual([r["EventId"] for r in json.loads(corpo)], [reg(n)["EventId"] for n in (1, 2, 3)])

    def test_sem_pendentes_nem_pede_token(self):
        def token_proibido():
            raise AssertionError("token pedido sem pendentes")
        r = self.enviador(porta_fechada(), obter_token=token_proibido).enviar_pendentes(AGORA)
        self.assertEqual((r.enviados, r.lotes, r.parou), (0, 0, None))

    def test_lotes_ate_950_mil_bytes(self):
        api = ApiFalsa([(204, {})])
        self.addCleanup(api.fechar)
        self.est.enfileirar([reg(n, 450) for n in range(2500)])
        r = self.enviador(api.conexao).enviar_pendentes(AGORA)
        self.assertEqual(r.enviados, 2500)
        self.assertGreater(len(api.pedidos), 1)
        self.assertTrue(all(len(corpo) <= 950_000 for _c, _h, corpo in api.pedidos))

    def test_429_espera_e_repete(self):
        api = ApiFalsa([(429, {"Retry-After": "1"}), (204, {})])
        self.addCleanup(api.fechar)
        self.est.enfileirar([reg(1)])
        r = self.enviador(api.conexao).enviar_pendentes(AGORA)
        self.assertEqual((r.enviados, r.parou), (1, None))
        self.assertEqual(self.esperas, [5])

    def test_queda_no_meio(self):
        api = ApiFalsa([(204, {})])
        self.addCleanup(api.fechar)
        fechada = porta_fechada()
        chamadas = []

        def fabrica():
            chamadas.append(1)
            return api.conexao() if len(chamadas) == 1 else fechada()

        self.est.enfileirar([reg(n, 450) for n in range(2500)])
        r = self.enviador(fabrica).enviar_pendentes(AGORA)
        self.assertEqual(r.parou, "connection_failed")
        self.assertGreater(r.enviados, 0)
        self.assertEqual(self.est.quantos_pendentes(), 2500 - r.enviados)
        self.assertEqual(len(chamadas), 1 + 3)

    def test_ambiguo_fica_na_fila(self):
        api = ApiFalsa([(500, {})])
        self.addCleanup(api.fechar)
        self.est.enfileirar([reg(1)])
        r = self.enviador(api.conexao).enviar_pendentes(AGORA)
        self.assertEqual((r.enviados, r.parou), (0, "ambiguous_delivery"))
        self.assertEqual(self.est.quantos_pendentes(), 1)

    def test_cota_para_o_envio(self):
        self.est.enfileirar([reg(1), reg(2), reg(3)])
        r = self.enviador(porta_fechada(), limite_eventos_dia=1).enviar_pendentes(AGORA)
        self.assertEqual((r.enviados, r.parou), (0, "cota"))

    def test_rejeitado_sem_vazar(self):
        api = ApiFalsa([(400, {})])
        self.addCleanup(api.fechar)
        self.est.enfileirar([reg(1)])
        r = self.enviador(api.conexao).enviar_pendentes(AGORA)
        self.assertEqual(r.parou, "rejected")
        self.assertNotIn("203.0.113.", repr(r))

    def test_registro_recusado_e_isolado_e_o_resto_segue(self):
        # um registro que a API recusa (400) não pode travar a fila: o lote é dividido até isolá-lo
        api = ApiFalsa(lambda corpo: (400, {}) if b"VENENO" in corpo else (204, {}))
        self.addCleanup(api.fechar)
        self.est.enfileirar([reg(1), reg(2), reg(3), {**reg(4), "Command": "VENENO"}, reg(5), reg(6)])
        r = self.enviador(api.conexao).enviar_pendentes(AGORA)
        self.assertEqual((r.enviados, r.descartados, r.parou), (5, 1, None))
        self.assertEqual(self.est.quantos_pendentes(), 0)

    def test_recusa_de_tudo_nao_descarta_nada(self):
        # recusa geral (esquema, DCR errada) não é veneno: nada sai da fila
        api = ApiFalsa([(400, {})])
        self.addCleanup(api.fechar)
        self.est.enfileirar([reg(1), reg(2), reg(3)])
        r = self.enviador(api.conexao).enviar_pendentes(AGORA)
        self.assertEqual((r.enviados, r.descartados, r.parou), (0, 0, "rejected"))
        self.assertEqual(self.est.quantos_pendentes(), 3)

    def test_registro_maior_que_o_lote_nao_trava_a_fila(self):
        api = ApiFalsa([(204, {})])
        self.addCleanup(api.fechar)
        self.est.enfileirar([reg(1, 1_000_000), reg(2)])
        r = self.enviador(api.conexao).enviar_pendentes(AGORA)
        self.assertEqual((r.enviados, r.descartados, r.parou), (1, 1, None))
        self.assertEqual(self.est.quantos_pendentes(), 0)

    def test_espera(self):
        self.assertEqual(envio.espera((), 5), 5)
        self.assertEqual(envio.espera(("30",), 5), 30)
        self.assertIsNone(envio.espera(("999999",), 5))
        self.assertIsNone(envio.espera(("1", "2"), 5))
        self.assertIsNone(envio.espera(("amanhã",), 5))


if __name__ == "__main__":
    unittest.main()
