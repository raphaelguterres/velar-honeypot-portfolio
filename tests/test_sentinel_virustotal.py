"""Testes do enriquecimento pelo VirusTotal (API falsa): python3 -m unittest discover -s tests -v"""

import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from sentinel import enviador, virustotal  # noqa: E402
from sentinel.estado import Estado  # noqa: E402
from test_sentinel_enviador import LOG, config  # noqa: E402
from test_sentinel_envio import ApiFalsa  # noqa: E402
from test_sentinel_leitura import HoneypotFalso  # noqa: E402

AGORA = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
SHA = "a" * 64
CHAVE = "f" * 64
RESPOSTA = {"data": {"attributes": {
    "last_analysis_stats": {"malicious": 21, "suspicious": 1, "undetected": 40, "harmless": 0},
    "popular_threat_classification": {"suggested_threat_label": "trojan.outlaw/ssh"},
    "first_submission_date": 1700000000,
}}}


class Resposta:
    def __init__(self, status, corpo):
        self.status = status
        self._corpo = corpo

    def read(self):
        return self._corpo


class Conexao:
    def __init__(self, status=200, corpo=RESPOSTA):
        self.status = status
        self.corpo = json.dumps(corpo).encode() if isinstance(corpo, dict) else corpo
        self.pedidos = []
        self.fechada = False

    def request(self, metodo, caminho, body=None, headers=None):
        self.pedidos.append((metodo, caminho, body, dict(headers or {})))

    def getresponse(self):
        return Resposta(self.status, self.corpo)

    def close(self):
        self.fechada = True


class TestConsultar(unittest.TestCase):
    def test_resposta_vira_linha(self):
        con = Conexao()
        linha = virustotal.consultar(SHA, CHAVE, AGORA, fabrica_conexao=lambda: con)
        self.assertEqual(linha, {
            "FileSha256": SHA, "VtMalicious": 21, "VtSuspicious": 1, "VtUndetected": 40,
            "VtLabel": "trojan.outlaw/ssh", "VtFirstSeen": "2023-11-14T22:13:20Z",
            "LookupTime": "2026-12-18T12:00:00Z", "NotFound": False})
        self.assertTrue(con.fechada)

    def test_404_nao_achado(self):
        linha = virustotal.consultar(SHA, CHAVE, AGORA, fabrica_conexao=lambda: Conexao(404, b'{"error":{}}'))
        self.assertTrue(linha["NotFound"])
        self.assertIsNone(linha["VtMalicious"])
        self.assertEqual(linha["FileSha256"], SHA)

    def test_so_o_hash_sai(self):
        con = Conexao()
        virustotal.consultar(SHA, CHAVE, AGORA, fabrica_conexao=lambda: con)
        [(metodo, caminho, corpo, cabecalhos)] = con.pedidos
        self.assertEqual((metodo, caminho, corpo), ("GET", "/api/v3/files/" + SHA, None))
        self.assertEqual(cabecalhos["x-apikey"], CHAVE)
        self.assertEqual(virustotal.HOST, "www.virustotal.com")

    def test_sha_invalido_nao_conecta(self):
        chamadas = []
        for ruim in ("abc", "A" * 64, SHA + "\n", "../" + SHA[:61]):
            with self.assertRaises(ValueError):
                virustotal.consultar(ruim, CHAVE, AGORA, fabrica_conexao=lambda: chamadas.append(1))
        self.assertEqual(chamadas, [])

    def test_429_levanta_limite(self):
        with self.assertRaises(virustotal.Limite):
            virustotal.consultar(SHA, CHAVE, AGORA, fabrica_conexao=lambda: Conexao(429, b"{}"))

    def test_outro_erro_http_levanta(self):
        with self.assertRaises(virustotal.ErroVirusTotal):
            virustotal.consultar(SHA, CHAVE, AGORA, fabrica_conexao=lambda: Conexao(401, b"{}"))


class TestRodarConsultas(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.est = Estado(Path(self.tmp.name) / "estado.db").__enter__()
        self.addCleanup(self.est.__exit__, None, None, None)
        self.hashes = [f"{i:x}" * 64 for i in range(6)]
        self.est.enfileirar([{"EventId": f"e{i}", "FileSha256": h} for i, h in enumerate(self.hashes)])

    def hashes_na_fila(self):
        return [json.loads(c)["FileSha256"] for _id, c in self.est.pendentes(10**6, fluxo="hash")]

    def test_limite_e_espera(self):
        dormidas, consultados = [], []

        def falso(sha, chave, agora):
            consultados.append(sha)
            return {"FileSha256": sha, "LookupTime": "2026-12-18T12:00:00Z", "NotFound": False}

        n = virustotal.rodar_consultas(self.est, CHAVE, AGORA, dormir=dormidas.append, consultar=falso)
        self.assertEqual(n, 4)
        self.assertEqual(consultados, self.hashes[:4])
        self.assertEqual(dormidas, [15, 15, 15])
        self.assertEqual(self.hashes_na_fila(), self.hashes[:4])
        self.assertEqual(self.est.hashes_para_consultar(AGORA, 10), self.hashes[4:])

    def test_429_para(self):
        consultados = []

        def falso(sha, chave, agora):
            consultados.append(sha)
            if len(consultados) == 2:
                raise virustotal.Limite()
            return {"FileSha256": sha, "LookupTime": "2026-12-18T12:00:00Z", "NotFound": False}

        n = virustotal.rodar_consultas(self.est, CHAVE, AGORA, dormir=lambda s: None, consultar=falso)
        self.assertEqual(n, 1)
        self.assertEqual(len(consultados), 2)
        self.assertEqual(self.est.hashes_para_consultar(AGORA, 10), self.hashes[1:])


class TestNoEnviador(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.api = ApiFalsa([(204, {})])
        self.addCleanup(self.api.fechar)
        log = LOG + (json.dumps({"eventid": "cowrie.session.file_upload", "shasum": SHA, "filename": "x",
                                 "src_ip": "203.0.113.45", "session": "a1b2c3", "sensor": "velar-hp01",
                                 "timestamp": "2026-12-18T11:59:30Z"}) + "\n").encode()
        self.hp = HoneypotFalso({"cowrie.json": log}, excluir=b"")
        self.chave = Path(self.tmp.name) / "virustotal.key"
        self.chave.write_text(CHAVE + "\n", encoding="utf-8")

    def rodar(self, **extra):
        caminho = config(self.tmp.name, **extra)
        con = Conexao()
        codigo = enviador.main(["--config", str(caminho)], executar_ssh=self.hp, fabrica_conexao=self.api.conexao,
                               obter_token=lambda: "t", geo=None, fabrica_vt=lambda: con, dormir_vt=lambda s: None)
        return codigo, con

    def test_chave_fora_do_registro(self):
        codigo, con = self.rodar(virustotal_chave=str(self.chave))
        self.assertEqual(codigo, 0)
        self.assertEqual(len(con.pedidos), 1)
        texto = (Path(self.tmp.name) / "estado" / "execucoes.log").read_text(encoding="utf-8")
        self.assertNotIn(CHAVE, texto)
        self.assertEqual(json.loads(texto.splitlines()[-1])["hashes"], 1)
        enviados = [r for _c, _h, corpo in self.api.pedidos for r in json.loads(corpo)]
        self.assertIn({"FileSha256": SHA, "VtMalicious": 21}, [
            {k: r[k] for k in ("FileSha256", "VtMalicious")} for r in enviados if "VtMalicious" in r])

    def test_sem_chave_pula(self):
        codigo, con = self.rodar()
        self.assertEqual(codigo, 0)
        self.assertEqual(con.pedidos, [])

    def test_arquivo_da_chave_ausente_pula(self):
        codigo, con = self.rodar(virustotal_chave=str(Path(self.tmp.name) / "nao-existe.key"))
        self.assertEqual(codigo, 0)
        self.assertEqual(con.pedidos, [])


if __name__ == "__main__":
    unittest.main()
