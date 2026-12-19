"""Testes do enviador completo (ssh falso, API falsa, token falso): python3 -m unittest discover -s tests -v"""

import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from sentinel import enviador  # noqa: E402
from test_sentinel_envio import ApiFalsa  # noqa: E402
from test_sentinel_leitura import HoneypotFalso  # noqa: E402

AGORA = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
BASE = {"src_port": 51234, "session": "a1b2c3", "sensor": "velar-hp01", "timestamp": "2026-12-18T11:59:00Z"}


def linha(**campos):
    return (json.dumps({**BASE, **campos}) + "\n").encode()


LOG = (linha(eventid="cowrie.login.success", username="root", password="x", src_ip="203.0.113.45")
       + linha(eventid="cowrie.login.success", username="root", password="x", src_ip="203.0.113.9")
       + linha(eventid="cowrie.command.success", input="ls", src_ip="203.0.113.45"))


def config(pasta, **extra):
    dados = {"tenant_id": "11111111-2222-3333-4444-555555555555",
             "client_id": "66666666-7777-8888-9999-000000000000",
             "certificado_der": str(Path(pasta) / "c.der"), "chave_pem": str(Path(pasta) / "c.pem"),
             "endpoint": "https://exemplo.brazilsouth-1.ingest.monitor.azure.com",
             "dcr_id": "dcr-" + "0" * 32, "pasta_estado": str(Path(pasta) / "estado"), **extra}
    caminho = Path(pasta) / "config.json"
    caminho.write_text(json.dumps(dados), encoding="utf-8")
    return caminho


class TestEnviador(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.api = ApiFalsa([(204, {})])
        self.addCleanup(self.api.fechar)
        self.hp = HoneypotFalso({"cowrie.json": LOG}, excluir=b"203.0.113.9\n")
        self.caminho = config(self.tmp.name)

    def injecoes(self):
        return dict(executar_ssh=self.hp, fabrica_conexao=self.api.conexao, obter_token=lambda: "t", geo=None)

    def recebidos(self):
        return [r for _c, _h, corpo in self.api.pedidos for r in json.loads(corpo)]

    def registro_execucao(self):
        texto = (Path(self.tmp.name) / "estado" / "execucoes.log").read_text(encoding="utf-8")
        return texto, [json.loads(l) for l in texto.splitlines()]

    def test_execucao_completa(self):
        self.assertEqual(enviador.main(["--config", str(self.caminho)], **self.injecoes()), 0)
        tipos = [r["EventType"] for r in self.recebidos()]
        self.assertEqual(tipos, ["cowrie.login.success", "velar.sender.heartbeat"])
        pulsacao = self.recebidos()[-1]
        self.assertEqual((pulsacao["SenderSent"], pulsacao["SenderBacklog"]), (1, 0))
        texto, linhas = self.registro_execucao()
        self.assertNotIn("203.0.113.", texto)
        self.assertEqual((linhas[0]["lidas"], linhas[0]["enviados"], linhas[0]["erro"]), (3, 1, None))

    def test_segunda_execucao_nao_reenvia(self):
        enviador.main(["--config", str(self.caminho)], **self.injecoes())
        self.api.pedidos.clear()
        enviador.main(["--config", str(self.caminho)], **self.injecoes())
        self.assertEqual([r["EventType"] for r in self.recebidos()], ["velar.sender.heartbeat"])

    def test_rede_excluida_fica_no_pc(self):
        self.hp.excluir = b"203.0.113.0/24  # casa\n"
        enviador.main(["--config", str(self.caminho)], **self.injecoes())
        self.assertEqual([r["EventType"] for r in self.recebidos()], ["velar.sender.heartbeat"])

    def test_excluir_ilegivel_nao_envia_nada_do_cowrie(self):
        self.hp.excluir = None
        self.assertEqual(enviador.main(["--config", str(self.caminho)], **self.injecoes()), 1)
        self.assertEqual([r["EventType"] for r in self.recebidos()], ["velar.sender.heartbeat"])
        self.assertEqual(self.recebidos()[-1]["SenderBacklog"], -1)
        self.assertEqual(self.registro_execucao()[1][0]["erro"], "FalhaRemota")

    def test_netbird_fora(self):
        self.hp.codigo = 255
        self.assertEqual(enviador.main(["--config", str(self.caminho)], **self.injecoes()), 1)
        _texto, linhas = self.registro_execucao()
        self.assertEqual(linhas[0]["erro"], "SemConexao")
        pulsacao = self.recebidos()[-1]
        self.assertEqual((pulsacao["EventType"], pulsacao["SenderBacklog"]), ("velar.sender.heartbeat", -1))

    def test_ssh_mudo_nao_vira_pulsacao_saudavel(self):
        # 19/12: uma execucao registrou sucesso com 0 linhas sem ter conectado na VPS
        self.hp.mudo = True
        self.assertEqual(enviador.main(["--config", str(self.caminho)], **self.injecoes()), 1)
        _texto, linhas = self.registro_execucao()
        self.assertEqual(linhas[0]["erro"], "LeituraVazia")
        self.assertEqual([(r["EventType"], r["SenderBacklog"]) for r in self.recebidos()],
                         [("velar.sender.heartbeat", -1)])

    def test_ocupado(self):
        pasta = Path(self.tmp.name) / "estado"
        pasta.mkdir()
        (pasta / "trava").write_text("outra execucao")
        self.assertEqual(enviador.main(["--config", str(self.caminho)], **self.injecoes()), 2)
        self.assertEqual(self.api.pedidos, [])

    def test_config_invalida(self):
        with self.assertRaises(ValueError):
            enviador.carregar_config(config(self.tmp.name, extra=1))
        with self.assertRaises(ValueError):
            enviador.carregar_config(config(self.tmp.name, dcr_id="dcr-123"))
        with self.assertRaises(ValueError):
            enviador.carregar_config(config(self.tmp.name, endpoint="http://exemplo.com"))
        self.assertEqual(enviador.main(["--config", str(config(self.tmp.name, extra=1))], **self.injecoes()), 1)

    def test_geo_padrao_com_bases_ausentes(self):
        cfg = enviador.carregar_config(config(self.tmp.name, bases_geo=str(Path(self.tmp.name) / "sem-bases")))
        self.assertIsNone(enviador._geo_padrao(cfg))

    def test_config_exemplo_carrega(self):
        cfg = enviador.carregar_config(RAIZ / "sentinel" / "config.exemplo.json")
        self.assertEqual(cfg.stream, "Custom-VelarHoneypot")
        self.assertEqual(cfg.limite_bytes_dia, 25_000_000)
        self.assertEqual(cfg.host, "honeypot")


if __name__ == "__main__":
    unittest.main()
