"""Testes da coleta do painel pelo ssh: python3 -m unittest discover -s tests -v"""

import io
import json
import os
import subprocess
import sys
import threading
import time
import unittest
from datetime import date, datetime, timezone
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ))
from painel import coleta, modelo  # noqa: E402
from painel.geoip import Provedor  # noqa: E402

AGORA = datetime(2026, 12, 17, 5, 0, tzinfo=timezone.utc)
TAIL = "/srv/cowrie/log/cowrie.json"
LS = "/srv/cowrie/log"
EXCLUIR = "/home/velar/relatorios/excluir.txt"


def ev(eid, sessao="s1", ip="203.0.113.45", ts="2026-12-17T04:16:44.000001Z", **campos):
    return json.dumps({"eventid": eid, "session": sessao, "src_ip": ip, "timestamp": ts, **campos})


def linhas(*eventos):
    return "".join(e + "\n" for e in eventos).encode()


class BaseFalsa:
    def pais(self, ip):
        return "NL"

    def provedor(self, ip):
        return Provedor(64500, "Exemplo")


class ProcessoFalso:
    def __init__(self, dados=b"", codigo=0):
        self.stdout = io.BytesIO(dados)
        self.codigo = codigo
        self.terminado = False

    def wait(self, timeout=None):
        return self.codigo

    def terminate(self):
        self.terminado = True


class ProcessoPreso:
    """stdout que so termina quando terminate() fecha a outra ponta do pipe."""

    def __init__(self):
        leitura, self._escrita = os.pipe()
        self.stdout = os.fdopen(leitura, "rb")
        self.terminado = False

    def wait(self, timeout=None):
        return 0

    def terminate(self):
        self.terminado = True
        os.close(self._escrita)


class ExecutorFalso:
    """Responde pela ultima palavra do comando remoto; fila vazia devolve saida vazia.

    Cada resposta e bytes (codigo 0), (bytes, codigo) ou um processo pronto.
    """

    def __init__(self, respostas=None):
        self.respostas = {k: list(v) for k, v in (respostas or {}).items()}
        self.comandos = []

    def __call__(self, cmd, **opcoes):
        assert opcoes == {"stdin": subprocess.DEVNULL, "stdout": subprocess.PIPE,
                          "stderr": subprocess.DEVNULL}, opcoes
        self.comandos.append(cmd)
        fila = self.respostas.get(cmd[-1])
        resposta = fila.pop(0) if fila else b""
        if isinstance(resposta, bytes):
            return ProcessoFalso(resposta)
        if isinstance(resposta, tuple):
            return ProcessoFalso(*resposta)
        return resposta


class TestFuncoes(unittest.TestCase):
    def test_comando_ssh_tem_opcoes_e_recusa_palavras_perigosas(self):
        self.assertEqual(
            coleta.comando_ssh("ssh", "honeypot", ["sudo", "ls", "-1", "/srv/cowrie/log"]),
            ["ssh", "-T", "-C", "-o", "BatchMode=yes", "-o", "ServerAliveInterval=15",
             "-o", "ServerAliveCountMax=3", "honeypot", "sudo", "ls", "-1", "/srv/cowrie/log"])
        for ruim in (["cat", "/srv/x; rm -rf /"], ["echo", "$(id)"], ["a b"], ["'x'"], ["a|b"],
                     ["cat", "/srv/x\n"], [""]):
            with self.assertRaises(ValueError, msg=ruim):
                coleta.comando_ssh("ssh", "honeypot", ruim)
        with self.assertRaises(ValueError):
            coleta.comando_ssh("ssh", "-oProxyCommand=calc", ["id"])

    def test_remoto_historico_recusa_nome_fora_do_padrao(self):
        self.assertEqual(coleta.remoto_historico(["cowrie.json.2026-12-16"]),
                         ["sudo", "cat", "/srv/cowrie/log/cowrie.json.2026-12-16"])
        for ruim in ("cowrie.json.2026-12-16;id", "../etc/shadow", "cowrie.json",
                     "cowrie.json.2026-12-16\n"):
            with self.assertRaises(ValueError, msg=ruim):
                coleta.remoto_historico([ruim])

    def test_rotacionados_na_janela(self):
        nomes = ["cowrie.json", "cowrie.json.2026-12-15", "cowrie.json.2026_12_16",
                 "cowrie.json.2026-12-9", "lixo.txt", "cowrie.json.2026-12-17.gz",
                 "cowrie.json.2026-13-40"]
        self.assertEqual(coleta.rotacionados_na_janela(nomes, date(2026, 12, 10)),
                         ["cowrie.json.2026-12-15", "cowrie.json.2026_12_16"])
        self.assertEqual(coleta.rotacionados_na_janela(nomes, date(2026, 12, 1)),
                         ["cowrie.json.2026-12-9", "cowrie.json.2026-12-15", "cowrie.json.2026_12_16"])

    def test_ler_linhas_bytes_ruins_e_linha_gigante(self):  # (RF 2, RF 5)
        fluxo = io.BytesIO(b'{"a":1}\n\xff\xfe\n' + b"x" * (coleta.LIMITE_LINHA + 1) + b"\n\n"
                           + b'{"b":2}\n{"c":3')  # peda\u00e7o final sem \n: a conex\u00e3o caiu no meio da linha
        self.assertEqual(list(coleta.ler_linhas(fluxo)), ['{"a":1}', "\ufffd\ufffd", '{"b":2}'])

    def test_deduplicador_reconexao(self):  # (RF 3)
        l1 = ev("cowrie.session.connect", ts="2026-12-17T04:00:00.100000Z")
        l2 = ev("cowrie.client.version", ts="2026-12-17T04:00:00.200000Z", version="a")
        l3 = ev("cowrie.client.version", ts="2026-12-17T04:00:00.200000Z", version="b")
        l3b = ev("cowrie.client.version", ts="2026-12-17T04:00:00.200000Z", version="c")
        l4 = ev("cowrie.session.closed", ts="2026-12-17T04:00:00.300000Z")
        d = coleta.Deduplicador()
        self.assertEqual([d.novo(x) for x in (l1, l2, l3)], [True, True, True])
        self.assertEqual([d.novo(x) for x in (l1, l2, l3)], [False, False, False])
        self.assertTrue(d.novo(l3b))
        self.assertTrue(d.novo(l4))
        self.assertTrue(d.novo("[" * 100_000))  # sem horario legivel: passa (RF 2)


class TestColetor(unittest.TestCase):
    def novo_coletor(self, respostas, parar_apos=2, relogio=AGORA, na_queda=None):
        self.executor = ExecutorFalso(respostas)
        self.painel = modelo.Painel(BaseFalsa())
        self.parar = threading.Event()
        self.esperas, self.estados = [], []

        def dormir(segundos):
            if na_queda is not None:
                na_queda()
            self.esperas.append(segundos)
            self.estados.append(self.coletor.estado)
            if len(self.esperas) >= parar_apos:
                self.parar.set()
                self.coletor.encerrar()

        self.coletor = coleta.Coletor(self.painel, ssh="ssh", executar=self.executor,
                                      dormir=dormir, relogio=lambda: relogio)
        return self.coletor

    def comandos_por_sessao(self, ip="203.0.113.45"):
        return {s["id"]: s["n_comandos"] for s in self.painel.detalhe_ip(ip)["sessoes"]}

    def test_coletor_reconecta_sem_duplicar(self):  # (RF 3)
        conexao = ev("cowrie.session.connect", ts="2026-12-17T04:00:00.000001Z")
        comando = ev("cowrie.command.input", ts="2026-12-17T04:00:01.000001Z", input="id")
        fechou = ev("cowrie.session.closed", ts="2026-12-17T04:00:02.000001Z", duration_ms=2000)
        coletor = self.novo_coletor({TAIL: [linhas(conexao, comando), linhas(conexao, comando, fechou)]})
        coletor.seguir(self.parar)
        self.assertEqual(self.painel.versao, 3)
        self.assertEqual(self.esperas, [1, 1])  # a 2a conexao trouxe linha nova: espera volta ao inicio
        self.assertIn("reconectando", self.estados)

    def test_carregar_internos_ignora_invalidos(self):  # (RF 4)
        coletor = self.novo_coletor({EXCLUIR: [b"lixo\n203.0.113.0/24  # teste\n"]})
        self.assertTrue(coletor.carregar_internos())
        self.assertIn("excluir.txt: entrada inválida ignorada: lixo", coletor.avisos)
        self.painel.adicionar_linha(ev("cowrie.session.connect", ip="203.0.113.9"))
        self.assertTrue(self.painel.sessoes("24h", AGORA)["itens"][0]["interno"])

    def test_historico_le_so_a_janela_e_nao_rele(self):
        coletor = self.novo_coletor({LS: [b"cowrie.json\ncowrie.json.2026-12-16\ncowrie.json.2026-12-01\n"]})
        coletor.carregar_historico("24h")
        coletor.carregar_historico("24h")
        cats = [c for c in self.executor.comandos if "cat" in c and "excluir" not in c[-1]]
        self.assertEqual(len(cats), 1)
        self.assertEqual(cats[0][-1], "/srv/cowrie/log/cowrie.json.2026-12-16")
        self.assertEqual(coletor.janelas_carregadas, {"24h"})

    def test_historico_depois_do_ao_vivo_nao_duplica(self):  # (RF 3)
        conexao = ev("cowrie.session.connect", ts="2026-12-17T10:00:00.000001Z")
        comando = ev("cowrie.command.input", ts="2026-12-17T10:00:05.000001Z", input="id")
        antiga = ev("cowrie.session.connect", "s0", ts="2026-12-12T08:00:00.000001Z")
        coletor = self.novo_coletor({
            TAIL: [linhas(conexao, comando)],
            LS: [b"cowrie.json\ncowrie.json.2026-12-12\ncowrie.json.2026-12-17\n"],
            "/srv/cowrie/log/cowrie.json.2026-12-12": [linhas(antiga)],
            "/srv/cowrie/log/cowrie.json.2026-12-17": [linhas(conexao, comando)],  # o mesmo que veio ao vivo
        }, parar_apos=1, relogio=datetime(2026, 12, 18, 5, 0, tzinfo=timezone.utc))
        coletor.seguir(self.parar)
        self.assertTrue(coletor.carregar_historico("7d"))
        self.assertEqual(self.painel.versao, 4)  # 3 linhas + os internos
        self.assertEqual(self.comandos_por_sessao(), {"s1": 1, "s0": 0})
        self.assertEqual(coletor.janelas_carregadas, {"24h", "7d"})

    def test_reconexao_recupera_linhas_do_arquivo_rotacionado(self):  # (RF 3)
        antes = ev("cowrie.session.connect", ts="2026-12-17T23:59:50.000001Z")
        na_queda = ev("cowrie.command.input", ts="2026-12-17T23:59:55.000001Z", input="id")
        depois = ev("cowrie.session.connect", "s2", ts="2026-12-18T00:00:10.000001Z")
        self.novo_coletor({
            TAIL: [linhas(antes), linhas(depois)],
            LS: [b"cowrie.json\ncowrie.json.2026-12-16\ncowrie.json.2026-12-17\n"],
            "/srv/cowrie/log/cowrie.json.2026-12-17": [linhas(antes, na_queda)],
        }).seguir(self.parar)
        self.assertEqual(self.painel.versao, 3)
        self.assertEqual(self.comandos_por_sessao(), {"s1": 1, "s2": 0})
        self.assertNotIn("/srv/cowrie/log/cowrie.json.2026-12-16", [c[-1] for c in self.executor.comandos])

    def test_historico_retoma_arquivo_interrompido_sem_repetir(self):  # (RF 3)
        e1 = ev("cowrie.session.connect", ts="2026-12-16T10:00:00.000001Z")
        e2 = ev("cowrie.command.input", ts="2026-12-16T10:01:00.000001Z", input="id")
        e3 = ev("cowrie.command.input", ts="2026-12-16T10:02:00.000001Z", input="uname")
        coletor = self.novo_coletor({
            LS: [b"cowrie.json.2026-12-16\n", b"cowrie.json.2026-12-16\n"],
            "/srv/cowrie/log/cowrie.json.2026-12-16": [(linhas(e1, e2), 255), linhas(e1, e2, e3)],
        })
        self.assertFalse(coletor.carregar_historico("24h"))
        self.assertEqual(coletor.janelas_carregadas, set())
        self.assertTrue(coletor.carregar_historico("24h"))
        self.assertEqual(self.painel.versao, 4)  # 3 linhas + os internos
        self.assertEqual(self.comandos_por_sessao(), {"s1": 2})

    def test_historico_retoma_linha_cortada_sem_perder(self):  # (RF 3)
        e1 = ev("cowrie.session.connect", ts="2026-12-16T10:00:00.000001Z")
        e2 = ev("cowrie.command.input", ts="2026-12-16T10:01:00.000001Z", input="id")
        e3 = ev("cowrie.command.input", ts="2026-12-16T10:02:00.000001Z", input="uname")
        coletor = self.novo_coletor({
            LS: [b"cowrie.json.2026-12-16\n"] * 2,
            "/srv/cowrie/log/cowrie.json.2026-12-16": [(linhas(e1) + e2[:30].encode(), 255),
                                                       linhas(e1, e2, e3)],
        })
        self.assertFalse(coletor.carregar_historico("24h"))  # a conexão caiu no meio de e2
        self.assertTrue(coletor.carregar_historico("24h"))
        self.assertEqual(self.comandos_por_sessao(), {"s1": 2})

    def test_historico_le_os_internos_antes(self):  # (RF 4)
        login = ev("cowrie.login.success", "s0", "203.0.113.9", "2026-12-16T22:00:00.000001Z",
                   username="root", password="senha-de-teste")
        coletor = self.novo_coletor({
            EXCLUIR: [(b"", 255), b"203.0.113.0/24\n"],
            LS: [b"cowrie.json.2026-12-16\n"],
            "/srv/cowrie/log/cowrie.json.2026-12-16": [linhas(login)],
        })
        # o servidor pede a janela antes de a coleta conseguir ler o excluir.txt
        self.assertFalse(coletor.carregar_historico("24h"))
        self.assertEqual(self.painel.versao, 0)
        self.assertTrue(coletor.carregar_historico("24h"))
        self.assertTrue(self.painel.detalhe_ip("203.0.113.9")["interno"])
        self.assertEqual(self.painel.rankings("24h", AGORA)["senhas"], [])

    def test_historico_pedido_durante_a_queda_nao_perde_linhas(self):  # (RF 3)
        antes = ev("cowrie.session.connect", ts="2026-12-17T23:59:50.000001Z")
        na_queda = ev("cowrie.command.input", ts="2026-12-17T23:59:55.000001Z", input="id")
        depois = ev("cowrie.session.connect", "s2", ts="2026-12-18T00:00:10.000001Z")
        pedidos = []

        def pedir_7d():  # o servidor pede 7 dias enquanto a coleta espera para reconectar
            if not pedidos:
                pedidos.append(self.coletor.carregar_historico("7d"))

        self.novo_coletor({
            TAIL: [linhas(antes), linhas(depois)],
            LS: [b"cowrie.json\ncowrie.json.2026-12-17\n"] * 2,
            "/srv/cowrie/log/cowrie.json.2026-12-17": [linhas(antes, na_queda)] * 2,
        }, relogio=datetime(2026, 12, 18, 0, 1, tzinfo=timezone.utc), na_queda=pedir_7d).seguir(self.parar)
        self.assertEqual(pedidos, [True])
        self.assertEqual(self.comandos_por_sessao(), {"s1": 1, "s2": 0})

    def test_iniciar_espera_a_conexao_antes_do_historico(self):
        coletor = self.novo_coletor({
            EXCLUIR: [(b"", 255), b"203.0.113.0/24\n"],
            LS: [b"cowrie.json\ncowrie.json.2026-12-16\n"],
            "/srv/cowrie/log/cowrie.json.2026-12-16": [
                linhas(ev("cowrie.session.connect", "s0", "203.0.113.9", "2026-12-16T22:00:00.000001Z"))],
        })
        fio = coletor.iniciar()
        fio.join(5)
        self.assertFalse(fio.is_alive())
        self.assertEqual(self.esperas, [1, 1])
        self.assertEqual(coletor.janelas_carregadas, {"24h"})
        self.assertTrue(self.painel.detalhe_ip("203.0.113.9")["interno"])  # internos antes do historico

    def test_erro_inesperado_nao_para_a_coleta(self):  # (RF 2, RF 3)
        class PainelComDefeito(modelo.Painel):
            def adicionar_linha(self, linha):
                if "explode" in linha:
                    raise RuntimeError("defeito simulado")
                return super().adicionar_linha(linha)

        a = ev("cowrie.session.connect", ts="2026-12-17T04:00:00.000001Z")
        ruim = ev("cowrie.command.input", ts="2026-12-17T04:00:01.000001Z", input="explode")
        b = ev("cowrie.command.input", ts="2026-12-17T04:00:02.000001Z", input="id")
        coletor = self.novo_coletor({TAIL: [linhas(a, ruim, b), linhas(a, ruim, b)]})
        self.painel = coletor._painel = PainelComDefeito(BaseFalsa())
        coletor.seguir(self.parar)
        self.assertTrue(any("erro inesperado na coleta" in aviso for aviso in coletor.avisos))
        self.assertEqual(self.painel.versao, 2)  # a e b, cada um uma vez
        self.assertEqual(self.comandos_por_sessao(), {"s1": 1})

    def test_encerrar_para_o_processo_ao_vivo(self):
        preso = ProcessoPreso()
        coletor = self.novo_coletor({TAIL: [preso]})
        fio = coletor.iniciar()
        limite = time.monotonic() + 5
        while TAIL not in [c[-1] for c in self.executor.comandos] and time.monotonic() < limite:
            time.sleep(0.01)
        coletor.encerrar()
        fio.join(5)
        self.assertFalse(fio.is_alive())
        self.assertTrue(preso.terminado)


if __name__ == "__main__":
    unittest.main()
