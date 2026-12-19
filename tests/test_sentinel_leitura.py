"""Testes da leitura incremental do log pelo ssh: python3 -m unittest discover -s tests -v"""

import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ))
from painel import coleta  # noqa: E402
from sentinel import estado, leitura  # noqa: E402

HOJE = date(2026, 12, 18)
PASTA = "/srv/cowrie/log"


class HoneypotFalso:
    """Responde como o servidor: ls, head -n 1, tail -c +N e cat do excluir.txt."""

    def __init__(self, arquivos=None, excluir=b""):
        self.arquivos = dict(arquivos or {})
        self.excluir = excluir
        self.chamadas = []
        self.codigo = 0
        self.mudo = False  # ssh que sai com codigo 0 sem ter chegado ao servidor

    def __call__(self, argv, limite):
        i = argv.index("honeypot")
        remoto = argv[i + 1:]
        self.chamadas.append(remoto)
        if self.codigo:
            raise leitura.SemConexao("ssh")
        if self.mudo:
            return b""
        if remoto == ["sudo", "ls", "-1", PASTA]:
            return "".join(n + "\n" for n in sorted(self.arquivos)).encode()[:limite]
        if remoto[:4] == ["sudo", "head", "-n", "1"]:
            dados = self.arquivos[remoto[4].rsplit("/", 1)[1]]
            fim = dados.find(b"\n")
            return dados if fim < 0 else dados[: fim + 1]
        if remoto[:3] == ["sudo", "tail", "-c"]:
            inicio = int(remoto[3].lstrip("+")) - 1
            return self.arquivos[remoto[4].rsplit("/", 1)[1]][inicio:][:limite]
        if remoto[0] == "cat":
            if self.excluir is None:
                raise leitura.FalhaRemota("cat")
            return self.excluir
        raise AssertionError(remoto)

    def tails(self, nome):
        return [c for c in self.chamadas if c[:3] == ["sudo", "tail", "-c"] and c[4].endswith("/" + nome)]


def processar(linhas):
    return [{"EventId": "h1_" + l.decode().ljust(64, "0")[:64]} for l in linhas]


def L(texto):
    return (texto.ljust(10, ".") + "\n").encode()


class TestComandos(unittest.TestCase):
    def test_comandos_passam_pela_lista_branca(self):
        argv = coleta.comando_ssh("ssh", "honeypot", leitura.remoto_a_partir("cowrie.json", 120))
        self.assertIn("+121", argv)
        self.assertEqual(leitura.remoto_primeira_linha("cowrie.json.2026-12-17"),
                         ["sudo", "head", "-n", "1", "/srv/cowrie/log/cowrie.json.2026-12-17"])
        for ruim in ("../etc/passwd", "cowrie.json;id", "outro.json"):
            with self.assertRaises(ValueError):
                leitura.remoto_primeira_linha(ruim)
            with self.assertRaises(ValueError):
                leitura.remoto_a_partir(ruim, 0)

    def test_linhas_completas(self):
        self.assertEqual(leitura.linhas_completas(b"a\nbb\nccc"), ([b"a", b"bb"], 5))
        self.assertEqual(leitura.linhas_completas(b"sem-fim"), ([], 0))
        self.assertEqual(leitura.linhas_completas(b"a\r\n\nb\n"), ([b"a", b"b"], 6))

    def test_excluidos(self):
        lista = leitura.ler_excluidos("203.0.113.9\n# meu PC\n\n 2001:db8::1 \nlixo\n")
        self.assertIn("203.0.113.9", lista)
        self.assertIn("2001:db8::1", lista)
        self.assertNotIn("203.0.113.10", lista)

    def test_excluidos_com_rede_e_comentario_na_linha(self):
        # mesmo formato do excluir.txt do painel: IP ou rede, '#' começa comentário
        lista = leitura.ler_excluidos("198.51.100.0/24  # casa\n203.0.113.9 # celular\n")
        self.assertIn("198.51.100.77", lista)
        self.assertIn("203.0.113.9", lista)
        self.assertNotIn("198.51.101.1", lista)
        self.assertNotIn("lixo", lista)

    def test_ssh_com_erro_remoto_falha(self):
        # cat do excluir.txt que falha (arquivo sumiu, permissão) não pode virar lista vazia
        prog = [sys.executable, "-c", "import sys; sys.stdout.write('x'); sys.exit(1)"]
        with self.assertRaises(leitura.FalhaRemota):
            leitura.executar_ssh(prog, 100)
        self.assertEqual(leitura.executar_ssh([sys.executable, "-c", "print('ok')"], 100).strip(), b"ok")


class TestLeitor(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.est = estado.Estado(Path(self.tmp.name) / "e.db").__enter__()

    def tearDown(self):
        self.est.__exit__(None, None, None)
        self.tmp.cleanup()

    def leitor(self, hp, **kw):
        return leitura.Leitor(self.est, ssh="ssh", executar=hp, **kw)

    def test_le_do_ponto_salvo(self):
        hp = HoneypotFalso({"cowrie.json": L("a1") + L("a2")})
        self.assertEqual(self.leitor(hp).ler(processar, HOJE).enfileiradas, 2)
        hp.arquivos["cowrie.json"] += L("a3")
        r = self.leitor(hp).ler(processar, HOJE)
        self.assertEqual((r.lidas, r.enfileiradas), (1, 1))
        self.assertEqual(self.est.quantos_pendentes(), 3)

    def test_linha_parcial_fica_para_depois(self):
        hp = HoneypotFalso({"cowrie.json": L("l1") + b"l2-parc"})
        self.assertEqual(self.leitor(hp).ler(processar, HOJE).lidas, 1)
        hp.arquivos["cowrie.json"] = L("l1") + L("l2-completa")
        self.assertEqual(self.leitor(hp).ler(processar, HOJE).lidas, 1)
        self.assertEqual(self.est.quantos_pendentes(), 2)

    def test_rotacao_sem_perder_nem_repetir(self):
        a = L("a1") + L("a2")
        hp = HoneypotFalso({"cowrie.json": a})
        self.assertEqual(self.leitor(hp).ler(processar, HOJE).lidas, 2)
        hp.arquivos = {"cowrie.json.2026-12-18": a + L("a3"), "cowrie.json": L("b1")}
        r = self.leitor(hp).ler(processar, HOJE)
        self.assertEqual((r.lidas, r.enfileiradas), (2, 2))
        self.assertTrue(self.est.concluido("cowrie.json.2026-12-18"))
        hp.chamadas.clear()
        self.assertEqual(self.leitor(hp).ler(processar, HOJE).lidas, 0)
        self.assertEqual(hp.tails("cowrie.json.2026-12-18"), [])
        self.assertEqual(self.est.quantos_pendentes(), 4)

    def test_le_os_rotacionados_do_mais_antigo(self):
        hp = HoneypotFalso({"cowrie.json.2026-12-17": L("d17"), "cowrie.json.2026-12-16": L("d16"),
                            "cowrie.json": L("hoje")})
        self.leitor(hp).ler(processar, HOJE)
        ordem = [c[4].rsplit("/", 1)[1] for c in hp.chamadas if c[:3] == ["sudo", "tail", "-c"]]
        self.assertEqual(ordem, ["cowrie.json.2026-12-16", "cowrie.json.2026-12-17", "cowrie.json"])

    def test_cowrie_json_recem_criado_vazio(self):
        hp = HoneypotFalso({"cowrie.json": b""})
        r = self.leitor(hp).ler(processar, HOJE)
        self.assertEqual((r.lidas, r.arquivos), (0, 0))
        self.assertEqual(hp.tails("cowrie.json"), [])

    def test_sem_conexao_nao_mexe_no_estado(self):
        hp = HoneypotFalso({"cowrie.json": L("a1")})
        self.leitor(hp).ler(processar, HOJE)
        hp.arquivos["cowrie.json"] += L("a2")
        hp.codigo = 255
        with self.assertRaises(leitura.SemConexao):
            self.leitor(hp).ler(processar, HOJE)
        hp.codigo = 0
        self.assertEqual(self.leitor(hp).ler(processar, HOJE).lidas, 1)

    def test_ssh_mudo_falha_em_vez_de_parecer_dia_quieto(self):
        hp = HoneypotFalso({"cowrie.json": L("a1")})
        self.leitor(hp).ler(processar, HOJE)
        hp.arquivos["cowrie.json"] += L("a2")
        hp.mudo = True
        with self.assertRaises(leitura.FalhaRemota):
            self.leitor(hp).ler(processar, HOJE)
        hp.mudo = False
        self.assertEqual(self.leitor(hp).ler(processar, HOJE).lidas, 1)

    def test_janela_de_15_dias(self):
        hp = HoneypotFalso({"cowrie.json.2026-11-28": L("velho"), "cowrie.json": L("hoje")})
        self.leitor(hp).ler(processar, HOJE)
        self.assertEqual(hp.tails("cowrie.json.2026-11-28"), [])

    def test_limite_por_execucao(self):
        hp = HoneypotFalso({"cowrie.json": L("a1") + L("a2") + L("a3")})
        self.assertEqual(self.leitor(hp, limite_bytes=25).ler(processar, HOJE).lidas, 2)
        self.assertEqual(self.leitor(hp, limite_bytes=25).ler(processar, HOJE).lidas, 1)
        self.assertEqual(self.est.quantos_pendentes(), 3)

    def test_rotacionado_cortado_pelo_limite_nao_conclui(self):
        hp = HoneypotFalso({"cowrie.json.2026-12-17": L("a1") + L("a2") + L("a3")})
        self.leitor(hp, limite_bytes=25).ler(processar, HOJE)
        self.assertFalse(self.est.concluido("cowrie.json.2026-12-17"))
        self.leitor(hp, limite_bytes=25).ler(processar, HOJE)
        self.assertTrue(self.est.concluido("cowrie.json.2026-12-17"))

    def test_excluidos_pelo_ssh(self):
        hp = HoneypotFalso(excluir=b"203.0.113.9\n")
        lista = self.leitor(hp).excluidos()
        self.assertIn("203.0.113.9", lista)
        self.assertNotIn("203.0.113.8", lista)
        self.assertEqual(hp.chamadas[-1], ["cat", "/home/velar/relatorios/excluir.txt"])


if __name__ == "__main__":
    unittest.main()
