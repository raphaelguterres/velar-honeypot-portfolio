"""Testes do modelo do painel (sessoes, roteiros, contagens): python3 -m unittest discover -s tests -v"""

import ipaddress
import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ))
from painel import geoip, modelo  # noqa: E402
from painel.geoip import Provedor  # noqa: E402

AGORA = datetime(2026, 12, 17, 5, 0, tzinfo=timezone.utc)


def t(minuto, segundo=0, hora=4, dia=17):
    return f"2026-12-{dia:02d}T{hora:02d}:{minuto:02d}:{segundo:02d}.000001Z"


def ev(eid, sessao="s1", ip="203.0.113.45", ts=None, **campos):
    return json.dumps({"eventid": eid, "session": sessao, "src_ip": ip,
                       "timestamp": ts or t(16, 44), **campos})


class BaseFalsa:
    """pais() pelo prefixo do IP (padrao NL); provedor() sempre AS64500."""

    def __init__(self, por_prefixo=None):
        self.por_prefixo = por_prefixo or {}

    def pais(self, ip):
        for prefixo, codigo in self.por_prefixo.items():
            if ip.startswith(prefixo):
                return codigo
        return "NL"

    def provedor(self, ip):
        return Provedor(64500, "Exemplo")


def alimentar(painel, linhas):
    for linha in linhas:
        assert painel.adicionar_linha(linha), linha


def sessao_com_comandos(sessao, ip, comandos, minuto):
    linhas = [ev("cowrie.session.connect", sessao, ip, t(minuto))]
    linhas += [ev("cowrie.command.input", sessao, ip, t(minuto, 1 + i), input=c) for i, c in enumerate(comandos)]
    linhas.append(ev("cowrie.session.closed", sessao, ip, t(minuto, 59), duration_ms=59000))
    return linhas


class TestSessoes(unittest.TestCase):
    def test_sessao_completa(self):
        p = modelo.Painel(BaseFalsa())
        alimentar(p, [
            ev("cowrie.session.connect", ts=t(16, 44)),
            ev("cowrie.client.version", ts=t(16, 44), version="SSH-2.0-Go"),
            ev("cowrie.login.failed", ts=t(16, 45), username="root", password="123456"),
            ev("cowrie.login.success", ts=t(16, 46), username="root", password="1234567"),
            ev("cowrie.command.input", ts=t(16, 48), input="uname -a"),
            ev("cowrie.command.input", ts=t(16, 49), input="cat /proc/cpuinfo"),
            ev("cowrie.session.file_download", ts=t(17, 3), destfile="/root/filter",
               outfile="var/lib/cowrie/downloads/af77b643964a", shasum="af77b643964a"),
            ev("cowrie.session.closed", ts=t(17, 3), duration_ms=19300),
        ])
        it = p.sessoes("24h", AGORA)["itens"][0]
        self.assertEqual(it["n_comandos"], 2)
        self.assertEqual(it["duracao_s"], 19.3)
        self.assertEqual(it["login"], {"usuario": "root", "senha": "1234567", "ok": True})
        self.assertEqual(it["tentativas"], 2)
        self.assertEqual(it["arquivos"], [{"tipo": "criado", "caminho": "/root/filter",
                                           "sha256": "af77b643964a", "url": None}])
        self.assertEqual((it["pais"], it["provedor"], it["cliente"]), ("NL", "AS64500 Exemplo", "SSH-2.0-Go"))
        self.assertEqual(it["inicio"], "2026-12-17T04:16:44.000001Z")

    def test_duracao_formato_antigo_e_ausente(self):
        p = modelo.Painel(BaseFalsa())
        alimentar(p, [
            ev("cowrie.session.connect", "s1"), ev("cowrie.session.closed", "s1", duration=30.2),
            ev("cowrie.session.connect", "s2"), ev("cowrie.session.closed", "s2"),
        ])
        por_id = {i["id"]: i for i in p.sessoes("24h", AGORA)["itens"]}
        self.assertEqual(por_id["s1"]["duracao_s"], 30.2)
        self.assertIsNone(por_id["s2"]["duracao_s"])

    def test_download_de_verdade(self):
        p = modelo.Painel(BaseFalsa())
        alimentar(p, [ev("cowrie.session.file_download", url="http://192.0.2.77/x",
                         outfile="var/lib/cowrie/downloads/abc", shasum="abc")])
        arq = p.sessoes("24h", AGORA)["itens"][0]["arquivos"][0]
        self.assertEqual((arq["tipo"], arq["url"]), ("download", "http://192.0.2.77/x"))

    def test_sessao_sem_connect(self):
        p = modelo.Painel(BaseFalsa())
        alimentar(p, [ev("cowrie.command.input", "s9", input="id")])
        it = p.sessoes("24h", AGORA)["itens"][0]
        self.assertEqual((it["id"], it["n_comandos"]), ("s9", 1))

    def test_paginacao_e_filtro_por_pais(self):
        p = modelo.Painel(BaseFalsa({"192.0.2.": "US"}))
        for i in range(120):
            ip = f"203.0.113.{i}" if i % 2 == 0 else f"192.0.2.{i}"
            alimentar(p, [ev("cowrie.session.connect", f"s{i}", ip, f"2026-12-17T03:{i // 60:02d}:{i % 60:02d}.000001Z")])
        pagina1 = p.sessoes("24h", AGORA, pagina=1)
        self.assertEqual((pagina1["total"], len(pagina1["itens"])), (120, 50))
        self.assertEqual(pagina1["itens"][0]["id"], "s119")  # mais nova primeiro
        self.assertEqual(len(p.sessoes("24h", AGORA, pagina=3)["itens"]), 20)
        so_us = p.sessoes("24h", AGORA, pais="US")
        self.assertEqual(so_us["total"], 60)
        self.assertTrue(all(i["pais"] == "US" for i in so_us["itens"]))

    def test_janelas(self):
        p = modelo.Painel(BaseFalsa())
        alimentar(p, [ev("cowrie.session.connect", "s1", ts=t(0, hora=3)),
                      ev("cowrie.session.connect", "s2", ts=t(0, hora=5, dia=14))])
        self.assertEqual(p.resumo("24h", AGORA)["sessoes"], 1)
        self.assertEqual(p.resumo("7d", AGORA)["sessoes"], 2)

    def test_sessao_sem_fechamento(self):  # (spec, 9)
        p = modelo.Painel(BaseFalsa())
        alimentar(p, [ev("cowrie.session.connect", ts=t(10)),
                      ev("cowrie.command.input", ts=t(10, 5), input="echo check_a1b2c3d4e5")])
        it = p.sessoes("24h", AGORA)["itens"][0]
        self.assertEqual((it["fim"], it["duracao_s"], it["roteiro"], it["n_comandos"]), (None, None, None, 1))
        self.assertEqual(p.detalhe_ip("203.0.113.45")["sessoes"][0]["comandos"], ["echo check_a1b2c3d4e5"])

    def test_sessao_que_comecou_antes_da_janela(self):  # (spec, 9)
        p = modelo.Painel(BaseFalsa())
        alimentar(p, [ev("cowrie.session.connect", "s1", ts=t(30, hora=4, dia=16)),  # 24 h 30 min antes
                      ev("cowrie.command.input", "s1", ts=t(30, hora=5, dia=16), input="id"),  # dentro
                      ev("cowrie.session.connect", "s0", ts=t(0, hora=4, dia=16)),
                      ev("cowrie.session.closed", "s0", ts=t(10, hora=4, dia=16), duration_ms=600000)])
        itens = p.sessoes("24h", AGORA)["itens"]
        self.assertEqual([(i["id"], i["inicio"]) for i in itens], [("s1", t(30, hora=4, dia=16))])
        self.assertEqual(p.resumo("24h", AGORA)["sessoes"], 1)

    def test_painel_sem_bases(self):  # (spec, 9)
        with tempfile.TemporaryDirectory() as vazia:
            p = modelo.Painel(geoip.BaseIP.da_pasta(Path(vazia)))
        alimentar(p, [ev("cowrie.login.failed", username="root", password="x")])
        it = p.sessoes("24h", AGORA)["itens"][0]
        self.assertEqual((it["pais"], it["provedor"]), (None, None))
        self.assertEqual((p.mapa("24h", AGORA), p.resumo("24h", AGORA)["sessoes"]), ({}, 1))
        r = p.rankings("24h", AGORA)
        self.assertEqual((r["paises"], r["provedores"], r["senhas"]), ([], [], [["x", 1]]))


class TestRoteiros(unittest.TestCase):
    def test_roteiro_reconhecido_com_marcas_aleatorias(self):
        p = modelo.Painel(BaseFalsa())
        alimentar(p, sessao_com_comandos("s1", "203.0.113.45", [
            "printf 'check_bda271dfa188dd69c1672fa29099c972'", "echo $((691*413+47))"], 10))
        alimentar(p, sessao_com_comandos("s2", "203.0.113.46", [
            "printf 'check_0b975d9f929811c2ef7211984afd233d'", "echo $((974*184+58))"], 12))
        a, b = p.sessoes("24h", AGORA)["itens"]
        self.assertIsNotNone(a["roteiro"])
        self.assertEqual(a["roteiro"], b["roteiro"])
        self.assertEqual((a["roteiro_sessoes"], b["roteiro_sessoes"]), (2, 2))
        self.assertEqual(modelo.normalizar_comando("echo $((691*413+47))"), "echo $((<n>*<n>+<n>))")

    def test_exemplos_por_roteiro(self):
        p = modelo.Painel(BaseFalsa())
        for i, marca in enumerate(["a1b2c3d4e5", "f6e5d4c3b2", "0123456789ab", "deadbeef01"]):
            alimentar(p, sessao_com_comandos(f"s{i + 1}", "203.0.113.45", [f"echo check_{marca}", "id"], 10 + i))
        alimentar(p, sessao_com_comandos("s5", "198.51.100.9", ["echo check_99887766aa", "id"], 20))
        detalhe = p.detalhe_ip("198.51.100.9")
        s5 = detalhe["sessoes"][0]
        self.assertTrue(s5["comandos_de_exemplo"])
        self.assertIsNone(s5["comandos"])  # o exemplo vem uma vez so, em "roteiros"
        self.assertEqual(detalhe["roteiros"], {s5["roteiro"]: ["echo check_a1b2c3d4e5", "id"]})
        self.assertEqual(s5["n_comandos"], 2)
        primeira = [s for s in p.detalhe_ip("203.0.113.45")["sessoes"] if s["id"] == "s1"][0]
        self.assertFalse(primeira["comandos_de_exemplo"])

    def test_detalhe_traz_as_mais_recentes_e_cada_roteiro_uma_vez(self):  # (RF 5)
        p = modelo.Painel(BaseFalsa())
        for i in range(60):
            alimentar(p, sessao_com_comandos(f"s{i:02d}", "203.0.113.45", ["echo check_a1b2c3d4e5", "id"], i))
        d = p.detalhe_ip("203.0.113.45")
        self.assertEqual((d["total_sessoes"], len(d["sessoes"])), (60, modelo.LIMITE_SESSOES_DETALHE))
        self.assertEqual(modelo.LIMITE_SESSOES_DETALHE, 50)
        self.assertEqual(d["sessoes"][0]["id"], "s59")  # mais nova primeiro
        self.assertEqual(d["primeiro"], t(0))  # primeira vez conta todas as sessoes
        self.assertEqual(d["roteiros"], {d["sessoes"][0]["roteiro"]: ["echo check_a1b2c3d4e5", "id"]})
        self.assertTrue(all(s["comandos"] is None and s["comandos_de_exemplo"] for s in d["sessoes"]))


class TestLimitesEEntradasRuins(unittest.TestCase):
    def test_limites(self):  # (RF 5)
        p = modelo.Painel(BaseFalsa())
        alimentar(p, [ev("cowrie.command.input", input="x" * 10_000)])
        alimentar(p, [ev("cowrie.command.input", input=f"echo {i}") for i in range(599)])
        s = p.detalhe_ip("203.0.113.45")["sessoes"][0]
        self.assertEqual(len(s["comandos"][0]), 4096)
        self.assertEqual(len(s["comandos"]), 500)
        self.assertEqual(s["n_comandos"], 600)

    def test_teto_de_memoria(self):  # (RF 5)
        p = modelo.Painel(BaseFalsa(), teto_bytes=1000)
        alimentar(p, [ev("cowrie.command.input", input=f"{i:03d}" + "y" * 97) for i in range(20)])
        self.assertTrue(p.teto_atingido)
        s = p.detalhe_ip("203.0.113.45")["sessoes"][0]
        self.assertEqual(s["n_comandos"], 20)
        self.assertLessEqual(sum(map(len, s["comandos"])), 1000)

    def test_linhas_invalidas_ignoradas(self):  # (RF 2)
        p = modelo.Painel(BaseFalsa())
        for ruim in ["", "nao e json", "[1, 2]", '{"eventid": "cowrie.session.connect"}',
                     "\ufffd\ufffd", "[" * 100_000, ev("cowrie.evento.inventado"),
                     json.dumps({"eventid": ["x"], "session": "s1", "src_ip": "203.0.113.45",
                                 "timestamp": t(1)}),
                     ev("cowrie.session.connect", ts="ontem"),
                     json.dumps({"eventid": "cowrie.session.connect", "session": "s7",
                                 "timestamp": t(1)})]:  # sem src_ip numa sessao nova
            self.assertFalse(p.adicionar_linha(ruim), ruim)
        self.assertEqual(p.versao, 0)
        self.assertTrue(p.adicionar_linha(ev("cowrie.session.connect")))
        self.assertEqual(p.versao, 1)

    def test_texto_do_atacante_fica_intacto(self):  # (RF 1)
        p = modelo.Painel(BaseFalsa())
        alimentar(p, [ev("cowrie.login.failed", username="<script>alert(1)</script>", password="x"),
                      ev("cowrie.command.input", input="<img src=x onerror=alert(1)>")])
        s = p.detalhe_ip("203.0.113.45")["sessoes"][0]
        self.assertEqual(s["logins"][0]["usuario"], "<script>alert(1)</script>")
        self.assertEqual(s["comandos"][0], "<img src=x onerror=alert(1)>")

    def test_duracao_fora_do_normal_fica_sem_duracao(self):  # (RF 2)
        p = modelo.Painel(BaseFalsa())
        valores = {"s1": "NaN", "s2": "Infinity", "s3": "-Infinity", "s4": "1e400",
                   "s5": "1" + "0" * 400, "s6": "-5"}
        for sid, valor in valores.items():
            linha = ev("cowrie.session.closed", sid)[:-1] + f', "duration_ms": {valor}}}'
            self.assertTrue(p.adicionar_linha(linha), sid)
        itens = p.sessoes("24h", AGORA)["itens"]
        self.assertEqual({i["id"]: i["duracao_s"] for i in itens}, dict.fromkeys(valores))
        json.dumps(itens, allow_nan=False)  # o navegador nao le NaN nem Infinity

    def test_horario_fora_do_alcance_e_ignorado(self):  # (RF 2)
        p = modelo.Painel(BaseFalsa())
        for ts in ("0001-01-01T00:00:00+14:00", "9999-12-31T23:59:59-14:00"):
            self.assertFalse(p.adicionar_linha(ev("cowrie.session.connect", ts=ts)), ts)
        self.assertEqual(p.versao, 0)


class TestInternosEContagens(unittest.TestCase):
    def test_interno_fora_das_contagens(self):  # (RF 4)
        p = modelo.Painel(BaseFalsa(), internos=[ipaddress.ip_network("198.51.100.0/24")])
        alimentar(p, [
            ev("cowrie.login.success", "s1", "198.51.100.7", username="root", password="segredo"),
            ev("cowrie.login.success", "s2", "203.0.113.45", username="root", password="123"),
        ])
        itens = p.sessoes("24h", AGORA)["itens"]
        self.assertEqual(sorted(i["interno"] for i in itens), [False, True])
        resumo = p.resumo("24h", AGORA)
        self.assertEqual((resumo["ips"], resumo["internos_excluidos"], resumo["logins_ok"]), (1, 1, 1))
        self.assertEqual(p.mapa("24h", AGORA), {"NL": 1})
        senhas = p.rankings("24h", AGORA)["senhas"]
        self.assertNotIn(["segredo", 1], senhas)
        self.assertIn(["123", 1], senhas)

    def test_filtro_por_pais_vale_para_resumo_e_rankings(self):  # (spec, 2: o clique filtra a tela)
        p = modelo.Painel(BaseFalsa({"192.0.2.": "US"}))
        alimentar(p, [
            ev("cowrie.login.success", "s1", "203.0.113.45", username="root", password="senha-nl"),
            ev("cowrie.command.input", "s1", "203.0.113.45", input="uname -a"),
            ev("cowrie.login.failed", "s2", "192.0.2.7", username="admin", password="senha-us"),
            ev("cowrie.command.input", "s2", "192.0.2.7", input="cat /proc/cpuinfo"),
        ])
        so_us = p.rankings("24h", AGORA, pais="US")
        self.assertEqual((so_us["usuarios"], so_us["senhas"], so_us["comandos"]),
                         ([["admin", 1]], [["senha-us", 1]], [["cat /proc/cpuinfo", 1]]))
        self.assertEqual((so_us["paises"], so_us["provedores"]), ([["US", 1]], [["AS64500 Exemplo", 1]]))
        self.assertEqual(len(p.rankings("24h", AGORA)["senhas"]), 2)
        resumo = p.resumo("24h", AGORA, pais="US")
        self.assertEqual((resumo["ips"], resumo["sessoes"], resumo["logins_ok"]), (1, 1, 0))
        self.assertEqual(p.mapa("24h", AGORA), {"NL": 1, "US": 1})  # o mapa segue com todos

    def test_ler_lista_excluir(self):  # (RF 4)
        redes, ruins = modelo.ler_lista_excluir(
            "177.0.0.1  # PC\n\n# comentario\n203.0.113.0/24\nlixo\n10.0.0.300\n")
        self.assertEqual(redes, [ipaddress.ip_network("177.0.0.1/32"), ipaddress.ip_network("203.0.113.0/24")])
        self.assertEqual(ruins, ["lixo", "10.0.0.300"])

    def test_baldes_por_hora_podados(self):
        p = modelo.Painel(BaseFalsa(), limite_chaves_hora=10, manter_chaves_hora=5)
        alimentar(p, [ev("cowrie.login.failed", f"s{i}", username="root", password="forte") for i in range(5)])
        alimentar(p, [ev("cowrie.login.failed", f"r{i}", username="root", password=f"senha{i}") for i in range(20)])
        senhas = p.rankings("24h", AGORA, top=100)["senhas"]
        self.assertEqual(senhas[0], ["forte", 5])
        self.assertLessEqual(len(senhas), 10)


if __name__ == "__main__":
    unittest.main()


class TestTerminal(unittest.TestCase):
    """Janela de terminal ao vivo: as mesmas linhas do cowrie/ao-vivo.sh."""

    def painel_com(self, *linhas, **opcoes):
        p = modelo.Painel(BaseFalsa(), **opcoes)
        for linha in linhas:
            self.assertTrue(p.adicionar_linha(linha), linha)
        return p

    def test_formata_como_o_ao_vivo(self):
        sha = "a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2"
        p = self.painel_com(
            ev("cowrie.session.connect", ts=t(16, 1)),
            ev("cowrie.client.version", ts=t(16, 2), version="SSH-2.0-Go"),
            ev("cowrie.login.failed", ts=t(16, 3), username="root", password="123"),
            ev("cowrie.login.success", ts=t(16, 4), username="root", password="qq134679"),
            ev("cowrie.command.input", ts=t(16, 5), input="uname -a"),
            ev("cowrie.session.file_download", ts=t(16, 6), url="http://198.51.100.7/a.sh",
               outfile="var/lib/x", shasum=sha),
            ev("cowrie.session.file_download", ts=t(16, 7), destfile="/root/.ssh/authorized_keys",
               shasum=sha),
            ev("cowrie.session.file_upload", ts=t(16, 8), filename="/tmp/x"),
            ev("cowrie.session.closed", ts=t(16, 9), duration_ms=2449),
        )
        r = p.terminal(0)
        self.assertEqual([(l["tipo"], l["texto"]) for l in r["linhas"]], [
            ("CONEXAO", ""),
            ("CLIENTE", "SSH-2.0-Go"),
            ("LOGIN FALHOU", "root / 123"),
            ("LOGIN OK", "root / qq134679"),
            ("COMANDO", "$ uname -a"),
            ("DOWNLOAD", "http://198.51.100.7/a.sh  sha256 a8460f446be5"),
            ("ARQUIVO", "criou /root/.ssh/authorized_keys  sha256 a8460f446be5"),
            ("UPLOAD", "/tmp/x"),
            ("SAIU", "(2.4s)"),
        ])
        primeira = r["linhas"][0]
        self.assertEqual((primeira["ip"], primeira["quando"], primeira["interno"]),
                         ("203.0.113.45", "2026-12-17T04:16:01.000001Z", False))
        self.assertEqual([l["seq"] for l in r["linhas"]], list(range(1, 10)))
        self.assertEqual(r["ultimo"], 9)

    def test_so_as_linhas_depois_de_desde(self):
        p = self.painel_com(ev("cowrie.session.connect", ts=t(16, 1)),
                            ev("cowrie.session.closed", ts=t(16, 2)))
        r = p.terminal(1)
        self.assertEqual([(l["seq"], l["tipo"], l["texto"]) for l in r["linhas"]], [(2, "SAIU", "(?s)")])
        self.assertEqual(p.terminal(2), {"linhas": [], "ultimo": 2})

    def test_guarda_so_as_ultimas(self):
        p = self.painel_com(*(ev("cowrie.session.connect", sessao=f"s{i}", ts=t(16, i)) for i in range(5)),
                            limite_terminal=3)
        self.assertEqual([l["seq"] for l in p.terminal(0)["linhas"]], [3, 4, 5])

    def test_historico_mais_antigo_nao_entra(self):
        # a carga de 7 ou 14 dias chega depois do ao vivo e nao pode encher o terminal
        p = self.painel_com(ev("cowrie.session.connect", ts=t(16, 1)),
                            ev("cowrie.session.connect", sessao="velha", ts=t(10, 0)))
        self.assertEqual(len(p.terminal(0)["linhas"]), 1)

    def test_texto_longo_cortado_e_interno_marcado(self):
        p = self.painel_com(ev("cowrie.command.input", ip="192.0.2.9", ts=t(16, 1), input="x" * 5000))
        p.definir_internos([ipaddress.ip_network("192.0.2.0/24")])
        linha = p.terminal(0)["linhas"][0]
        self.assertTrue(linha["texto"].startswith("$ x"))
        self.assertLessEqual(len(linha["texto"]), modelo.CORTE_TERMINAL)
        self.assertTrue(linha["interno"])
