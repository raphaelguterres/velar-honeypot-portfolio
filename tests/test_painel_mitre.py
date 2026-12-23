"""Testes das etiquetas MITRE do painel: python3 -m unittest discover -s tests -v"""

import re
import sys
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ))
sys.path.insert(0, str(RAIZ / "tests"))
from painel import mitre, modelo  # noqa: E402
from test_painel_modelo import AGORA, BaseFalsa, alimentar, ev, sessao_com_comandos, t  # noqa: E402


def codigos(painel, i=0):
    return [x["id"] for x in painel.sessoes("24h", AGORA)["itens"][i]["tecnicas"]]


class TestRegras(unittest.TestCase):
    def test_grava_chave(self):
        for cmd in ('echo "ssh-rsa AAAA" >> ~/.ssh/authorized_keys', "echo x >.ssh/authorized_keys;ls",
                    "echo x > /root/.ssh/authorized_keys2", "echo x | tee -a /root/.ssh/authorized_keys",
                    'cat k >> "$HOME/.ssh/authorized_keys"', "cd ~; echo a>>~/.ssh/authorized_keys && ls"):
            self.assertTrue(mitre.grava_chave(cmd), cmd)
        for cmd in ("cat ~/.ssh/authorized_keys", "rm -rf .ssh/authorized_keys", "ls > /tmp/x; cat .ssh/authorized_keys",
                    "echo authorized_keys", "tee /tmp/x; cat .ssh/authorized_keys", "echo x > .ssh/authorized_keys_velho"):
            self.assertFalse(mitre.grava_chave(cmd), cmd)

    def test_comando_hostil_nao_trava(self):  # o texto vem do atacante
        for cmd in ("tee " * 1024, ">" * 4096, ">.ssh/authorized_keys_" * 180, "tee " + " " * 4000 + ".ssh/authorized_keyz"):
            inicio = time.monotonic()
            mitre.grava_chave(cmd)
            mitre.contar_recon(cmd)
            self.assertLess(time.monotonic() - inicio, 0.5)

    def test_reconhecimento(self):
        self.assertEqual(mitre.contar_recon("uname -a; cat /proc/cpuinfo; free -m; lscpu"), 4)
        self.assertEqual(mitre.contar_recon("echo freedom"), 0)

    def test_tecnicas_existem_nas_regras_do_wazuh(self):
        regras = (RAIZ / "wazuh" / "rules" / "cowrie_rules.xml").read_text(encoding="utf-8")
        self.assertLessEqual(set(mitre.NOMES), set(re.findall(r"<id>(T[\d.]+)</id>", regras)))


class TestSessao(unittest.TestCase):
    def test_so_conexao_nao_tem_etiqueta(self):
        p = modelo.Painel(BaseFalsa())
        alimentar(p, [ev("cowrie.session.connect")])
        self.assertEqual(codigos(p), [])

    def test_sequencia_da_campanha(self):
        p = modelo.Painel(BaseFalsa())
        alimentar(p, [
            ev("cowrie.login.failed", username="root", password="a"),
            ev("cowrie.login.success", username="root", password="b"),
            ev("cowrie.command.input", input="uname -a; nproc; free -m"),
            ev("cowrie.command.input", input="chattr -ia .ssh; echo k >> ~/.ssh/authorized_keys; chattr +i .ssh"),
        ])
        self.assertEqual(codigos(p), ["T1110", "T1078", "T1059.004", "T1082", "T1098.004", "T1222.002"])
        self.assertTrue(all(x["nome"] for x in p.sessoes("24h", AGORA)["itens"][0]["tecnicas"]))

    def test_reconhecimento_soma_na_sessao(self):
        p = modelo.Painel(BaseFalsa())
        alimentar(p, [ev("cowrie.command.input", input=c) for c in ("uname -a", "nproc")])
        self.assertEqual(codigos(p), ["T1059.004"])
        alimentar(p, [ev("cowrie.command.input", input="lscpu")])
        self.assertEqual(codigos(p), ["T1059.004", "T1082"])

    def test_arquivo_criado_nao_e_transferencia(self):  # o Cowrie registra "echo x > y" como download
        p = modelo.Painel(BaseFalsa())
        alimentar(p, [ev("cowrie.session.file_download", destfile="/root/filter", shasum="a")])
        self.assertEqual(codigos(p), [])
        alimentar(p, [ev("cowrie.session.file_download", destfile="/root/.ssh/authorized_keys", shasum="a")])
        self.assertEqual(codigos(p), ["T1098.004"])

    def test_download_com_url_e_upload(self):
        for evento in (ev("cowrie.session.file_download", url="http://192.0.2.7/x", shasum="a"),
                       ev("cowrie.session.file_upload", filename="x", shasum="a")):
            p = modelo.Painel(BaseFalsa())
            alimentar(p, [evento])
            self.assertEqual(codigos(p), ["T1105"])

    def test_etiqueta_fica_quando_os_comandos_saem_da_memoria(self):
        p = modelo.Painel(BaseFalsa())
        for i in range(5):
            alimentar(p, sessao_com_comandos(f"s{i}", "203.0.113.9", ["uname; nproc; lscpu"], i))
        detalhe = p.detalhe_ip("203.0.113.9")["sessoes"]
        self.assertTrue(any(s["comandos_de_exemplo"] for s in detalhe))
        self.assertTrue(all([x["id"] for x in s["tecnicas"]] == ["T1059.004", "T1082"] for s in detalhe))

    def test_ranking_conta_sessoes_sem_internos_e_por_pais(self):
        import ipaddress
        p = modelo.Painel(BaseFalsa({"192.0.2.": "US"}), [ipaddress.ip_network("198.51.100.0/24")])
        for sid, ip in (("a", "203.0.113.1"), ("b", "192.0.2.1"), ("c", "198.51.100.1")):
            alimentar(p, [ev("cowrie.command.input", sid, ip, input="id"), ev("cowrie.command.input", sid, ip, input="w")])
        self.assertEqual(p.tecnicas("24h", AGORA), [{"id": "T1059.004", "nome": "Shell Unix", "sessoes": 2}])
        self.assertEqual(p.tecnicas("24h", AGORA, "US")[0]["sessoes"], 1)


class TestLinhaDoTempo(unittest.TestCase):
    def test_conta_por_hora_e_preenche_as_vazias(self):
        p = modelo.Painel(BaseFalsa())
        alimentar(p, [ev("cowrie.session.connect", "a", ts=t(5)), ev("cowrie.session.connect", "b", ts=t(50)),
                      ev("cowrie.session.connect", "c", "203.0.113.46", ts=t(10, hora=2)),
                      ev("cowrie.login.success", "c", "203.0.113.46", ts=t(11, hora=2), username="r", password="x")])
        linha = p.linha_do_tempo("24h", AGORA)
        self.assertEqual(linha["horas"], 1)
        por_inicio = {x["inicio"][:13]: x for x in linha["itens"]}
        self.assertEqual((por_inicio["2026-12-17T04"]["sessoes"], por_inicio["2026-12-17T04"]["ips"]), (2, 1))
        self.assertEqual((por_inicio["2026-12-17T02"]["sessoes"], por_inicio["2026-12-17T02"]["logins_ok"]), (1, 1))
        self.assertEqual(por_inicio["2026-12-17T03"]["sessoes"], 0)
        self.assertEqual(len(linha["itens"]), 25)

    def test_soma_bate_com_o_resumo(self):
        p = modelo.Painel(BaseFalsa())
        # comecou antes da janela e ainda falava dentro dela: o resumo conta, a linha tambem
        alimentar(p, [ev("cowrie.session.connect", "velha", ts=t(0, hora=3, dia=16)),
                      ev("cowrie.command.input", "velha", ts=t(30, hora=6, dia=16), input="id"),
                      ev("cowrie.session.connect", "nova", ts=t(5))])
        for janela in modelo.JANELAS:
            soma = sum(x["sessoes"] for x in p.linha_do_tempo(janela, AGORA)["itens"])
            self.assertEqual(soma, p.resumo(janela, AGORA)["sessoes"], janela)
        self.assertEqual(p.linha_do_tempo("24h", AGORA)["itens"][0]["sessoes"], 1)

    def test_relogio_do_honeypot_adiantado(self):  # evento "do futuro" cai na ultima barra
        p = modelo.Painel(BaseFalsa())
        alimentar(p, [ev("cowrie.session.connect", ts=t(0, hora=9))])
        self.assertEqual(p.linha_do_tempo("24h", AGORA)["itens"][-1]["sessoes"], 1)

    def test_blocos_maiores_alinhados_a_meia_noite_de_brasilia(self):
        p = modelo.Painel(BaseFalsa())
        for janela, horas in (("7d", 3), ("14d", 6)):
            itens = p.linha_do_tempo(janela, AGORA)["itens"]
            inicios = [datetime.fromisoformat(x["inicio"]) for x in itens]
            self.assertTrue(any(i.astimezone(timezone.utc).hour == 3 for i in inicios))
            self.assertEqual({(b - a).total_seconds() / 3600 for a, b in zip(inicios, inicios[1:])}, {horas})
            self.assertLessEqual(len(itens), 58)

    def test_filtro_por_pais_e_internos(self):
        import ipaddress
        p = modelo.Painel(BaseFalsa({"192.0.2.": "US"}), [ipaddress.ip_network("198.51.100.0/24")])
        for sid, ip in (("a", "203.0.113.1"), ("b", "192.0.2.1"), ("c", "198.51.100.1")):
            alimentar(p, [ev("cowrie.session.connect", sid, ip)])
        self.assertEqual(sum(x["sessoes"] for x in p.linha_do_tempo("24h", AGORA)["itens"]), 2)
        self.assertEqual(sum(x["sessoes"] for x in p.linha_do_tempo("24h", AGORA, "US")["itens"]), 1)


if __name__ == "__main__":
    unittest.main()
