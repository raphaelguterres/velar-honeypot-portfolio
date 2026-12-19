"""Testes do estado do enviador (fila, ponto salvo, cota, trava): python3 -m unittest discover -s tests -v"""

import json
import os
import sys
import tempfile
import time
import unittest
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ))
from sentinel import estado  # noqa: E402

AGORA = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
SHA = "a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2"


def reg(n, **extra):
    return {"EventId": "h1_" + f"{n:064x}", "EventType": "cowrie.command.input", "Command": "x" * 350, **extra}


class TestEstado(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.est = estado.Estado(Path(self.tmp.name) / "estado.db")
        self.est.__enter__()

    def tearDown(self):
        self.est.__exit__(None, None, None)
        self.tmp.cleanup()

    def test_deduplica_por_event_id(self):
        self.assertEqual(self.est.enfileirar([reg(1)]), 1)
        self.assertEqual(self.est.enfileirar([reg(1)]), 0)
        self.assertEqual(self.est.quantos_pendentes(), 1)

    def test_falha_no_meio_nao_avanca_o_ponto(self):
        with self.assertRaises(TypeError):
            self.est.enfileirar_e_avancar([reg(1), {"EventId": "h1_" + "0" * 64, "x": object()}],
                                          "id1", "cowrie.json", 500, False)
        self.assertEqual(self.est.posicao("id1"), 0)
        self.assertEqual(self.est.quantos_pendentes(), 0)

    def test_avanca_e_conclui(self):
        self.assertEqual(self.est.enfileirar_e_avancar([reg(1), reg(2)], "id1", "cowrie.json.2026-12-17", 900, True), 2)
        self.assertEqual(self.est.posicao("id1"), 900)
        self.assertTrue(self.est.concluido("cowrie.json.2026-12-17"))
        self.assertFalse(self.est.concluido("cowrie.json"))

    def test_pendentes_cabem_no_limite(self):
        self.est.enfileirar([reg(1), reg(2), reg(3)])
        pares = self.est.pendentes(1000)
        self.assertEqual(len(pares), 2)
        self.assertEqual(pares[0][0], reg(1)["EventId"])
        self.assertEqual(json.loads(pares[0][1]), reg(1))
        tamanho = 2 + sum(len(c.encode()) for _i, c in pares) + len(pares) - 1
        self.assertLessEqual(tamanho, 1000)

    def test_fluxos_separados(self):
        self.est.enfileirar([reg(1)])
        self.est.enfileirar([{"FileSha256": SHA, "LookupTime": "2026-12-18T12:00:00Z", "NotFound": True}], fluxo="hash")
        self.assertEqual(self.est.quantos_pendentes("principal"), 1)
        self.assertEqual(self.est.quantos_pendentes("hash"), 1)
        self.assertTrue(self.est.pendentes(10_000, "hash")[0][0].startswith("vt_" + SHA))

    def test_enviados_saem_da_fila_e_limpar_preserva_pendentes(self):
        self.est.enfileirar([reg(1), reg(2)])
        self.est.marcar_enviados([reg(1)["EventId"]], AGORA - timedelta(days=20))
        self.assertEqual([i for i, _c in self.est.pendentes(10_000)], [reg(2)["EventId"]])
        self.assertEqual(self.est.limpar(AGORA - timedelta(days=15)), 1)
        self.assertEqual(self.est.quantos_pendentes(), 1)
        self.assertEqual(self.est.enfileirar([reg(2)]), 0)  # o pendente continua deduplicando

    def test_cota_por_dia(self):
        dia = date(2026, 12, 18)
        self.assertTrue(self.est.reservar_cota(dia, 600, 1, 1000, 100))
        self.assertFalse(self.est.reservar_cota(dia, 600, 1, 1000, 100))
        self.assertFalse(self.est.reservar_cota(dia, 10, 100, 1000, 100))
        self.assertTrue(self.est.reservar_cota(dia + timedelta(days=1), 600, 1, 1000, 100))

    def test_hashes_para_consultar(self):
        self.est.enfileirar([reg(1, FileSha256=SHA), reg(2)])
        self.assertEqual(self.est.hashes_para_consultar(AGORA, 4), [SHA])
        self.est.registrar_consulta(SHA, AGORA, nao_achado=True)
        self.assertEqual(self.est.hashes_para_consultar(AGORA + timedelta(days=1), 4), [])
        self.assertEqual(self.est.hashes_para_consultar(AGORA + timedelta(days=8), 4), [SHA])
        self.est.registrar_consulta(SHA, AGORA + timedelta(days=8), nao_achado=False)
        self.assertEqual(self.est.hashes_para_consultar(AGORA + timedelta(days=30), 4), [])


class TestTrava(unittest.TestCase):
    def test_trava(self):
        with tempfile.TemporaryDirectory() as tmp:
            caminho = Path(tmp) / "trava"
            with estado.trava(caminho):
                with self.assertRaises(estado.Ocupado):
                    with estado.trava(caminho):
                        pass
            self.assertFalse(caminho.exists())
            caminho.write_text("velha")
            tres_horas = time.time() - 3 * 3600
            os.utime(caminho, (tres_horas, tres_horas))
            with estado.trava(caminho):
                self.assertTrue(caminho.exists())


if __name__ == "__main__":
    unittest.main()
