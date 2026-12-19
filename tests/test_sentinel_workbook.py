"""Testes do workbook do Sentinel: python3 -m unittest discover -s tests -v"""

import json
import re
import sys
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ))
from sentinel import workbook  # noqa: E402

WS = "/subscriptions/1/resourceGroups/rg-velar-honeypot-lab/providers/Microsoft.OperationalInsights/workspaces/law"


def consultas(modelo):
    itens = json.loads(modelo["properties"]["serializedData"])["items"]
    return [i["content"]["query"] for i in itens if i["type"] == 3]


class TestWorkbook(unittest.TestCase):
    def test_recurso(self):
        m = workbook.modelo_workbook(WS)
        self.assertEqual((m["kind"], m["location"]), ("shared", "brazilsouth"))
        p = m["properties"]
        self.assertEqual((p["displayName"], p["category"], p["sourceId"]), ("Honeypot VELAR", "sentinel", WS))
        self.assertEqual(workbook.GUID, "6a8c2e4f-3b1d-4c9a-9e7f-1d3b5a7c9e39")

    def test_workbook_sem_ip_completo(self):
        for consulta in consultas(workbook.modelo_workbook(WS)):
            for m in re.finditer(r"SrcIp", consulta):
                self.assertTrue(consulta[:m.start()].endswith("dcount("), consulta)

    def test_workbook_tem_os_paineis(self):
        texto = "\n".join(consultas(workbook.modelo_workbook(WS)))
        for tabela in ("VelarHoneypot_CL", "SecurityAlert", "SecurityIncident", "VelarHoneypotHash_CL"):
            self.assertIn(tabela, texto)
        for coluna in ("Country", "AsnLabel", "Hassh", "SenderBacklog", "FirstModifiedTime", "ClosedTime"):
            self.assertIn(coluna, texto)

    def test_cada_painel_tem_titulo_e_visualizacao(self):
        itens = json.loads(workbook.modelo_workbook(WS)["properties"]["serializedData"])["items"]
        for i in (i for i in itens if i["type"] == 3):
            self.assertTrue(i["content"]["title"])
            self.assertIn(i["content"]["visualization"], {"timechart", "barchart", "piechart", "table"})


if __name__ == "__main__":
    unittest.main()
