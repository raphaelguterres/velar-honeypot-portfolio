"""Testes dos modelos do Azure e dos scripts de criar e apagar (az falso): python3 -m unittest discover -s tests -v"""

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import date
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ))
from sentinel import esquema  # noqa: E402
from sentinel.azure import implantar, modelos  # noqa: E402

SUB = "11111111-2222-3333-4444-555555555555"
WS = f"/subscriptions/{SUB}/resourceGroups/rg-velar-honeypot-lab/providers/Microsoft.OperationalInsights/workspaces/law-velar-honeypot-lab"
DCR_ID = f"/subscriptions/{SUB}/resourceGroups/rg-velar-honeypot-lab/providers/Microsoft.Insights/dataCollectionRules/dcr-velar-honeypot"


class AzFalso:
    def __init__(self, assinatura=SUB):
        self.assinatura = assinatura
        self.chamadas = []
        self.corpos = []

    def __call__(self, argv):
        self.chamadas.append(argv)
        if "--body" in argv:
            valor = argv[argv.index("--body") + 1]
            self.corpos.append(json.loads(Path(valor[1:]).read_text(encoding="utf-8")) if valor.startswith("@")
                               else json.loads(valor))
        texto = " ".join(argv)
        if texto.startswith("az account show --query id"):
            return self.assinatura + "\n"
        if texto.startswith("az account show --query tenantId"):
            return "99999999-8888-7777-6666-555555555555\n"
        if "workspace create" in texto:
            return WS + "\n"
        if "dataCollectionRules" in texto and "--method put" in texto:
            return json.dumps({"id": DCR_ID, "properties": {"immutableId": "dcr-" + "b" * 32,
                               "endpoints": {"logsIngestion": "https://dcr-velar.brazilsouth-1.ingest.monitor.azure.com"}}})
        if texto.startswith("az ad app create"):
            return "aaaaaaaa-0000-0000-0000-000000000001\n"
        if texto.startswith("az ad sp create"):
            return "bbbbbbbb-0000-0000-0000-000000000002\n"
        if texto.startswith("az ad app list"):
            return "aaaaaaaa-0000-0000-0000-000000000001\n"
        return ""


class TestModelos(unittest.TestCase):
    def test_colunas_batem_entre_esquema_dcr_e_tabela(self):
        dcr = modelos.modelo_dcr(WS)
        for stream, colunas, indice in (("Custom-VelarHoneypot", esquema.COLUNAS, 0),
                                        ("Custom-VelarHoneypotHash", esquema.COLUNAS_HASH, 1)):
            nomes = [n for n, _t in colunas]
            decl = dcr["properties"]["streamDeclarations"][stream]["columns"]
            self.assertEqual([(c["name"], c["type"]) for c in decl], list(colunas))
            kql = dcr["properties"]["dataFlows"][indice]["transformKql"]
            self.assertEqual(kql.split("| project ")[1].split(", "), ["TimeGenerated"] + nomes)
        tabela = modelos.modelo_tabela("VelarHoneypot_CL", esquema.COLUNAS)
        cols = tabela["properties"]["schema"]["columns"]
        self.assertEqual([c["name"] for c in cols], ["TimeGenerated"] + [n for n, _t in esquema.COLUNAS])
        self.assertEqual(tabela["properties"]["schema"]["name"], "VelarHoneypot_CL")
        self.assertEqual((tabela["properties"]["retentionInDays"], tabela["properties"]["totalRetentionInDays"]), (30, 30))

    def test_dcr_filtra_e_marca_a_chegada(self):
        dcr = modelos.modelo_dcr(WS)
        self.assertEqual((dcr["kind"], dcr["location"]), ("Direct", "brazilsouth"))
        principal, hashes = dcr["properties"]["dataFlows"]
        self.assertIn('Sensor == "velar-hp01"', principal["transformKql"])
        self.assertIn('EventId matches regex "^h1_[0-9a-f]{64}$"', principal["transformKql"])
        self.assertIn("extend TimeGenerated = now()", principal["transformKql"])
        self.assertEqual(principal["outputStream"], "Custom-VelarHoneypot_CL")
        self.assertIn('FileSha256 matches regex "^[0-9a-f]{64}$"', hashes["transformKql"])
        self.assertEqual(hashes["outputStream"], "Custom-VelarHoneypotHash_CL")
        self.assertEqual(dcr["properties"]["destinations"]["logAnalytics"][0]["workspaceResourceId"], WS)

    def test_tabela_hash_sem_ip(self):
        self.assertFalse([n for n, _t in esquema.COLUNAS_HASH if n.startswith("Src")])

    def test_orcamento_sem_email(self):
        corpo = modelos.modelo_orcamento(15, date(2026, 12, 18))
        texto = json.dumps(corpo)
        self.assertNotIn("contactEmails", texto)
        props = corpo["properties"]
        self.assertEqual((props["amount"], props["timeGrain"]), (15, "Monthly"))
        self.assertEqual(props["timePeriod"]["startDate"], "2026-12-01T00:00:00Z")
        avisos = props["notifications"].values()
        self.assertEqual(sorted((a["thresholdType"], a["threshold"]) for a in avisos),
                         [("Actual", 80), ("Actual", 100), ("Forecasted", 100)])
        self.assertTrue(all(a["contactRoles"] == ["Owner"] for a in avisos))


class TestExecutarAz(unittest.TestCase):
    def test_falha_mostra_a_mensagem_do_az(self):
        with self.assertRaises(SystemExit) as erro:
            implantar.executar_az([sys.executable, "-c", "import sys; sys.stderr.write('Bad Request: tatica'); sys.exit(1)"])
        self.assertIn("Bad Request: tatica", str(erro.exception))


class TestImplantar(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cert = Path(self.tmp.name) / "cert.pem"
        self.cert.write_text("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")

    def criar(self, az, simular=False):
        saida = io.StringIO()
        with redirect_stdout(saida):
            resultado = implantar.Implantador(az, SUB, simular).criar(self.cert, 0.03, 15, date(2026, 12, 18))
        return resultado, saida.getvalue()

    def test_simular_nao_executa(self):
        def proibido(_argv):
            raise AssertionError("executou em modo simulação")
        _r, texto = self.criar(proibido, simular=True)
        self.assertIn("rg-velar-honeypot-lab", texto)
        self.assertIn("brazilsouth", texto)
        self.assertIn("Monitoring Metrics Publisher", texto)

    def test_criar_devolve_a_config(self):
        resultado, _t = self.criar(AzFalso())
        self.assertEqual(resultado, {"tenant_id": "99999999-8888-7777-6666-555555555555",
                                     "client_id": "aaaaaaaa-0000-0000-0000-000000000001",
                                     "endpoint": "https://dcr-velar.brazilsouth-1.ingest.monitor.azure.com",
                                     "dcr_id": "dcr-" + "b" * 32})

    def test_papel_so_na_dcr(self):
        az = AzFalso()
        self.criar(az)
        papeis = [a for a in az.chamadas if a[:4] == ["az", "role", "assignment", "create"]]
        self.assertEqual(len(papeis), 1)
        argv = papeis[0]
        self.assertEqual(argv[argv.index("--role") + 1], "Monitoring Metrics Publisher")
        self.assertEqual(argv[argv.index("--scope") + 1], DCR_ID)
        self.assertNotIn("Contributor", " ".join(" ".join(a) for a in az.chamadas))

    def test_corpos_enviados(self):
        az = AzFalso()
        self.criar(az)
        self.assertTrue(any(c.get("kind") == "Direct" for c in az.corpos))
        self.assertEqual(sum(1 for c in az.corpos if "schema" in c.get("properties", {})), 2)
        credencial = [a for a in az.chamadas if a[:5] == ["az", "ad", "app", "credential", "reset"]][0]
        self.assertEqual(credencial[credencial.index("--cert") + 1], "@" + str(self.cert))

    def test_assinatura_errada_para_antes(self):
        az = AzFalso(assinatura="00000000-0000-0000-0000-000000000000")
        with self.assertRaises(SystemExit):
            self.criar(az)
        self.assertFalse([a for a in az.chamadas if "create" in a])

    def test_orcamento_so_ajusta_o_orcamento(self):
        az = AzFalso()
        with redirect_stdout(io.StringIO()):
            implantar.Implantador(az, SUB, False).orcamento(15, date(2026, 12, 18))
        puts = [a for a in az.chamadas if "put" in a]
        self.assertEqual(len(puts), 1)
        self.assertIn("/resourceGroups/rg-velar-honeypot-lab/providers/Microsoft.Consumption/budgets/velar-honeypot-lab",
                      " ".join(puts[0]))
        self.assertEqual(az.corpos[-1]["properties"]["amount"], 15)

    def test_apagar_so_o_que_e_nosso(self):
        az = AzFalso()
        with redirect_stdout(io.StringIO()):
            implantar.Implantador(az, SUB, False).apagar()
        textos = [" ".join(a) for a in az.chamadas]
        self.assertIn("az group delete --name rg-velar-honeypot-lab --yes", textos)
        self.assertIn("az ad app list --display-name velar-honeypot-sentinel-sender --query [].appId -o tsv", textos)
        self.assertIn("az ad app delete --id aaaaaaaa-0000-0000-0000-000000000001", textos)
        orcamento = [i for i, t in enumerate(textos) if "Microsoft.Consumption/budgets/velar-honeypot-lab" in t and "delete" in t]
        self.assertEqual(len(orcamento), 1)
        self.assertIn("/resourceGroups/rg-velar-honeypot-lab/", textos[orcamento[0]])
        self.assertLess(orcamento[0], textos.index("az group delete --name rg-velar-honeypot-lab --yes"))


if __name__ == "__main__":
    unittest.main()
