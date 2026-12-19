"""Testes das regras do Sentinel (catálogo, KQL, ARM, fixtures): python3 -m unittest discover -s tests -v"""

import io
import ipaddress
import re
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from urllib.parse import urlsplit

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from sentinel.azure import implantar  # noqa: E402
from sentinel.regras import catalogo, fixtures, renderizar  # noqa: E402
from test_sentinel_azure import SUB, AzFalso  # noqa: E402

DOCUMENTACAO = [ipaddress.ip_network(r) for r in
                ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
GUIDS = {"R1": "3f6c2a1e-8b4d-4c7a-9e21-5d0b7a9c4e11", "R2": "7a1d9e42-3c5b-4f8e-a6d0-2b9c1e7f5a32",
         "R3": "c2e8b5a7-1f4d-4a9c-8e3b-6d7f0a2c9b53", "R4": "5b9f3d1c-7e2a-4b6d-9c8f-1a3e5d7b9c74",
         "R5": "9d4a7c2e-6b1f-4e3a-8d5c-7f9b1a3c5e95", "R6": "1e7c5a3d-9f2b-4d8e-a1c6-3b5d7f9a1c06",
         "R7": "8c3e1a5f-2d7b-4f9c-b6e4-9a1c3e5d7f17"}


def kql(regra):
    return renderizar.consulta(regra)


def colunas_finais(regra):
    final = [l for l in kql(regra).splitlines() if l.strip().startswith("| project ")][-1]
    return [c.strip() for c in final.split("| project ", 1)[1].split(",")]


def regra(codigo):
    return next(r for r in catalogo.REGRAS if r.codigo == codigo)


def documentacao(texto):
    try:
        ip = ipaddress.ip_address(texto)
    except ValueError:
        rede = ipaddress.ip_network(texto.strip("[]"), strict=False)
        return any(rede.subnet_of(d) for d in DOCUMENTACAO if d.version == rede.version)
    return any(ip in d for d in DOCUMENTACAO)


class TestCatalogo(unittest.TestCase):
    def test_guids_fixos(self):
        for codigo, guid in GUIDS.items():
            self.assertEqual(regra(codigo).guid, guid)
        self.assertEqual(catalogo.GUID_AUTOMACAO, "4f2d8b6a-1c9e-4a7d-8b3f-5e7a9c1d3b28")

    def test_cada_regra_tem_kql_e_tecnica(self):
        for r in catalogo.REGRAS:
            self.assertTrue((catalogo.PASTA / r.arquivo).is_file(), r.codigo)
            if r.codigo != "R7":
                self.assertTrue(r.tecnicas, r.codigo)
            self.assertTrue(r.fixtures, r.codigo)

    def test_sem_entidade_ip_nem_host(self):
        for r in catalogo.REGRAS:
            self.assertTrue({e.tipo for e in r.entidades} <= {"FileHash", "URL"})

    def test_detalhes_e_project_sem_srcip_nem_url_bruta(self):
        for r in catalogo.REGRAS:
            self.assertNotIn("SrcIp", r.detalhes.values())
            colunas = colunas_finais(r)
            self.assertNotIn("SrcIp", colunas)
            self.assertNotIn("Url", colunas)
            usados = set(r.detalhes.values()) | {c for e in r.entidades for c in e.campos.values()}
            self.assertLessEqual(usados, set(colunas), r.codigo)
            self.assertIn("TimeGenerated", colunas)

    def test_agora_unico(self):
        for r in catalogo.REGRAS:
            texto = kql(r)
            self.assertEqual(texto.count("now()"), 1, r.codigo)
            self.assertIn("let Agora = now();", texto)
            self.assertNotIn("ago(", texto)
            self.assertEqual(texto.count("VelarHoneypot_CL"), 1, r.codigo)

    def test_deduplica_por_event_id(self):
        for r in catalogo.REGRAS:
            self.assertIn("by EventId", kql(r), r.codigo)

    def test_url_entidade_so_sem_ip(self):
        r3 = regra("R3")
        urls = [e for e in r3.entidades if e.tipo == "URL"]
        self.assertEqual(urls[0].campos, {"Url": "UrlEntity"})
        self.assertIn("UrlEntity = iff(Url == UrlMasked, Url, \"\")", kql(r3))
        for codigo in ("R1", "R2"):
            self.assertFalse([e for e in regra(codigo).entidades if e.tipo == "URL"])

    def test_fixtures_so_com_redes_de_documentacao(self):
        for r in catalogo.REGRAS:
            for f in r.fixtures:
                for ev in f.eventos:
                    for campo in ("SrcIp", "SrcNet"):
                        if ev.get(campo):
                            self.assertTrue(documentacao(ev[campo]), (r.codigo, ev[campo]))
                    host = urlsplit(ev.get("Url") or "").hostname
                    if host and re.fullmatch(r"[0-9.:a-f]+", host):
                        self.assertTrue(documentacao(host), (r.codigo, host))
                    for rede in re.findall(r"\[([^\]]+)\]", ev.get("UrlMasked") or ""):
                        self.assertTrue(documentacao(rede), (r.codigo, rede))

    def test_fixture_troca_tabela_e_hora(self):
        for r in catalogo.REGRAS:
            for f in r.fixtures:
                texto = fixtures.consulta_fixture(r, f)
                self.assertNotIn("VelarHoneypot_CL", texto)
                self.assertNotIn("now()", texto)
                self.assertIn(f"let Agora = datetime({f.agora or '2026-12-18T12:00:00Z'});", texto)
                self.assertIn("datatable(", texto)

    def test_sete_regras(self):
        self.assertEqual([r.codigo for r in catalogo.REGRAS], ["R1", "R2", "R3", "R4", "R5", "R6", "R7"])

    def test_incidente_so_r1_r2_r3_r7(self):
        self.assertEqual({r.codigo for r in catalogo.REGRAS if r.cria_incidente}, {"R1", "R2", "R3", "R7"})

    def test_r4_a_r6_por_rede_a_cada_hora(self):
        for codigo in ("R4", "R5", "R6"):
            r = regra(codigo)
            self.assertEqual((r.frequencia, r.periodo), ("PT1H", "PT2H"))
            self.assertIn("by SrcNet", kql(r))
            self.assertFalse(r.entidades)

    def test_r7_operacional(self):
        r = regra("R7")
        self.assertEqual((r.frequencia, r.periodo, r.supressao), ("PT30M", "PT1H", "PT6H"))
        self.assertFalse(r.entidades)
        self.assertFalse(r.tecnicas)

    def test_r7_nao_dispara_com_backlog_desconhecido(self):
        casos = {f.nome: f.esperado for f in regra("R7").fixtures}
        self.assertIn(0, casos.values())
        negativo = next(f for f in regra("R7").fixtures if f.esperado == 0)
        pulsos = [e for e in negativo.eventos if e["EventType"] == "velar.sender.heartbeat"]
        self.assertEqual(pulsos[-1]["SenderBacklog"], -1)

    def test_r1_a_r3_tem_fixture_da_virada_do_dia(self):
        # a primeira chegada do dia logo depois da meia-noite UTC não pode escapar (revisão final, I2)
        for codigo in ("R1", "R2", "R3"):
            virada = [f for f in regra(codigo).fixtures if "meia-noite" in f.nome]
            self.assertEqual([(f.agora, f.esperado) for f in virada], [("2026-12-18T01:05:00Z", 1)], codigo)
            dias = {e["TimeGenerated"][:10] for e in virada[0].eventos}
            self.assertEqual(dias, {"2026-12-17", "2026-12-18"}, codigo)
        depois = [f for f in regra("R1").fixtures if "hora seguinte" in f.nome]
        self.assertEqual([(f.agora, f.esperado) for f in depois], [("2026-12-18T02:05:00Z", 0)])
        texto = fixtures.consulta_fixture(regra("R1"), depois[0])
        self.assertIn("let Agora = datetime(2026-12-18T02:05:00Z);", texto)

    def test_r1_a_r3_contam_o_dia_pelo_horario_do_evento(self):
        # Caso de 18/12: a carga atrasada de 17/12 chegou às 01:54 e escondeu as sessões do dia 18
        for codigo in ("R1", "R2", "R3"):
            texto = kql(regra(codigo))
            self.assertIn("startofday(EventTime)", texto, codigo)
            self.assertNotIn("startofday(TimeGenerated)", texto, codigo)

    def test_r1_a_r3_veem_todo_o_atraso_do_enviador(self):
        # Para não repetir o alerta, a consulta precisa ver a primeira chegada do dia, até 14 dias atrás
        for codigo in ("R1", "R2", "R3"):
            r = regra(codigo)
            self.assertEqual(r.periodo, "P14D", codigo)
            self.assertIn("where TimeGenerated > Agora - 14d and TimeGenerated <= Fim", kql(r), codigo)

    def test_r1_a_r3_tem_fixtures_de_chegada_atrasada(self):
        for codigo in ("R1", "R2", "R3"):
            atrasadas = [f for f in regra(codigo).fixtures
                         if any(e["TimeGenerated"][:10] > e["EventTime"][:10] for e in f.eventos)]
            self.assertLessEqual({0, 1}, {f.esperado for f in atrasadas}, codigo)

    def test_r4_tem_a_sonda_num_comando_so(self):
        # Caso Outlaw de 17/12: 14 comandos de reconhecimento numa linha só (um evento)
        sonda = next(f for f in regra("R4").fixtures if "sonda" in f.nome)
        comandos = [e for e in sonda.eventos if e["EventType"] == "cowrie.command.input"]
        self.assertEqual(len(comandos), 1)
        self.assertEqual(sonda.esperado, 1)

    def test_casos_esperados_r4_a_r7(self):
        self.assertEqual(sorted(f.esperado for f in regra("R4").fixtures), [0, 1, 1])
        self.assertEqual([f.esperado for f in regra("R5").fixtures], [1])
        self.assertEqual([f.esperado for f in regra("R6").fixtures], [1])
        self.assertEqual(sorted(f.esperado for f in regra("R7").fixtures), [0, 1])

    def test_fixture_r2_tem_caso_negativo(self):
        self.assertEqual(sorted(f.esperado for f in regra("R2").fixtures), [0, 0, 1, 1, 1])


class TestArm(unittest.TestCase):
    def test_arm_r1(self):
        corpo = renderizar.regra_arm(regra("R1"))
        p = corpo["properties"]
        self.assertEqual(corpo["kind"], "Scheduled")
        self.assertTrue(p["displayName"].startswith("VELAR HP - "))
        self.assertTrue(p["incidentConfiguration"]["createIncident"])
        self.assertFalse(p["incidentConfiguration"]["groupingConfiguration"]["enabled"])
        self.assertIn("T1098", p["techniques"])
        self.assertNotIn("T1098.004", p["techniques"])
        self.assertIn("T1098.004", p["description"])
        self.assertLessEqual(len(p["customDetails"]), 20)
        self.assertEqual(p["eventGroupingSettings"]["aggregationKind"], "AlertPerResult")
        self.assertEqual((p["triggerOperator"], p["triggerThreshold"]), ("GreaterThan", 0))
        self.assertEqual((p["queryFrequency"], p["queryPeriod"]), ("PT1H", "P14D"))
        self.assertEqual(p["alertDetailsOverride"]["alertDescriptionFormat"], "{{Descricao}}")
        self.assertEqual(p["entityMappings"][0]["entityType"], "FileHash")

    def test_cada_tecnica_tem_sua_tatica(self):
        # A API recusa técnica sem uma tática correspondente no campo tactics.
        taticas = {"T1098": {"Persistence", "PrivilegeEscalation"}, "T1222": {"DefenseEvasion"},
                   "T1078": {"InitialAccess", "Persistence", "PrivilegeEscalation", "DefenseEvasion"},
                   "T1059": {"Execution"}, "T1105": {"CommandAndControl"}, "T1082": {"Discovery"},
                   "T1110": {"CredentialAccess"}}
        for r in catalogo.REGRAS:
            p = renderizar.regra_arm(r)["properties"]
            for tecnica in p.get("techniques", []):
                self.assertTrue(taticas[tecnica] & set(p.get("tactics", [])), (r.codigo, tecnica))

    def test_campos_vazios_ficam_de_fora(self):
        # A API recusa entityMappings com 0 itens (aceita de 1 a 5).
        for codigo in ("R4", "R7"):
            p = renderizar.regra_arm(regra(codigo))["properties"]
            self.assertNotIn("entityMappings", p)
        p7 = renderizar.regra_arm(regra("R7"))["properties"]
        self.assertNotIn("techniques", p7)
        self.assertNotIn("tactics", p7)
        self.assertIn("entityMappings", renderizar.regra_arm(regra("R1"))["properties"])

    def test_tecnicas_so_mae(self):
        for r in catalogo.REGRAS:
            for t in renderizar.regra_arm(r)["properties"].get("techniques", []):
                self.assertRegex(t, r"^T\d{4}$")

    def test_automacao_outlaw(self):
        corpo = renderizar.modelo_automacao()
        p = corpo["properties"]
        condicao = p["triggeringLogic"]["conditions"][0]["conditionProperties"]
        self.assertEqual(condicao["propertyName"], "FileHashValue")
        self.assertEqual(condicao["propertyValues"], [catalogo.HASH_OUTLAW])
        self.assertEqual((p["triggeringLogic"]["triggersOn"], p["triggeringLogic"]["triggersWhen"]),
                         ("Incidents", "Created"))
        rotulos = [a for a in p["actions"] if a["actionType"] == "ModifyProperties"]
        self.assertEqual(rotulos[0]["actionConfiguration"]["labels"][0]["labelName"], "Outlaw")
        tarefas = [a["actionConfiguration"]["title"] for a in p["actions"] if a["actionType"] == "AddIncidentTask"]
        self.assertEqual(tarefas, ["Conferir o hash no VirusTotal", "Ver IPs e comandos na tabela (KQL)",
                                   "Classificar o incidente", "Registrar no caso"])
        self.assertEqual([a["order"] for a in p["actions"]], list(range(1, 6)))

    def test_implantar_regras_simulado(self):
        saida = io.StringIO()
        with redirect_stdout(saida):
            implantar.Implantador(AzFalso(), SUB, True).regras()
        texto = saida.getvalue()
        for guid in list(GUIDS.values()) + [catalogo.GUID_AUTOMACAO]:
            self.assertRegex(texto, rf"--method put --url \S+/(alertRules|automationRules)/{guid}\?api-version=2024-03-01")
        self.assertRegex(texto, r"--method put --url \S+/resourceGroups/rg-velar-honeypot-lab/providers/Microsoft\.Insights/"
                                r"workbooks/6a8c2e4f-3b1d-4c9a-9e7f-1d3b5a7c9e39\?api-version=2022-04-01")

    def test_implantar_regras_apenas_as_escolhidas(self):
        saida = io.StringIO()
        with redirect_stdout(saida):
            implantar.Implantador(AzFalso(), SUB, True).regras(apenas={"R4", "R7", "workbook"})
        texto = saida.getvalue()
        self.assertIn(GUIDS["R4"], texto)
        self.assertIn(GUIDS["R7"], texto)
        self.assertIn("workbooks/6a8c2e4f-3b1d-4c9a-9e7f-1d3b5a7c9e39", texto)
        for fora in (GUIDS["R1"], GUIDS["R5"], catalogo.GUID_AUTOMACAO):
            self.assertNotIn(fora, texto)

    def test_implantar_regras_apenas_recusa_nome_desconhecido(self):
        with self.assertRaises(SystemExit), redirect_stdout(io.StringIO()):
            implantar.Implantador(AzFalso(), SUB, True).regras(apenas={"R9"})

    def test_implantar_regras_confere_assinatura(self):
        az = AzFalso(assinatura="00000000-0000-0000-0000-000000000000")
        with self.assertRaises(SystemExit), redirect_stdout(io.StringIO()):
            implantar.Implantador(az, SUB, False).regras()
        self.assertFalse([a for a in az.chamadas if "put" in a])


if __name__ == "__main__":
    unittest.main()
