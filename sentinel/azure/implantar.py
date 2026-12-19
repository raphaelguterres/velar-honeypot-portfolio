"""Cria e apaga o laboratório do Sentinel com o Azure CLI.

    python -I sentinel\\azure\\implantar.py criar --assinatura <id> --cert <cert.pem> --simular
    python -I sentinel\\azure\\implantar.py criar --assinatura <id> --cert <cert.pem>
    python -I sentinel\\azure\\implantar.py apagar --assinatura <id>

Roda num terminal visível, depois do `az login` feito pela pessoa. `--simular`
mostra cada comando e cada corpo sem executar nada. A saída de `criar` são os
valores do config.json do enviador (nenhum deles é segredo).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Callable

if not __package__:  # rodando como script
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from sentinel import esquema  # noqa: E402
from sentinel.azure import modelos  # noqa: E402

GRUPO = "rg-velar-honeypot-lab"
WORKSPACE = "law-velar-honeypot-lab"
DCR = "dcr-velar-honeypot"
ORCAMENTO = "velar-honeypot-lab"
APLICATIVO = "velar-honeypot-sentinel-sender"
PAPEL = "Monitoring Metrics Publisher"
ARM = "https://management.azure.com"
API_TABELA = "2022-10-01"
API_SENTINEL = "2024-03-01"
API_DCR = "2023-03-11"
API_ORCAMENTO = "2023-05-01"


@dataclass
class Passo:
    descricao: str
    argv: list[str]
    corpo: dict | None = field(default=None)


def executar_az(argv: list[str]) -> str:
    programa = shutil.which(argv[0]) or argv[0]
    resultado = subprocess.run([programa, *argv[1:]], capture_output=True, text=True, encoding="utf-8",
                               errors="replace", env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    if resultado.returncode != 0:
        raise SystemExit(f"o comando falhou: {resultado.stderr.strip()[-1500:]}")
    return resultado.stdout


class Implantador:
    def __init__(self, executar: Callable[[list[str]], str], assinatura: str, simular: bool) -> None:
        self._executar = executar
        self.assinatura = assinatura
        self.simular = simular
        base = f"/subscriptions/{assinatura}/resourceGroups/{GRUPO}/providers"
        self.workspace_id = f"{base}/Microsoft.OperationalInsights/workspaces/{WORKSPACE}"
        self.dcr_id = f"{base}/Microsoft.Insights/dataCollectionRules/{DCR}"
        # Orçamento no grupo do laboratório: mede só o que o laboratório gasta
        self.orcamento_id = f"/subscriptions/{assinatura}/resourceGroups/{GRUPO}/providers/Microsoft.Consumption/budgets/{ORCAMENTO}"

    def rodar(self, passo: Passo, simulado: str = "") -> str:
        print(f"-> {passo.descricao}")
        print("   " + " ".join(passo.argv))
        if self.simular:
            if passo.corpo is not None:
                print(json.dumps(passo.corpo, indent=2, ensure_ascii=False))
            return simulado
        if passo.corpo is None:
            return self._executar(passo.argv)
        with tempfile.TemporaryDirectory() as pasta:
            arquivo = Path(pasta) / "corpo.json"
            arquivo.write_text(json.dumps(passo.corpo, ensure_ascii=False), encoding="utf-8")
            argv = [f"@{arquivo}" if a == "@corpo" else a for a in passo.argv]
            return self._executar(argv)

    def _put(self, descricao: str, caminho: str, api: str, corpo: dict, simulado: str = "") -> str:
        return self.rodar(Passo(descricao, ["az", "rest", "--method", "put", "--url",
                                            f"{ARM}{caminho}?api-version={api}", "--body", "@corpo"], corpo),
                          simulado)

    def _conferir_assinatura(self) -> None:
        atual = self.rodar(Passo("conferir a assinatura ativa", ["az", "account", "show", "--query", "id", "-o", "tsv"]),
                           self.assinatura).strip()
        if atual != self.assinatura:
            raise SystemExit("a assinatura ativa no az não é a do --assinatura; nada foi criado")

    def criar(self, cert_pem: Path, teto_gb: float, orcamento: int, hoje: date, emails: tuple[str, ...] = ()) -> dict:
        self._conferir_assinatura()
        tenant = self.rodar(Passo("ler o tenant", ["az", "account", "show", "--query", "tenantId", "-o", "tsv"]),
                            "<tenant>").strip()
        self.rodar(Passo("grupo de recursos", ["az", "group", "create", "--name", GRUPO,
                                               "--location", modelos.REGIAO, "-o", "none"]))
        self.rodar(Passo("workspace do Log Analytics, retenção de 30 dias",
                         ["az", "monitor", "log-analytics", "workspace", "create", "--resource-group", GRUPO,
                          "--workspace-name", WORKSPACE, "--location", modelos.REGIAO, "--retention-time",
                          str(modelos.RETENCAO_DIAS), "--query", "id", "-o", "tsv"]))
        self.rodar(Passo(f"teto diário de ingestão ({teto_gb} GB)",
                         ["az", "monitor", "log-analytics", "workspace", "update", "--resource-group", GRUPO,
                          "--workspace-name", WORKSPACE, "--quota", str(teto_gb), "-o", "none"]))
        self._put("tabela principal", f"{self.workspace_id}/tables/{modelos.TABELA}", API_TABELA,
                  modelos.modelo_tabela(modelos.TABELA, esquema.COLUNAS))
        self._put("tabela de hashes", f"{self.workspace_id}/tables/{modelos.TABELA_HASH}", API_TABELA,
                  modelos.modelo_tabela(modelos.TABELA_HASH, esquema.COLUNAS_HASH))
        self._put("ligar o Sentinel no workspace",
                  f"{self.workspace_id}/providers/Microsoft.SecurityInsights/onboardingStates/default",
                  API_SENTINEL, {"properties": {}})
        resposta = self._put("regra de coleta (DCR)", self.dcr_id, API_DCR, modelos.modelo_dcr(self.workspace_id),
                             json.dumps({"properties": {"immutableId": "<dcr-immutable-id>",
                                                        "endpoints": {"logsIngestion": "<endpoint>"}}}))
        propriedades = json.loads(resposta)["properties"]
        self._put_orcamento(orcamento, hoje, emails)
        app_id = self.rodar(Passo("registro de aplicativo do enviador",
                                  ["az", "ad", "app", "create", "--display-name", APLICATIVO,
                                   "--query", "appId", "-o", "tsv"]), "<appId>").strip()
        sp_id = self.rodar(Passo("service principal do aplicativo",
                                 ["az", "ad", "sp", "create", "--id", app_id, "--query", "id", "-o", "tsv"]),
                           "<spObjectId>").strip()
        self.rodar(Passo("credencial com o certificado público (a chave privada fica no PC)",
                         ["az", "ad", "app", "credential", "reset", "--id", app_id, "--cert", f"@{cert_pem}",
                          "-o", "none"]))
        self.rodar(Passo(f"papel {PAPEL} só na DCR",
                         ["az", "role", "assignment", "create", "--assignee-object-id", sp_id,
                          "--assignee-principal-type", "ServicePrincipal", "--role", PAPEL,
                          "--scope", self.dcr_id, "-o", "none"]))
        return {"tenant_id": tenant, "client_id": app_id,
                "endpoint": propriedades["endpoints"]["logsIngestion"], "dcr_id": propriedades["immutableId"]}

    def _put_orcamento(self, valor: int, hoje: date, emails: tuple[str, ...] = ()) -> None:
        self._put(f"orçamento mensal de {valor} no grupo (moeda da assinatura)", self.orcamento_id, API_ORCAMENTO,
                  modelos.modelo_orcamento(valor, hoje, emails))

    def orcamento(self, valor: int, hoje: date, emails: tuple[str, ...] = ()) -> None:
        """Só ajusta o valor do orçamento; nada mais muda."""
        self._conferir_assinatura()
        self._put_orcamento(valor, hoje, emails)

    def regras(self, apenas: set[str] | None = None) -> None:
        """Publica as regras agendadas, a regra de automação e o workbook.

        `apenas` limita a códigos de regra (R1...), "automacao" e "workbook": republicar
        uma regra pode fazê-la rodar de novo na hora e repetir alertas.
        """
        from sentinel import workbook
        from sentinel.regras import catalogo, renderizar

        conhecidos = {r.codigo for r in catalogo.REGRAS} | {"automacao", "workbook"}
        if apenas is not None and not apenas <= conhecidos:
            raise SystemExit(f"desconhecido em --apenas: {', '.join(sorted(apenas - conhecidos))}")
        quer = conhecidos if apenas is None else apenas
        self._conferir_assinatura()
        base = f"{self.workspace_id}/providers/Microsoft.SecurityInsights"
        for regra in catalogo.REGRAS:
            if regra.codigo in quer:
                self._put(f"regra {regra.codigo} - {regra.nome}", f"{base}/alertRules/{regra.guid}", API_SENTINEL,
                          renderizar.regra_arm(regra))
        if "automacao" in quer:
            self._put("regra de automação da Outlaw", f"{base}/automationRules/{catalogo.GUID_AUTOMACAO}",
                      API_SENTINEL, renderizar.modelo_automacao())
        if "workbook" in quer:
            self._put("workbook Honeypot VELAR",
                      f"/subscriptions/{self.assinatura}/resourceGroups/{GRUPO}/providers/Microsoft.Insights/workbooks/"
                      f"{workbook.GUID}", workbook.API, workbook.modelo_workbook(self.workspace_id))

    def apagar(self) -> None:
        self._conferir_assinatura()
        self.rodar(Passo("apagar o orçamento do grupo", ["az", "rest", "--method", "delete", "--url",
                                                         f"{ARM}{self.orcamento_id}?api-version={API_ORCAMENTO}"]))
        self.rodar(Passo("apagar o grupo de recursos (workspace, Sentinel, DCR)",
                         ["az", "group", "delete", "--name", GRUPO, "--yes"]))
        ids = self.rodar(Passo("procurar o aplicativo pelo nome exato",
                               ["az", "ad", "app", "list", "--display-name", APLICATIVO,
                                "--query", "[].appId", "-o", "tsv"])).split()
        for app_id in ids:
            self.rodar(Passo("apagar o aplicativo", ["az", "ad", "app", "delete", "--id", app_id]))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Cria ou apaga o laboratório do Sentinel.")
    parser.add_argument("acao", choices=["criar", "orcamento", "regras", "apagar"])
    parser.add_argument("--assinatura", required=True)
    parser.add_argument("--cert", type=Path, help="certificado público em PEM (só para criar)")
    parser.add_argument("--teto-gb", type=float, default=0.03)
    parser.add_argument("--orcamento", type=int, default=15)
    parser.add_argument("--email-orcamento", action="append", default=[],
                        help="só se a API do orçamento exigir um contato; não é gravado em arquivo")
    parser.add_argument("--apenas", help="só para regras: lista separada por vírgula (R4,R5,automacao,workbook)")
    parser.add_argument("--simular", action="store_true")
    args = parser.parse_args(argv)
    implantador = Implantador(executar_az, args.assinatura, args.simular)
    if args.acao == "orcamento":
        implantador.orcamento(args.orcamento, date.today(), tuple(args.email_orcamento))
        return 0
    if args.acao == "regras":
        implantador.regras({n.strip() for n in args.apenas.split(",")} if args.apenas else None)
        return 0
    if args.acao == "apagar":
        implantador.apagar()
        return 0
    if args.cert is None or (not args.simular and not args.cert.is_file()):
        parser.error("criar precisa de --cert com o certificado público em PEM")
    valores = implantador.criar(args.cert, args.teto_gb, args.orcamento, date.today(), tuple(args.email_orcamento))
    print(json.dumps(valores, indent=2))
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
