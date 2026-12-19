"""Enviador do honeypot ao Sentinel: le o log pelo ssh e manda o que e novo.

    python -I sentinel\\enviador.py --config %USERPROFILE%\\.velar-sentinel\\config.json

Roda pelo Agendador de Tarefas a cada 15 minutos. Uma execucao por vez (trava).
O registro de execucao (data/sentinel/execucoes.log) so tem contagens e o nome
da classe do erro: nunca IP, evento, mensagem de erro ou chave.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from dataclasses import dataclass, fields
from datetime import datetime, timedelta, timezone
from pathlib import Path

if not __package__:  # rodando como script: python sentinel\enviador.py
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sentinel import token as token_mod  # noqa: E402
from sentinel import virustotal  # noqa: E402
from sentinel.envio import Enviador  # noqa: E402
from sentinel.estado import Estado, Ocupado, trava  # noqa: E402
from sentinel.leitura import Leitor  # noqa: E402
from sentinel.transformar import pulsacao, registro  # noqa: E402

RAIZ = Path(__file__).resolve().parents[1]
GUARDAR_ENVIADOS = timedelta(days=15)
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_ENDPOINT = re.compile(r"^https://[a-z0-9.-]+\.ingest\.monitor\.azure\.com/?$")
_DCR = re.compile(r"^dcr-[0-9a-f]{32}$")
_PADRAO = object()


@dataclass(frozen=True)
class Config:
    tenant_id: str
    client_id: str
    certificado_der: str
    chave_pem: str
    endpoint: str
    dcr_id: str
    openssl: str = "openssl"
    ssh: str = "ssh"
    host: str = "honeypot"
    stream: str = "Custom-VelarHoneypot"
    stream_hash: str = "Custom-VelarHoneypotHash"
    pasta_estado: str = "data/sentinel"
    bases_geo: str = "painel/bases"
    limite_bytes_dia: int = 25_000_000
    limite_eventos_dia: int = 120_000
    limite_leitura_bytes: int = 64 * 1024 * 1024
    virustotal_chave: str | None = None

    def caminho(self, valor: str) -> Path:
        p = Path(os.path.expandvars(os.path.expanduser(valor)))
        return p if p.is_absolute() else RAIZ / p


def carregar_config(caminho: Path) -> Config:
    dados = json.loads(Path(caminho).read_text(encoding="utf-8"))
    if not isinstance(dados, dict):
        raise ValueError("a configuração precisa ser um objeto JSON")
    conhecidas = {f.name for f in fields(Config)}
    desconhecidas = set(dados) - conhecidas
    if desconhecidas:
        raise ValueError(f"chaves desconhecidas na configuração: {sorted(desconhecidas)}")
    try:
        cfg = Config(**dados)
    except TypeError as erro:
        raise ValueError(f"configuração incompleta: {erro}") from None
    if not (_UUID.fullmatch(cfg.tenant_id) and _UUID.fullmatch(cfg.client_id)):
        raise ValueError("tenant_id e client_id precisam ser GUIDs")
    if not _ENDPOINT.fullmatch(cfg.endpoint):
        raise ValueError("endpoint precisa ser https://<nome>.ingest.monitor.azure.com")
    if not _DCR.fullmatch(cfg.dcr_id):
        raise ValueError("dcr_id precisa ser o immutableId da DCR (dcr-<32 hex>)")
    for nome in ("limite_bytes_dia", "limite_eventos_dia", "limite_leitura_bytes"):
        valor = getattr(cfg, nome)
        if not isinstance(valor, int) or isinstance(valor, bool) or valor <= 0:
            raise ValueError(f"{nome} precisa ser um inteiro positivo")
    return cfg


def _geo_padrao(cfg: Config):
    from painel.geoip import BaseIP
    base = BaseIP.da_pasta(cfg.caminho(cfg.bases_geo))
    return base if base.disponivel else None


def _token_em_cache(cfg: Config, obter_token):
    if obter_token is None:
        credencial = token_mod.Credencial(cfg.tenant_id, cfg.client_id, cfg.caminho(cfg.certificado_der),
                                          cfg.caminho(cfg.chave_pem), cfg.openssl)

        def obter_token():
            return token_mod.obter_token(credencial)
    guardado: list[str] = []

    def cache() -> str:
        if not guardado:
            guardado.append(obter_token())
        return guardado[0]
    return cache


def executar(cfg: Config, agora: datetime, *, executar_ssh=None, fabrica_conexao=None, obter_token=None,
             geo=_PADRAO, fabrica_vt=None, dormir_vt=time.sleep) -> dict:
    pasta = cfg.caminho(cfg.pasta_estado)
    resumo = {"lidas": 0, "enfileiradas": 0, "enviados": 0, "pendentes": None, "parou": None, "erro": None,
              "hashes": 0, "descartados": 0}
    geo = _geo_padrao(cfg) if geo is _PADRAO else geo
    obter = _token_em_cache(cfg, obter_token)
    with trava(pasta / "trava"), Estado(pasta / "estado.db") as est:
        def enviador(stream: str, fluxo: str) -> Enviador:
            return Enviador(est, endpoint=cfg.endpoint, dcr_id=cfg.dcr_id, stream=stream, fluxo=fluxo,
                            obter_token=obter, limite_bytes_dia=cfg.limite_bytes_dia,
                            limite_eventos_dia=cfg.limite_eventos_dia, fabrica_conexao=fabrica_conexao)

        leitura_ok = False
        try:
            leitor = Leitor(est, ssh=cfg.ssh, host=cfg.host, executar=executar_ssh,
                            limite_bytes=cfg.limite_leitura_bytes)
            excluidos = leitor.excluidos()

            def processar(linhas):
                return [r for l in linhas if (r := registro(l, geo)) is not None and r["SrcIp"] not in excluidos]

            lido = leitor.ler(processar, agora.astimezone(timezone.utc).date())
            resumo["lidas"], resumo["enfileiradas"] = lido.lidas, lido.enfileiradas
            leitura_ok = True
        except Exception as erro:  # noqa: BLE001 - so o nome da classe vai para o registro
            resumo["erro"] = type(erro).__name__

        principal = enviador(cfg.stream, "principal")
        try:
            envio = principal.enviar_pendentes(agora)
            resumo["enviados"], resumo["parou"] = envio.enviados, envio.parou
            resumo["descartados"] = envio.descartados
            pendentes = est.quantos_pendentes()
            est.enfileirar([pulsacao(agora, envio.enviados, pendentes if leitura_ok else -1)])
            principal.enviar_pendentes(agora)
        except Exception as erro:  # noqa: BLE001
            resumo["erro"] = resumo["erro"] or type(erro).__name__
        # VirusTotal: só o hash sai; sem chave configurada (ou sem o arquivo), o passo é pulado
        if cfg.virustotal_chave:
            try:
                chave = virustotal.ler_chave(cfg.caminho(cfg.virustotal_chave))
                if chave:
                    def consultar_vt(sha256, chave_vt, quando):
                        return virustotal.consultar(sha256, chave_vt, quando, fabrica_conexao=fabrica_vt)

                    resumo["hashes"] = virustotal.rodar_consultas(est, chave, agora, dormir=dormir_vt,
                                                                  consultar=consultar_vt)
                    enviador(cfg.stream_hash, "hash").enviar_pendentes(agora)
            except Exception as erro:  # noqa: BLE001 - só o nome da classe, nunca a chave
                resumo["erro"] = resumo["erro"] or type(erro).__name__
        est.limpar(agora - GUARDAR_ENVIADOS)
        resumo["pendentes"] = est.quantos_pendentes()
    return resumo


def _registrar(cfg: Config, inicio: datetime, resumo: dict) -> None:
    pasta = cfg.caminho(cfg.pasta_estado)
    pasta.mkdir(parents=True, exist_ok=True)
    linha = {"inicio": inicio.isoformat(), "fim": datetime.now(timezone.utc).isoformat(), **resumo}
    with (pasta / "execucoes.log").open("a", encoding="utf-8") as arquivo:
        arquivo.write(json.dumps(linha, ensure_ascii=False) + "\n")


def main(argv: list[str] | None = None, **injecoes) -> int:
    parser = argparse.ArgumentParser(description="Envia os eventos do honeypot ao Sentinel.")
    parser.add_argument("--config", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        cfg = carregar_config(args.config)
    except (OSError, ValueError) as erro:
        print(f"configuração inválida: {erro}", file=sys.stderr)
        return 1
    inicio = datetime.now(timezone.utc)
    try:
        resumo = executar(cfg, inicio, **injecoes)
    except Ocupado:
        _registrar(cfg, inicio, {"erro": "Ocupado"})
        return 2
    except Exception as erro:  # noqa: BLE001
        _registrar(cfg, inicio, {"erro": type(erro).__name__})
        return 1
    _registrar(cfg, inicio, resumo)
    return 1 if resumo["erro"] else 0


if __name__ == "__main__":
    sys.exit(main())
