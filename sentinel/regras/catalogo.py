"""Catálogo das regras do Sentinel: o que cada regra detecta, como vira alerta e as fixtures.

As consultas ficam nos arquivos .kql desta pasta. Nenhuma regra mapeia entidade
IP nem Host, e nenhum detalhe leva o IP completo (decisão de 17/12): o IP fica só
na tabela do workspace.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path

PASTA = Path(__file__).resolve().parent
HASH_OUTLAW = "a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2"
GUID_AUTOMACAO = "4f2d8b6a-1c9e-4a7d-8b3f-5e7a9c1d3b28"
AGORA_FIXTURE = "2026-12-18T12:00:00Z"


@dataclass(frozen=True)
class Entidade:
    tipo: str  # "FileHash" ou "URL"
    campos: dict[str, str]  # identificador da entidade -> coluna da consulta


@dataclass(frozen=True)
class Fixture:
    eventos: tuple[dict, ...]
    esperado: int  # linhas esperadas no resultado
    nome: str = ""
    agora: str = ""  # hora da execução simulada; vazio = AGORA_FIXTURE


@dataclass(frozen=True)
class Regra:
    codigo: str
    guid: str
    nome: str
    descricao: str
    arquivo: str
    tecnicas: tuple[str, ...]
    taticas: tuple[str, ...]
    severidade: str
    cria_incidente: bool
    frequencia: str
    periodo: str
    supressao: str | None
    entidades: tuple[Entidade, ...]
    detalhes: dict[str, str]
    fixtures: tuple[Fixture, ...] = field(default=())
    descricao_dinamica: bool = False


HASH = Entidade("FileHash", {"Algorithm": "Algoritmo", "Value": "FileSha256"})
URL = Entidade("URL", {"Url": "UrlEntity"})
CONTEXTO = ("Redes", "IPsDistintos", "Sessoes", "PrimeiroEvento", "UltimoEvento", "Hassh", "VersaoCliente",
            "Usuarios", "ComandosRecon", "TentativasLogin", "ComandosAposLogin")


def _detalhes(*extras: str) -> dict[str, str]:
    return {nome: nome for nome in (*extras, *CONTEXTO)}


def _ev(tipo: str, chegada: str, ip: str, sessao: str, **campos) -> dict:
    """Evento de fixture. `chegada` é o TimeGenerated; o EventTime vem 1 minuto antes."""
    rede = ".".join(ip.split(".")[:3]) + ".0/24"
    hora, minuto = (int(p) for p in chegada.split(":"))
    evento = {"TimeGenerated": f"2026-12-18T{chegada}:00Z",
              "EventTime": f"2026-12-18T{hora:02d}:{minuto - 1 if minuto else 0:02d}:30Z",
              "EventType": f"cowrie.{tipo}", "Sensor": "velar-hp01", "SessionId": sessao,
              "SrcIp": ip, "SrcNet": rede, "SrcPort": 40000, **campos}
    evento["EventId"] = "h1_" + hashlib.sha256(repr(sorted(evento.items())).encode()).hexdigest()
    return evento


def _sessao(chegada: str, ip: str, sessao: str, *extras: dict) -> tuple[dict, ...]:
    return (_ev("session.connect", chegada, ip, sessao),
            _ev("client.kex", chegada, ip, sessao, Hassh="0" * 32),
            _ev("login.success", chegada, ip, sessao, Username="root"),
            *extras)


def _chave_outlaw(chegada: str, ip: str, sessao: str, usuario: str) -> dict:
    return _ev("session.file_download", chegada, ip, sessao, FileSha256=HASH_OUTLAW,
               DestFile=f"/home/{usuario}/.ssh/authorized_keys")


def _no_dia(dia: str, eventos: tuple[dict, ...]) -> tuple[dict, ...]:
    """Os mesmos eventos em outro dia (TimeGenerated e EventTime), com EventId novo."""
    novos = []
    for evento in eventos:
        e = {k: v for k, v in evento.items() if k != "EventId"}
        e["TimeGenerated"] = dia + e["TimeGenerated"][10:]
        e["EventTime"] = dia + e["EventTime"][10:]
        e["EventId"] = "h1_" + hashlib.sha256(repr(sorted(e.items())).encode()).hexdigest()
        novos.append(e)
    return tuple(novos)


def _chegando(quando: str, eventos: tuple[dict, ...]) -> tuple[dict, ...]:
    """Os mesmos eventos chegando ao Sentinel em `quando`: muda só o TimeGenerated (o EventTime fica)."""
    return tuple({**e, "TimeGenerated": quando} for e in eventos)


# Virada do dia: a execução das 01:05 olha (23:55, 00:55]. A chave já apareceu
# ontem e chega hoje às 00:30: é a primeira do dia e tem que alertar uma vez.
_MEIA_NOITE = "2026-12-18T01:05:00Z"
_R1_MEIA_NOITE = Fixture(
    nome="chave vista ontem e de novo depois da meia-noite",
    esperado=1,
    agora=_MEIA_NOITE,
    eventos=(
        *_no_dia("2026-12-17", _sessao("10:00", "192.0.2.11", "m1", _chave_outlaw("10:00", "192.0.2.11", "m1", "root"))),
        *_sessao("00:30", "198.51.100.12", "m2", _chave_outlaw("00:30", "198.51.100.12", "m2", "root")),
    ),
)
_R1_HORA_SEGUINTE = Fixture(
    nome="a mesma chave na hora seguinte não repete o alerta",
    esperado=0,
    agora="2026-12-18T02:05:00Z",
    eventos=_R1_MEIA_NOITE.eventos,
)

_R1_FIXTURE = Fixture(
    nome="chave da Outlaw gravada por 2 IPs, com chattr",
    esperado=1,
    eventos=(
        *_sessao("11:20", "192.0.2.10", "s1",
                 _ev("command.input", "11:20", "192.0.2.10", "s1", Command="chattr -ia .ssh; lockr -ia .ssh"),
                 _ev("command.input", "11:20", "192.0.2.10", "s1", Command="uname -a"),
                 _chave_outlaw("11:20", "192.0.2.10", "s1", "superset")),
        *_sessao("11:40", "198.51.100.20", "s2", _chave_outlaw("11:40", "198.51.100.20", "s2", "dockeradmin")),
    ),
)

_ARQUIVO_CAMPANHA = "b" * 64
_R2_TRES = Fixture(
    nome="mesmo arquivo gravado por 3 IPs, o terceiro na última hora",
    esperado=1,
    eventos=(
        *_sessao("09:00", "192.0.2.30", "c1", _ev("session.file_download", "09:00", "192.0.2.30", "c1",
                                                    FileSha256=_ARQUIVO_CAMPANHA, DestFile="/tmp/x")),
        *_sessao("10:00", "198.51.100.31", "c2", _ev("session.file_download", "10:00", "198.51.100.31", "c2",
                                                       FileSha256=_ARQUIVO_CAMPANHA, DestFile="/tmp/x")),
        *_sessao("11:30", "203.0.113.32", "c3", _ev("session.file_download", "11:30", "203.0.113.32", "c3",
                                                      FileSha256=_ARQUIVO_CAMPANHA, DestFile="/tmp/x")),
    ),
)
_R2_MEIA_NOITE = Fixture(
    nome="3 IPs ontem e o terceiro de hoje depois da meia-noite",
    esperado=1,
    agora=_MEIA_NOITE,
    eventos=(
        *_no_dia("2026-12-17", _R2_TRES.eventos),
        *(e for i, (hora, ip) in enumerate((("00:10", "192.0.2.33"), ("00:20", "198.51.100.34"),
                                            ("00:30", "203.0.113.35")))
          for e in _sessao(hora, ip, f"d{i}", _ev("session.file_download", hora, ip, f"d{i}",
                                                 FileSha256=_ARQUIVO_CAMPANHA, DestFile="/tmp/x"))),
    ),
)
_R2_DOIS = Fixture(
    nome="mesmo arquivo em só 2 IPs",
    esperado=0,
    eventos=_R2_TRES.eventos[:-4],
)

_R3_MEIA_NOITE = Fixture(
    nome="arquivo visto ontem e de novo depois da meia-noite",
    esperado=1,
    agora=_MEIA_NOITE,
    eventos=(
        *_no_dia("2026-12-17", _sessao("10:00", "192.0.2.42", "u1", _ev("session.file_upload", "10:00", "192.0.2.42",
                                                                        "u1", FileSha256="e" * 64, DestFile="/tmp/b"))),
        *_sessao("00:30", "198.51.100.43", "u2", _ev("session.file_upload", "00:30", "198.51.100.43", "u2",
                                                     FileSha256="e" * 64, DestFile="/tmp/b")),
    ),
)

_R3_FIXTURE = Fixture(
    nome="upload por SFTP e download com URL de host IP",
    esperado=2,
    eventos=(
        *_sessao("11:15", "192.0.2.40", "t1", _ev("session.file_upload", "11:15", "192.0.2.40", "t1",
                                                    FileSha256="c" * 64, DestFile="/tmp/bot", FileName="bot")),
        *_sessao("11:25", "198.51.100.41", "t2", _ev("session.file_download", "11:25", "198.51.100.41", "t2",
                                                       FileSha256="d" * 64, DestFile="/tmp/x86",
                                                       Url="http://203.0.113.50/bins/x86",
                                                       UrlMasked="hxxp://[203.0.113.0/24]/bins/x86")),
    ),
)

# Chegada atrasada (caso de 18/12): a carga inicial trouxe o dia 17 às 01:54 UTC de 18/12, contou como "a primeira
# do dia 18" e escondeu as sessões daquele dia. O alerta é por dia do evento (EventTime), não por dia de chegada.
_CARGA = "2026-12-18T01:54:00Z"
_TARDE = "2026-12-18T11:20:00Z"  # dentro da janela da execução simulada das 12:00


def _gravou_chave(chegada: str, ip: str, sessao: str, dia: str = "2026-12-18") -> tuple[dict, ...]:
    return _no_dia(dia, _sessao(chegada, ip, sessao, _chave_outlaw(chegada, ip, sessao, "root")))


def _gravou_arquivo(chegada: str, ip: str, sessao: str, dia: str = "2026-12-18") -> tuple[dict, ...]:
    return _no_dia(dia, _sessao(chegada, ip, sessao, _ev("session.file_download", chegada, ip, sessao,
                                                        FileSha256=_ARQUIVO_CAMPANHA, DestFile="/tmp/x")))


def _enviou_arquivo(chegada: str, ip: str, sessao: str, dia: str = "2026-12-18") -> tuple[dict, ...]:
    return _no_dia(dia, _sessao(chegada, ip, sessao, _ev("session.file_upload", chegada, ip, sessao,
                                                        FileSha256="e" * 64, DestFile="/tmp/b")))


_R1_ATRASADO = Fixture(
    nome="carga atrasada de ontem não esconde a chave de hoje",
    esperado=1,
    eventos=(
        *_chegando(_CARGA, _gravou_chave("10:00", "192.0.2.13", "a1", "2026-12-17")),
        *_gravou_chave("11:20", "198.51.100.14", "a2"),
    ),
)
_R1_DOIS_DIAS = Fixture(
    nome="dois dias atrasados chegam juntos: um alerta por dia",
    esperado=2,
    eventos=(
        *_chegando(_TARDE, _gravou_chave("10:00", "192.0.2.15", "a3", "2026-12-15")),
        *_chegando(_TARDE, _gravou_chave("10:00", "198.51.100.16", "a4", "2026-12-16")),
    ),
)
_R1_RESTO = Fixture(
    nome="resto de um dia já alertado chega 4 dias depois e não repete",
    esperado=0,
    eventos=(
        *_gravou_chave("10:00", "192.0.2.17", "a5", "2026-12-14"),
        *_chegando(_TARDE, _gravou_chave("10:30", "198.51.100.18", "a6", "2026-12-14")),
    ),
)

_R2_ATRASADO = Fixture(
    nome="carga atrasada de ontem com 3 IPs não esconde os 3 de hoje",
    esperado=1,
    eventos=(
        *_chegando(_CARGA, _no_dia("2026-12-17", _R2_TRES.eventos)),
        *_gravou_arquivo("11:00", "192.0.2.36", "e1"),
        *_gravou_arquivo("11:10", "198.51.100.37", "e2"),
        *_gravou_arquivo("11:20", "203.0.113.38", "e3"),
    ),
)
_R2_RESTO = Fixture(
    nome="mais 3 IPs de um dia já alertado chegam 4 dias depois e não repetem",
    esperado=0,
    eventos=(
        *_no_dia("2026-12-14", _R2_TRES.eventos),
        *_chegando(_TARDE, (*_gravou_arquivo("12:00", "192.0.2.36", "e4", "2026-12-14"),
                            *_gravou_arquivo("12:10", "198.51.100.37", "e5", "2026-12-14"),
                            *_gravou_arquivo("12:20", "203.0.113.38", "e6", "2026-12-14"))),
    ),
)

_R3_ATRASADO = Fixture(
    nome="carga atrasada de ontem não esconde o mesmo arquivo de hoje",
    esperado=1,
    eventos=(
        *_chegando(_CARGA, _enviou_arquivo("10:00", "192.0.2.44", "u3", "2026-12-17")),
        *_enviou_arquivo("11:20", "198.51.100.45", "u4"),
    ),
)
_R3_RESTO = Fixture(
    nome="resto de um dia já alertado chega 4 dias depois e não repete",
    esperado=0,
    eventos=(
        *_enviou_arquivo("10:00", "192.0.2.46", "u5", "2026-12-14"),
        *_chegando(_TARDE, _enviou_arquivo("10:30", "198.51.100.47", "u6", "2026-12-14")),
    ),
)

_RECON =("uname -a", "cat /proc/cpuinfo | grep name | wc -l", "lscpu | grep Model", "free -m")
_R4_TRES = Fixture(
    nome="3 comandos de reconhecimento numa sessão",
    esperado=1,
    eventos=_sessao("11:20", "192.0.2.60", "r1",
                    *(_ev("command.input", "11:20", "192.0.2.60", "r1", Command=c,
                          EventTime=f"2026-12-18T11:19:{10 + i:02d}Z") for i, c in enumerate(_RECON[:3]))),
)
# Caso Outlaw (17/12): a sonda vem num comando só, com marcadores entre as respostas
_SONDA = "\n".join(f"echo __SSHB_{i}__\n{c}\nec=$?\necho\necho __SSHE_{i}_${{ec}}__" for i, c in enumerate(
    ("cat /proc/loadavg", "uptime", "uname -a", "uname -r", "cat /proc/version", "cat /etc/os-release",
     "cat /proc/cpuinfo")))
_R4_SONDA = Fixture(
    nome="sonda de reconhecimento num comando só",
    esperado=1,
    eventos=_sessao("11:30", "198.51.100.61", "r2", _ev("command.input", "11:30", "198.51.100.61", "r2", Command=_SONDA)),
)
_R4_DOIS = Fixture(
    nome="só 2 comandos de reconhecimento",
    esperado=0,
    eventos=_R4_TRES.eventos[:-1],
)

_R5_RAJADA = Fixture(
    nome="10 tentativas de login do mesmo IP em 90 segundos",
    esperado=1,
    eventos=tuple(
        _ev("login.failed" if i < 9 else "login.success", "11:20", "198.51.100.70", f"b{i}",
            Username="root", EventTime=f"2026-12-18T11:18:{i * 10:02d}Z" if i < 6 else f"2026-12-18T11:19:{(i - 6) * 10:02d}Z")
        for i in range(10)),
)

_R6_FIXTURE = Fixture(
    nome="login aceito seguido de comando",
    esperado=1,
    eventos=_sessao("11:25", "203.0.113.80", "l1", _ev("command.input", "11:25", "203.0.113.80", "l1", Command="id")),
)


def _pulso(chegada: str, pendentes: int) -> dict:
    evento = {"TimeGenerated": f"2026-12-18T{chegada}:00Z", "EventTime": f"2026-12-18T{chegada}:00Z",
              "EventType": "velar.sender.heartbeat", "Sensor": "velar-hp01", "SenderSent": 0,
              "SenderBacklog": pendentes}
    evento["EventId"] = "h1_" + hashlib.sha256(repr(sorted(evento.items())).encode()).hexdigest()
    return evento


_COWRIE_ANTIGO = _sessao("10:30", "192.0.2.90", "v1")
_R7_SILENCIO = Fixture(
    nome="enviador vivo, nada pendente e nenhum evento do Cowrie na última hora",
    esperado=1,
    eventos=(*_COWRIE_ANTIGO, _pulso("11:15", 0), _pulso("11:30", 0), _pulso("11:45", 0)),
)
_R7_DESCONHECIDO = Fixture(
    nome="última pulsação com leitura que falhou (SenderBacklog -1)",
    esperado=0,
    eventos=(*_COWRIE_ANTIGO, _pulso("11:15", 0), _pulso("11:30", 0), _pulso("11:45", -1)),
)

REGRAS: tuple[Regra, ...] = (
    Regra(
        codigo="R1", guid="3f6c2a1e-8b4d-4c7a-9e21-5d0b7a9c4e11",
        nome="Persistência por chave SSH",
        descricao="Chave SSH gravada em authorized_keys (T1098.004), e T1222.002 quando a sessão usa chattr. "
                  "Um alerta por chave por dia UTC do evento. Sem IP completo: só as redes /24.",
        arquivo="R1-chave-ssh.kql", tecnicas=("T1098.004", "T1222.002"), taticas=("Persistence", "DefenseEvasion"),
        severidade="Medium", cria_incidente=True, frequencia="PT1H", periodo="P14D", supressao=None,
        entidades=(HASH,), detalhes=_detalhes("Chave", "Origem"),
        fixtures=(_R1_FIXTURE, _R1_MEIA_NOITE, _R1_HORA_SEGUINTE, _R1_ATRASADO, _R1_DOIS_DIAS, _R1_RESTO),
        descricao_dinamica=True,
    ),
    Regra(
        codigo="R2", guid="7a1d9e42-3c5b-4f8e-a6d0-2b9c1e7f5a32",
        nome="Campanha em vários IPs",
        descricao="O mesmo arquivo gravado por 3 ou mais IPs, ou o mesmo HASSH com a mesma sequência de comandos "
                  "em 3 ou mais IPs, no dia UTC do evento. Contas aceitas (T1078) e comandos no shell (T1059.004). "
                  "Um alerta por campanha por dia. Sem IP completo: só as redes /24.",
        arquivo="R2-campanha.kql", tecnicas=("T1078", "T1059.004"), taticas=("InitialAccess", "Execution"),
        severidade="Medium", cria_incidente=True, frequencia="PT1H", periodo="P14D", supressao=None,
        entidades=(HASH,), detalhes=_detalhes("Chave", "Tipo"),
        fixtures=(_R2_TRES, _R2_DOIS, _R2_MEIA_NOITE, _R2_ATRASADO, _R2_RESTO),
    ),
    Regra(
        codigo="R3", guid="c2e8b5a7-1f4d-4a9c-8e3b-6d7f0a2c9b53",
        nome="Transferência de arquivo",
        descricao="Upload por SCP/SFTP ou download com URL (T1105). Um alerta por arquivo por dia UTC do evento. "
                  "URL com host IP aparece só mascarada; a entidade URL leva só nome de host.",
        arquivo="R3-transferencia.kql", tecnicas=("T1105",), taticas=("CommandAndControl",),
        severidade="Low", cria_incidente=True, frequencia="PT1H", periodo="P14D", supressao=None,
        entidades=(HASH, URL), detalhes=_detalhes("Chave", "Tipos", "UrlMasked"),
        fixtures=(_R3_FIXTURE, _R3_MEIA_NOITE, _R3_ATRASADO, _R3_RESTO),
    ),
    Regra(
        codigo="R4", guid="5b9f3d1c-7e2a-4b6d-9c8f-1a3e5d7b9c74",
        nome="Reconhecimento do sistema",
        descricao="3 ou mais comandos de reconhecimento numa sessão (uname, /proc/cpuinfo, /proc/version, lscpu, "
                  "nproc, free, /etc/os-release) (T1082). Só alerta, sem incidente: um resultado por rede /24 "
                  "por hora.",
        arquivo="R4-reconhecimento.kql", tecnicas=("T1082",), taticas=("Discovery",),
        severidade="Informational", cria_incidente=False, frequencia="PT1H", periodo="PT2H", supressao=None,
        entidades=(), detalhes={"Rede": "SrcNet", "IPsDistintos": "IPsDistintos", "Sessoes": "Sessoes",
                                "ComandosRecon": "ComandosRecon", "PrimeiroEvento": "PrimeiroEvento",
                                "UltimoEvento": "UltimoEvento"},
        fixtures=(_R4_TRES, _R4_DOIS, _R4_SONDA),
    ),
    Regra(
        codigo="R5", guid="9d4a7c2e-6b1f-4e3a-8d5c-7f9b1a3c5e95",
        nome="Tentativa de senhas",
        descricao="10 ou mais logins (aceitos ou não) do mesmo IP em 2 minutos (T1110.001), como a regra Wazuh "
                  "100510. Só alerta, sem incidente: um resultado por rede /24 por hora.",
        arquivo="R5-senhas.kql", tecnicas=("T1110.001",), taticas=("CredentialAccess",),
        severidade="Low", cria_incidente=False, frequencia="PT1H", periodo="PT2H", supressao=None,
        entidades=(), detalhes={"Rede": "SrcNet", "IPsDistintos": "IPsDistintos",
                                "TentativasLogin": "TentativasLogin", "LoginsAceitos": "LoginsAceitos",
                                "Usuarios": "Usuarios", "PrimeiroEvento": "PrimeiroEvento",
                                "UltimoEvento": "UltimoEvento"},
        fixtures=(_R5_RAJADA,),
    ),
    Regra(
        codigo="R6", guid="1e7c5a3d-9f2b-4d8e-a1c6-3b5d7f9a1c06",
        nome="Login aceito seguido de comando",
        descricao="Sessão com login aceito e pelo menos um comando: conta válida (T1078) e shell (T1059.004). "
                  "Só alerta, sem incidente: um resultado por rede /24 por hora.",
        arquivo="R6-login-e-comando.kql", tecnicas=("T1078", "T1059.004"), taticas=("InitialAccess", "Execution"),
        severidade="Low", cria_incidente=False, frequencia="PT1H", periodo="PT2H", supressao=None,
        entidades=(), detalhes={"Rede": "SrcNet", "IPsDistintos": "IPsDistintos", "Sessoes": "Sessoes",
                                "ComandosAposLogin": "ComandosAposLogin", "Usuarios": "Usuarios",
                                "PrimeiroEvento": "PrimeiroEvento", "UltimoEvento": "UltimoEvento"},
        fixtures=(_R6_FIXTURE,),
    ),
    Regra(
        codigo="R7", guid="8c3e1a5f-2d7b-4f9c-b6e4-9a1c3e5d7f17",
        nome="Sensor silencioso",
        descricao="Operacional: o enviador está vivo e sem pendências, mas nenhum evento do Cowrie chegou na "
                  "última hora. Conferir o contêiner do Cowrie e o log no honeypot. Suprimida por 6 horas.",
        arquivo="R7-sensor-silencioso.kql", tecnicas=(), taticas=(),
        severidade="Medium", cria_incidente=True, frequencia="PT30M", periodo="PT1H", supressao="PT6H",
        entidades=(), detalhes={"UltimaPulsacao": "UltimaPulsacao", "Pulsacoes": "Pulsacoes",
                                "SenderBacklog": "SenderBacklog", "EventosCowrie": "EventosCowrie"},
        fixtures=(_R7_SILENCIO, _R7_DESCONHECIDO),
    ),
)
