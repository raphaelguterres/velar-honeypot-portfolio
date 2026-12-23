"""Modelo do painel: transforma eventos do Cowrie em sessoes, roteiros e contagens.

Tudo fica em memoria (nada vai para disco). Texto do atacante e guardado como
veio: quem escapa e a tela, que so usa textContent.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import threading
from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from painel import mitre

LIMITE_COMANDOS_SESSAO = 500
LIMITE_TAMANHO_COMANDO = 4096
CORTE_LISTA = 200
EXEMPLOS_POR_ROTEIRO = 3
TETO_BYTES_COMANDOS = 200 * 1024 * 1024
LIMITE_LOGINS_SESSAO = 50
LIMITE_ARQUIVOS_SESSAO = 100
LIMITE_CHAVES_HORA = 5000
MANTER_CHAVES_HORA = 2000
DURACAO_MAXIMA_S = 366 * 24 * 3600  # duracao acima disso so vem de log corrompido
LIMITE_SESSOES_DETALHE = 50
LIMITE_TERMINAL = 300  # linhas guardadas para a janela de terminal
CORTE_TERMINAL = 500
JANELAS = {"24h": timedelta(hours=24), "7d": timedelta(days=7), "14d": timedelta(days=14)}
HORAS_POR_BLOCO = {"24h": 1, "7d": 3, "14d": 6}  # largura de cada barra da linha do tempo
BRASILIA = timedelta(hours=-3)  # sem horario de verao desde 2019; alinha os blocos a meia-noite

_HEX = re.compile(r"[0-9a-fA-F]{8,}")
_NUM = re.compile(r"\d+")
_CONHECIDOS = {
    "cowrie.session.connect": "_connect",
    "cowrie.client.version": "_versao",
    "cowrie.login.success": "_login",
    "cowrie.login.failed": "_login",
    "cowrie.command.input": "_comando",
    "cowrie.session.file_download": "_download",
    "cowrie.session.file_upload": "_upload",
    "cowrie.session.closed": "_fechar",
}


def normalizar_comando(cmd: str) -> str:
    """Tira marcas e contas aleatorias para reconhecer o mesmo roteiro."""
    return _NUM.sub("<n>", _HEX.sub("<hex>", cmd))


def ler_lista_excluir(texto: str):
    """Le o excluir.txt: um IP ou rede por linha, '#' comeca comentario."""
    redes, invalidas = [], []
    for linha in texto.splitlines():
        item = linha.split("#", 1)[0].strip()
        if not item:
            continue
        try:
            redes.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            invalidas.append(item)
    return redes, invalidas


def ler_horario(valor) -> datetime | None:
    """Le o timestamp do Cowrie (ISO 8601) e devolve em UTC; None se ilegivel."""
    if not isinstance(valor, str):
        return None
    try:
        quando = datetime.fromisoformat(valor)
        if quando.tzinfo is None:
            quando = quando.replace(tzinfo=timezone.utc)
        return quando.astimezone(timezone.utc)
    except (ValueError, OverflowError):  # OverflowError: o fuso leva a data para fora do calendario
        return None


def _txt(quando: datetime) -> str:
    return quando.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _hora(quando: datetime) -> datetime:
    return quando.replace(minute=0, second=0, microsecond=0)


def _bloco(quando: datetime, horas: int) -> datetime:
    """Comeco do bloco de `horas` horas, contado da meia-noite de Brasilia."""
    local = _hora(quando + BRASILIA)
    return local.replace(hour=local.hour - local.hour % horas) - BRASILIA


def _texto(valor, limite: int = LIMITE_TAMANHO_COMANDO) -> str:
    return ("" if valor is None else str(valor))[:limite]


def _sha_curto(evento: dict) -> str:
    return _texto(evento.get("shasum"), 128)[:12] or "?"


def _linha_terminal(s, eid: str, evento: dict) -> tuple[str, str]:
    """Tipo e texto de um evento, no formato do cowrie/ao-vivo.sh."""
    if eid == "cowrie.session.connect":
        return "CONEXAO", ""
    if eid == "cowrie.client.version":
        return "CLIENTE", _texto(evento.get("version"), CORTE_LISTA)
    if eid in ("cowrie.login.failed", "cowrie.login.success"):
        tipo = "LOGIN OK" if eid == "cowrie.login.success" else "LOGIN FALHOU"
        return tipo, f"{_texto(evento.get('username'))} / {_texto(evento.get('password'))}"
    if eid == "cowrie.command.input":
        return "COMANDO", f"$ {_texto(evento.get('input'))}"
    if eid == "cowrie.session.file_download":
        if evento.get("url"):
            return "DOWNLOAD", f"{_texto(evento.get('url'))}  sha256 {_sha_curto(evento)}"
        destino = _texto(evento.get("destfile") or evento.get("outfile") or "")
        return "ARQUIVO", f"criou {destino}  sha256 {_sha_curto(evento)}"
    if eid == "cowrie.session.file_upload":
        return "UPLOAD", _texto(evento.get("filename") or evento.get("outfile") or "")
    duracao = "?" if s.duracao_s is None else f"{s.duracao_s:.1f}".removesuffix(".0")
    return "SAIU", f"({duracao}s)"


@dataclass
class Login:
    usuario: str
    senha: str
    ok: bool
    ts: str


@dataclass
class Arquivo:
    tipo: str  # "download" | "criado" | "upload"
    caminho: str
    sha256: str | None
    url: str | None


@dataclass
class Sessao:
    id: str
    ip: str
    inicio: datetime
    ultimo: datetime
    pais: str | None = None
    provedor: object = None
    interno: bool = False
    fim: datetime | None = None
    duracao_s: float | None = None
    cliente: str | None = None
    logins: list = field(default_factory=list)
    tentativas: int = 0
    aceitos: int = 0
    ultima_tentativa: Login | None = None
    ultimo_aceito: Login | None = None
    comandos: list | None = field(default_factory=list)
    n_comandos: int = 0
    completa: bool = True  # todos os comandos guardados (condicao para o roteiro)
    roteiro: str | None = None
    arquivos: list = field(default_factory=list)
    tecnicas: set = field(default_factory=set)  # codigos MITRE
    n_recon: int = 0


class Painel:
    def __init__(self, base, internos=(), *, teto_bytes: int = TETO_BYTES_COMANDOS,
                 limite_chaves_hora: int = LIMITE_CHAVES_HORA,
                 manter_chaves_hora: int = MANTER_CHAVES_HORA,
                 limite_terminal: int = LIMITE_TERMINAL) -> None:
        self._base = base
        self._internos = list(internos)
        self._teto = teto_bytes
        self._limite_chaves = limite_chaves_hora
        self._manter_chaves = manter_chaves_hora
        self._trava = threading.RLock()
        self._sessoes: dict[str, Sessao] = {}
        self._por_ip: dict[str, list[str]] = {}
        self._roteiros: dict[str, list[str]] = {}
        self._baldes: dict[datetime, dict[str, dict[str | None, Counter]]] = {}  # hora -> tipo -> pais
        self._bytes = 0
        self._terminal: deque[dict] = deque(maxlen=limite_terminal)
        self._seq_terminal = 0
        self._ultimo_terminal: datetime | None = None
        self.versao = 0
        self.teto_atingido = False

    # ---- entrada -------------------------------------------------------

    def definir_internos(self, redes) -> None:
        with self._trava:
            self._internos = list(redes)
            for s in self._sessoes.values():
                s.interno = self._eh_interno(s.ip)
            self.versao += 1

    def adicionar_linha(self, linha: str) -> bool:
        try:
            evento = json.loads(linha)
        except (ValueError, TypeError, RecursionError):  # RecursionError: JSON aninhado demais
            return False
        return isinstance(evento, dict) and self.adicionar(evento)

    def adicionar(self, evento: dict) -> bool:
        eid = evento.get("eventid")
        metodo = _CONHECIDOS.get(eid) if isinstance(eid, str) else None
        sid = evento.get("session")
        quando = ler_horario(evento.get("timestamp"))
        if metodo is None or not isinstance(sid, str) or not sid or quando is None:
            return False
        with self._trava:
            s = self._sessoes.get(sid)
            if s is None:
                ip = evento.get("src_ip")
                if not isinstance(ip, str) or not ip:
                    return False
                s = self._nova_sessao(sid, ip, quando)
            else:
                s.inicio = min(s.inicio, quando)
                s.ultimo = max(s.ultimo, quando)
            getattr(self, metodo)(s, evento, quando)
            self._no_terminal(s, eid, evento, quando)
            self.versao += 1
            return True

    # ---- terminal ao vivo ----------------------------------------------

    def _no_terminal(self, s: Sessao, eid: str, evento: dict, quando: datetime) -> None:
        """Guarda a linha como o cowrie/ao-vivo.sh mostraria; so o que nao e mais antigo."""
        if self._ultimo_terminal is not None and quando < self._ultimo_terminal:
            return  # carga de historico chegando depois do ao vivo
        self._ultimo_terminal = quando
        tipo, texto = _linha_terminal(s, eid, evento)
        if len(texto) > CORTE_TERMINAL:
            texto = texto[:CORTE_TERMINAL - 1] + "\u2026"
        self._seq_terminal += 1
        self._terminal.append({"seq": self._seq_terminal, "quando": _txt(quando), "tipo": tipo,
                               "ip": s.ip, "texto": texto, "sessao": s.id})

    def terminal(self, desde: int = 0) -> dict:
        with self._trava:
            linhas = []
            for linha in self._terminal:
                if linha["seq"] > desde:
                    s = self._sessoes.get(linha["sessao"])
                    linhas.append({c: v for c, v in linha.items() if c != "sessao"}
                                  | {"interno": bool(s and s.interno)})
            return {"linhas": linhas, "ultimo": self._seq_terminal}

    def _eh_interno(self, ip: str) -> bool:
        try:
            endereco = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(endereco in rede for rede in self._internos)

    def _nova_sessao(self, sid: str, ip: str, quando: datetime) -> Sessao:
        base = self._base
        s = Sessao(id=sid, ip=ip, inicio=quando, ultimo=quando,
                   pais=base.pais(ip) if base else None,
                   provedor=base.provedor(ip) if base else None,
                   interno=self._eh_interno(ip))
        self._sessoes[sid] = s
        self._por_ip.setdefault(ip, []).append(sid)
        return s

    def _contar(self, s: Sessao, quando: datetime, tipo: str, chave: str) -> None:
        if s.interno:
            return
        por_pais = self._baldes.setdefault(_hora(quando), {}).setdefault(tipo, {})
        contador = por_pais.setdefault(s.pais, Counter())
        contador[chave[:CORTE_LISTA]] += 1
        if len(contador) > self._limite_chaves:
            por_pais[s.pais] = Counter(dict(contador.most_common(self._manter_chaves)))

    def _connect(self, s: Sessao, evento: dict, quando: datetime) -> None:
        pass  # a sessao ja foi criada ou atualizada em adicionar()

    def _versao(self, s: Sessao, evento: dict, quando: datetime) -> None:
        s.cliente = _texto(evento.get("version"), CORTE_LISTA) or None

    def _login(self, s: Sessao, evento: dict, quando: datetime) -> None:
        ok = evento["eventid"] == "cowrie.login.success"
        login = Login(_texto(evento.get("username")), _texto(evento.get("password")), ok, _txt(quando))
        s.tentativas += 1
        s.tecnicas.add("T1078" if ok else "T1110")
        s.ultima_tentativa = login
        if ok:
            s.aceitos += 1
            s.ultimo_aceito = login
        if len(s.logins) < LIMITE_LOGINS_SESSAO:
            s.logins.append(login)
        self._contar(s, quando, "usuarios", login.usuario)
        self._contar(s, quando, "senhas", login.senha)

    def _comando(self, s: Sessao, evento: dict, quando: datetime) -> None:
        cmd = _texto(evento.get("input"))
        s.n_comandos += 1
        s.tecnicas |= mitre.do_comando(cmd)
        s.n_recon += mitre.contar_recon(cmd)
        if s.n_recon >= mitre.MINIMO_RECON:
            s.tecnicas.add("T1082")
        self._contar(s, quando, "comandos", normalizar_comando(cmd))
        if s.comandos is None or len(s.comandos) >= LIMITE_COMANDOS_SESSAO:
            s.completa = False
            return
        if self._bytes + len(cmd) > self._teto:
            self.teto_atingido = True
            s.completa = False
            return
        s.comandos.append(cmd)
        self._bytes += len(cmd)

    def _arquivo(self, s: Sessao, arquivo: Arquivo) -> None:
        s.tecnicas |= mitre.do_arquivo(arquivo.caminho, arquivo.tipo != "criado")
        if len(s.arquivos) < LIMITE_ARQUIVOS_SESSAO:
            s.arquivos.append(arquivo)

    def _download(self, s: Sessao, evento: dict, quando: datetime) -> None:
        url = evento.get("url")
        url = _texto(url) if url else None
        caminho = _texto(evento.get("destfile") or evento.get("outfile") or url or "")
        self._arquivo(s, Arquivo("download" if url else "criado", caminho,
                                 _texto(evento.get("shasum"), 128) or None, url))

    def _upload(self, s: Sessao, evento: dict, quando: datetime) -> None:
        caminho = _texto(evento.get("filename") or evento.get("outfile") or "")
        self._arquivo(s, Arquivo("upload", caminho, _texto(evento.get("shasum"), 128) or None, None))

    def _fechar(self, s: Sessao, evento: dict, quando: datetime) -> None:
        s.fim = quando
        s.duracao_s = None
        for campo, divisor in (("duration_ms", 1000), ("duration", 1)):
            valor = evento.get(campo)
            # a faixa recusa NaN, infinito e inteiros enormes antes de qualquer conta
            if (isinstance(valor, (int, float)) and not isinstance(valor, bool)
                    and 0 <= valor <= DURACAO_MAXIMA_S * divisor):
                s.duracao_s = round(valor / divisor, 1)
                break
        self._registrar_roteiro(s)

    def _registrar_roteiro(self, s: Sessao) -> None:
        if (s.roteiro is not None or s.n_comandos == 0 or not s.completa
                or s.comandos is None or len(s.comandos) != s.n_comandos):
            return
        texto = "\n".join(normalizar_comando(c) for c in s.comandos)
        s.roteiro = hashlib.sha256(texto.encode("utf-8")).hexdigest()[:12]
        sessoes = self._roteiros.setdefault(s.roteiro, [])
        sessoes.append(s.id)
        if len(sessoes) > EXEMPLOS_POR_ROTEIRO:
            self._bytes -= sum(map(len, s.comandos))
            s.comandos = None

    # ---- consultas -----------------------------------------------------

    def _na_janela(self, janela: str, agora: datetime) -> list[Sessao]:
        limite = agora - JANELAS[janela]
        return [s for s in self._sessoes.values() if s.ultimo >= limite]

    @staticmethod
    def _ips_por(sessoes, chave) -> dict:
        grupos: dict = {}
        for s in sessoes:
            k = chave(s)
            if k is not None:
                grupos.setdefault(k, set()).add(s.ip)
        return {k: len(v) for k, v in grupos.items()}

    def _na_janela_do_pais(self, janela: str, agora: datetime, pais: str | None) -> list[Sessao]:
        sessoes = self._na_janela(janela, agora)
        return [s for s in sessoes if s.pais == pais] if pais else sessoes

    def resumo(self, janela: str, agora: datetime, pais: str | None = None) -> dict:
        with self._trava:
            sessoes = self._na_janela_do_pais(janela, agora, pais)
            externas = [s for s in sessoes if not s.interno]
            return {
                "ips": len({s.ip for s in externas}),
                "sessoes": len(externas),
                "logins_ok": sum(s.aceitos for s in externas),
                "arquivos": sum(len(s.arquivos) for s in externas),
                "internos_excluidos": len({s.ip for s in sessoes if s.interno}),
            }

    def linha_do_tempo(self, janela: str, agora: datetime, pais: str | None = None) -> dict:
        """Sessoes por bloco de horas, pelo inicio de cada uma; a soma e a do resumo."""
        horas = HORAS_POR_BLOCO[janela]
        passo = timedelta(hours=horas)
        primeiro, ultimo = _bloco(agora - JANELAS[janela], horas), _bloco(agora, horas)
        blocos = {}
        inicio = primeiro
        while inicio <= ultimo:
            blocos[inicio] = {"sessoes": 0, "logins_ok": 0, "ips": set()}
            inicio += passo
        with self._trava:
            for s in self._na_janela_do_pais(janela, agora, pais):
                if s.interno:
                    continue
                # comecou antes da janela, ou relogio adiantado: conta na barra da ponta
                bloco = blocos[min(max(_bloco(s.inicio, horas), primeiro), ultimo)]
                bloco["sessoes"] += 1
                bloco["logins_ok"] += s.aceitos
                bloco["ips"].add(s.ip)
        return {"horas": horas, "itens": [
            {"inicio": _txt(quando), "sessoes": b["sessoes"], "logins_ok": b["logins_ok"], "ips": len(b["ips"])}
            for quando, b in blocos.items()]}

    def tecnicas(self, janela: str, agora: datetime, pais: str | None = None) -> list[dict]:
        """Em quantas sessoes cada tecnica MITRE apareceu."""
        with self._trava:
            contagem = Counter(cod for s in self._na_janela_do_pais(janela, agora, pais)
                               if not s.interno for cod in s.tecnicas)
        itens = [{**t, "sessoes": contagem[t["id"]]} for t in mitre.listar(contagem)]
        return sorted(itens, key=lambda t: -t["sessoes"])

    def mapa(self, janela: str, agora: datetime) -> dict[str, int]:
        with self._trava:
            externas = [s for s in self._na_janela(janela, agora) if not s.interno]
            return self._ips_por(externas, lambda s: s.pais)

    def rankings(self, janela: str, agora: datetime, top: int = 10,
                 pais: str | None = None) -> dict[str, list[list]]:
        with self._trava:
            externas = [s for s in self._na_janela_do_pais(janela, agora, pais) if not s.interno]
            paises = self._ips_por(externas, lambda s: s.pais)
            provedores = self._ips_por(externas, lambda s: s.provedor.rotulo() if s.provedor else None)
            desde = _hora(agora - JANELAS[janela])
            somas = {tipo: Counter() for tipo in ("usuarios", "senhas", "comandos")}
            for hora, balde in self._baldes.items():
                if hora >= desde:
                    for tipo, por_pais in balde.items():
                        for de_onde, contador in por_pais.items():
                            if not pais or de_onde == pais:
                                somas[tipo].update(contador)

            def ordenar(contagens: dict) -> list[list]:
                return [[k, n] for k, n in sorted(contagens.items(), key=lambda kv: (-kv[1], kv[0]))[:top]]

            return {
                "paises": ordenar(paises),
                "provedores": ordenar(provedores),
                **{tipo: [[k, n] for k, n in c.most_common(top)] for tipo, c in somas.items()},
            }

    def _linha(self, s: Sessao) -> dict:
        login = s.ultimo_aceito or s.ultima_tentativa
        return {
            "id": s.id,
            "ip": s.ip,
            "inicio": _txt(s.inicio),
            "fim": _txt(s.fim) if s.fim else None,
            "duracao_s": s.duracao_s,
            "cliente": s.cliente,
            "pais": s.pais,
            "provedor": s.provedor.rotulo() if s.provedor else None,
            "interno": s.interno,
            "login": {"usuario": login.usuario, "senha": login.senha, "ok": login.ok} if login else None,
            "tentativas": s.tentativas,
            "n_comandos": s.n_comandos,
            "roteiro": s.roteiro,
            "roteiro_sessoes": len(self._roteiros.get(s.roteiro, ())) if s.roteiro else 0,
            "arquivos": [{"tipo": a.tipo, "caminho": a.caminho, "sha256": a.sha256, "url": a.url}
                         for a in s.arquivos],
            "tecnicas": mitre.listar(s.tecnicas),
        }

    def sessoes(self, janela: str, agora: datetime, pais: str | None = None,
                pagina: int = 1, por_pagina: int = 50) -> dict:
        with self._trava:
            sessoes = self._na_janela(janela, agora)
            if pais:
                sessoes = [s for s in sessoes if s.pais == pais]
            sessoes.sort(key=lambda s: (s.inicio, s.id), reverse=True)
            inicio = (pagina - 1) * por_pagina
            return {
                "total": len(sessoes),
                "pagina": pagina,
                "por_pagina": por_pagina,
                "itens": [self._linha(s) for s in sessoes[inicio:inicio + por_pagina]],
            }

    def _exemplo(self, roteiro: str) -> list[str]:
        """Comandos guardados de uma sessao exemplo do roteiro."""
        for sid in self._roteiros.get(roteiro, ()):
            exemplo = self._sessoes.get(sid)
            if exemplo is not None and exemplo.comandos is not None:
                return list(exemplo.comandos)
        return []

    def detalhe_ip(self, ip: str) -> dict | None:
        """As LIMITE_SESSOES_DETALHE sessoes mais novas do IP; o exemplo de cada roteiro vem uma vez."""
        with self._trava:
            ids = self._por_ip.get(ip)
            if not ids:
                return None
            sessoes = sorted((self._sessoes[i] for i in ids), key=lambda s: (s.inicio, s.id), reverse=True)
            itens, roteiros = [], {}
            for s in sessoes[:LIMITE_SESSOES_DETALHE]:
                item = self._linha(s)
                item["logins"] = [{"usuario": x.usuario, "senha": x.senha, "ok": x.ok, "ts": x.ts}
                                  for x in s.logins]
                if s.comandos is not None:
                    item["comandos"], item["comandos_de_exemplo"] = list(s.comandos), False
                else:  # repetiu um roteiro: os comandos dele vem em "roteiros"
                    if s.roteiro not in roteiros:
                        roteiros[s.roteiro] = self._exemplo(s.roteiro)
                    item["comandos"], item["comandos_de_exemplo"] = None, True
                itens.append(item)
            mais_nova = sessoes[0]
            return {
                "ip": ip,
                "pais": mais_nova.pais,
                "provedor": mais_nova.provedor.rotulo() if mais_nova.provedor else None,
                "interno": mais_nova.interno,
                "primeiro": _txt(min(s.inicio for s in sessoes)),
                "ultimo": _txt(max(s.ultimo for s in sessoes)),
                "total_sessoes": len(sessoes),
                "sessoes": itens,
                "roteiros": roteiros,
            }
