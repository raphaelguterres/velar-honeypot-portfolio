#!/usr/bin/env python3
"""Painel local do honeypot: servidor so em 127.0.0.1, so GET, com token por execucao.

Uso: python painel\\servidor.py   (detalhes em painel/README.md)

Defesas: o Host tem de ser 127.0.0.1:<porta> (contra DNS rebinding), o token da
execucao vira um cookie HttpOnly e SameSite=Strict, a porta e exclusiva, e toda
resposta leva CSP sem scripts inline.
"""

from __future__ import annotations

import argparse
import hmac
import ipaddress
import json
import re
import secrets
import socket
import sys
import threading
import webbrowser
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

if not __package__:  # rodando como script: python painel\servidor.py
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from painel import geoip, modelo  # noqa: E402
from painel.coleta import Coletor  # noqa: E402

PASTA_WEB = Path(__file__).resolve().parent / "web"
PASTA_BASES = Path(__file__).resolve().parent / "bases"
SSH_WINDOWS = Path(r"C:\Windows\System32\OpenSSH\ssh.exe")
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
CABECALHOS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "X-Frame-Options": "DENY",
}
ESTATICOS = {
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/estilo.css": ("estilo.css", "text/css; charset=utf-8"),
}
IDADE_MAXIMA_BASE = 45
INTERVALO_SSE = 0.5
PING_SSE = 15.0
_PAIS = re.compile(r"[A-Z]{2}")


def _iso(quando: datetime) -> str:
    return quando.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


class _Servidor(ThreadingHTTPServer):
    allow_reuse_address = False  # no Windows, SO_REUSEADDR deixaria outro programa tomar a porta
    daemon_threads = True  # conexoes SSE nao seguram o encerramento

    def server_bind(self) -> None:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def shutdown(self) -> None:
        self.encerrando.set()
        super().shutdown()


class _ParametroInvalido(Exception):
    pass


class _Pedido(BaseHTTPRequestHandler):
    server_version = "painel"

    def version_string(self) -> str:
        return self.server_version

    def log_message(self, formato, *args) -> None:
        pass  # mudo: a janela do painel nao mostra IPs nem caminhos

    def __getattr__(self, nome: str):
        if nome.startswith("do_"):  # qualquer metodo alem de GET
            return self._metodo_nao_permitido
        raise AttributeError(nome)

    # ---- respostas -----------------------------------------------------

    def _responder(self, status: int, corpo: bytes = b"", tipo: str = "text/plain; charset=utf-8",
                   extras: dict | None = None) -> None:
        self.send_response(status)
        for nome, valor in {**CABECALHOS, **(extras or {})}.items():
            self.send_header(nome, valor)
        self.send_header("Content-Type", tipo)
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(corpo)

    def _texto(self, status: int, texto: str) -> None:
        self._responder(status, (texto + "\n").encode("utf-8"))

    def _json(self, dados) -> None:
        # ensure_ascii escapa tudo fora do ASCII, ate surrogate sem par, que o UTF-8 recusaria
        self._responder(200, json.dumps(dados, ensure_ascii=True).encode("utf-8"),
                        "application/json; charset=utf-8")

    def send_error(self, code, message=None, explain=None) -> None:
        self.close_connection = True
        self._texto(code, f"{code} {message or ''}".strip())

    def _metodo_nao_permitido(self) -> None:
        self._responder(405, b"405 so GET\n", extras={"Allow": "GET"})

    # ---- checagens -----------------------------------------------------

    def _cookie(self) -> str:
        for parte in self.headers.get("Cookie", "").split(";"):
            nome, _, valor = parte.strip().partition("=")
            if nome == "painel":
                return valor
        return ""

    def _confere(self, valor: str) -> bool:
        return hmac.compare_digest(valor.encode("utf-8"), self.server.token.encode("utf-8"))

    @staticmethod
    def _parametro(consulta: dict, nome: str, padrao: str | None = None) -> str | None:
        valores = consulta.get(nome)
        return valores[0] if valores else padrao

    def _janela(self, consulta: dict) -> str:
        janela = self._parametro(consulta, "janela", "24h")
        if janela not in modelo.JANELAS:
            raise _ParametroInvalido
        return janela

    # ---- rotas ---------------------------------------------------------

    def do_GET(self) -> None:
        if self.headers.get("Host") != f"127.0.0.1:{self.server.porta}":
            self._texto(421, "421 use http://127.0.0.1:<porta>")
            return
        caminho, _, resto = self.path.partition("?")
        consulta = parse_qs(resto, keep_blank_values=True)
        if caminho == "/" and "t" in consulta:
            if not self._confere(self._parametro(consulta, "t", "")):
                self._texto(401, "Link vencido: abra o painel pelo atalho (o token muda a cada execução).")
                return
            cookie = f"painel={self.server.token}; HttpOnly; SameSite=Strict; Path=/"
            self._responder(303, extras={"Location": "/", "Set-Cookie": cookie})
            return
        if not self._confere(self._cookie()):
            self._texto(401, "Sem acesso: abra o painel pelo atalho (o token muda a cada execução).")
            return
        rota = {
            "/": self._pagina,
            "/api/estado": self._estado,
            "/api/sessoes": self._sessoes,
            "/api/ip": self._ip,
            "/api/eventos": self._eventos,
            "/api/terminal": self._terminal,
        }.get(caminho)
        if rota is None and caminho in ESTATICOS:
            rota = self._estatico
        if rota is None:
            self._texto(404, "404")
            return
        try:
            rota(caminho, consulta)
        except _ParametroInvalido:
            self._texto(400, "400 parâmetro inválido")

    def _pagina(self, caminho: str, consulta: dict) -> None:
        pasta = self.server.pasta_web
        html = (pasta / "index.html").read_text(encoding="utf-8")
        svg = (pasta / "mapa.svg").read_text(encoding="utf-8")
        self._responder(200, html.replace("<!--MAPA-->", svg, 1).encode("utf-8"), "text/html; charset=utf-8")

    def _estatico(self, caminho: str, consulta: dict) -> None:
        nome, tipo = ESTATICOS[caminho]
        self._responder(200, (self.server.pasta_web / nome).read_bytes(), tipo)

    def _pais(self, consulta: dict) -> str | None:
        pais = self._parametro(consulta, "pais") or None
        if pais is not None and not _PAIS.fullmatch(pais):
            raise _ParametroInvalido
        return pais

    def _estado(self, caminho: str, consulta: dict) -> None:
        janela = self._janela(consulta)
        pais = self._pais(consulta)  # filtra resumo e rankings; o mapa segue com todos os paises
        srv = self.server
        agora = srv.relogio()
        coletor, base, painel = srv.coletor, srv.base, srv.painel
        avisos = list(coletor.avisos) if coletor else []
        carregando = False
        if coletor is not None and janela not in coletor.janelas_carregadas:
            carregando = True
            srv.carregar_em_segundo_plano(janela)
        disponivel = bool(base and base.disponivel)
        mes = base.mes() if disponivel else None
        idade = base.idade_dias(agora.date()) if disponivel else None
        if not disponivel:
            avisos.append("Sem bases de geolocalização: rode python painel\\atualizar-bases.py")
        elif idade is not None and idade > IDADE_MAXIMA_BASE:
            avisos.append(f"As bases de geolocalização têm {idade} dias: rode python painel\\atualizar-bases.py")
        if painel.teto_atingido:
            avisos.append("Limite de memória para comandos atingido: comandos novos não são mais guardados")
        self._json({
            "versao": painel.versao,
            "estado": coletor.estado if coletor else "sem coleta",
            "avisos": avisos,
            "base": {"disponivel": disponivel, "mes": mes.isoformat() if mes else None, "idade_dias": idade},
            "janela": janela,
            "pais": pais,
            "carregando": carregando,
            "resumo": painel.resumo(janela, agora, pais),
            "mapa": painel.mapa(janela, agora),
            "rankings": painel.rankings(janela, agora, pais=pais),
            "tecnicas": painel.tecnicas(janela, agora, pais),
            "linha_do_tempo": painel.linha_do_tempo(janela, agora, pais),
            "teto_atingido": painel.teto_atingido,
            "agora": _iso(agora),
        })

    def _sessoes(self, caminho: str, consulta: dict) -> None:
        janela = self._janela(consulta)
        pais = self._pais(consulta)
        texto_pagina = self._parametro(consulta, "pagina", "1")
        if not texto_pagina.isdigit() or not 1 <= int(texto_pagina) <= 10_000:
            raise _ParametroInvalido
        self._json(self.server.painel.sessoes(janela, self.server.relogio(), pais, int(texto_pagina)))

    def _ip(self, caminho: str, consulta: dict) -> None:
        try:
            ip = str(ipaddress.ip_address(self._parametro(consulta, "ip", "")))
        except ValueError:
            raise _ParametroInvalido from None
        detalhe = self.server.painel.detalhe_ip(ip)
        if detalhe is None:
            self._texto(404, "404 sem dados deste IP")
            return
        self._json(detalhe)

    def _terminal(self, caminho: str, consulta: dict) -> None:
        desde = self._parametro(consulta, "desde", "0")
        if not desde.isdigit() or len(desde) > 15:
            raise _ParametroInvalido
        self._json(self.server.painel.terminal(int(desde)))

    def _eventos(self, caminho: str, consulta: dict) -> None:
        srv = self.server
        self.send_response(200)
        for nome, valor in CABECALHOS.items():
            self.send_header(nome, valor)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.end_headers()
        self.close_connection = True
        ultimo = None
        silencio = 0.0
        try:
            while True:
                estado = srv.coletor.estado if srv.coletor else "sem coleta"
                atual = f"{srv.painel.versao}-{estado}"
                if atual != ultimo:
                    self.wfile.write(f"event: versao\ndata: {atual}\n\n".encode("utf-8"))
                    ultimo, silencio = atual, 0.0
                elif silencio >= PING_SSE:
                    self.wfile.write(b": ping\n\n")
                    silencio = 0.0
                if srv.encerrando.wait(INTERVALO_SSE):
                    return
                silencio += INTERVALO_SSE
        except OSError:
            return  # o navegador fechou a conexao


def criar_servidor(painel, coletor=None, base=None, *, porta: int = 0, token: str | None = None,
                   pasta_web: Path = PASTA_WEB,
                   relogio=lambda: datetime.now(timezone.utc)) -> ThreadingHTTPServer:
    srv = _Servidor(("127.0.0.1", porta), _Pedido)
    srv.porta = srv.server_address[1]
    srv.token = token or secrets.token_urlsafe(32)
    srv.painel, srv.coletor, srv.base = painel, coletor, base
    srv.pasta_web = Path(pasta_web)
    srv.relogio = relogio
    srv.encerrando = threading.Event()
    cargas: set[str] = set()
    trava = threading.Lock()

    def carregar_em_segundo_plano(janela: str) -> None:
        with trava:
            if janela in cargas:
                return
            cargas.add(janela)

        def carregar() -> None:
            try:
                coletor.carregar_historico(janela)
            except Exception as erro:  # a carga falhou; o proximo pedido tenta de novo
                coletor.avisos = [*coletor.avisos, f"falha ao carregar {janela}: {type(erro).__name__}"][-20:]
            finally:
                with trava:
                    cargas.discard(janela)

        threading.Thread(target=carregar, name=f"historico-{janela}", daemon=True).start()

    srv.carregar_em_segundo_plano = carregar_em_segundo_plano
    return srv


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Painel local do honeypot (so neste PC, em 127.0.0.1).")
    ap.add_argument("--porta", type=int, default=0, help="porta local (padrao: uma livre ao acaso)")
    ap.add_argument("--host-ssh", default="honeypot", help="host do ~/.ssh/config (padrao: honeypot)")
    ap.add_argument("--ssh", default=str(SSH_WINDOWS) if SSH_WINDOWS.exists() else "ssh",
                    help="caminho do cliente ssh")
    ap.add_argument("--bases", type=Path, default=PASTA_BASES, help="pasta das bases DB-IP")
    ap.add_argument("--sem-navegador", action="store_true", help="nao abre o navegador")
    args = ap.parse_args(argv)

    print("Carregando as bases de geolocalização...", flush=True)
    base = geoip.BaseIP.da_pasta(args.bases)
    if not base.disponivel:
        print("Aviso: sem bases DB-IP; rode  python painel\\atualizar-bases.py", flush=True)
    painel = modelo.Painel(base)
    coletor = Coletor(painel, ssh=args.ssh, host=args.host_ssh)
    srv = criar_servidor(painel, coletor, base, porta=args.porta)
    coletor.iniciar()
    endereco = f"http://127.0.0.1:{srv.porta}"
    print(f"Painel do honeypot em {endereco} (feche esta janela para encerrar)", flush=True)
    print(f"Link de acesso desta execução: {endereco}/?t={srv.token}", flush=True)
    if not args.sem_navegador:
        webbrowser.open(f"{endereco}/?t={srv.token}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        coletor.encerrar()
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
