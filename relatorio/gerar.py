#!/usr/bin/env python3
"""Relatorio de ameacas do honeypot, em Markdown, a partir do cowrie.json.

    python3 relatorio/gerar.py /srv/cowrie/log/cowrie.json* --desde 2026-12-01 --ate 2026-12-31

So biblioteca padrao. Tudo que vem do atacante e tratado como texto nao
confiavel: vai para o Markdown dentro de `codigo`, sem crases, com | escapado
e sem caracteres de controle.

LGPD (docs/especificacao.md, R11 e 5.1):
  - nenhum IP completo sai no relatorio: so redes /24 (203.0.113.0/24);
    IPs dentro de comandos viram x.x.x.x;
  - senhas so entram se vistas pelo menos --min-senha vezes (padrao 3);
  - antes de imprimir, o proprio script procura IPv4 sem mascara na saida e
    aborta se achar.

--excluir IP_OU_REDE (repetivel) tira das contagens as origens internas, como
os testes do proprio administrador. O relatorio diz quantos eventos sairam,
sem mostrar os enderecos.
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import ipaddress
import json
import re
import sys
from pathlib import Path

MITRE = {
    "cowrie.login.failed": ("T1110", "Força bruta"),
    "cowrie.login.success": ("T1078", "Contas válidas"),
    "cowrie.command.input": ("T1059.004", "Shell Unix"),
    "cowrie.session.file_download": ("T1105", "Transferência de ferramentas"),
    "cowrie.session.file_upload": ("T1105", "Transferência de ferramentas"),
}

IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
URL = re.compile(r"\b(?:https?|ftp|tftp)://\S+", re.I)
LONG_HEX = re.compile(r"\b[0-9a-f]{24,}\b", re.I)
CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def rede24(ip: str) -> str | None:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if addr.version != 4:
        return str(ipaddress.ip_network(f"{ip}/48", strict=False))
    return str(ipaddress.ip_network(f"{ip}/24", strict=False))


def limpar(texto: str, limite: int = 80) -> str:
    """Texto do atacante -> seguro para `codigo` no Markdown."""
    t = CONTROL.sub(" ", str(texto))
    t = URL.sub("<url>", t)
    t = IPV4.sub("x.x.x.x", t)
    t = LONG_HEX.sub("<hash>", t)
    t = t.replace("`", "'")
    t = " ".join(t.split())
    if len(t) > limite:
        t = t[: limite - 1] + "…"
    # Em tabela GFM, \| dentro de `codigo` aparece como | e nao quebra a coluna.
    return t.replace("|", "\\|") or "(vazio)"


def cod(texto: str, limite: int = 80) -> str:
    return f"`{limpar(texto, limite)}`"


def ler_eventos(arquivos: list[Path], desde: dt.date | None, ate: dt.date | None):
    ruins = 0
    for arq in arquivos:
        with arq.open(encoding="utf-8", errors="replace") as fh:
            for linha in fh:
                linha = linha.strip()
                if not linha:
                    continue
                try:
                    ev = json.loads(linha)
                    ts = dt.datetime.fromisoformat(str(ev["timestamp"]).replace("Z", "+00:00"))
                except (ValueError, KeyError, TypeError):
                    ruins += 1
                    continue
                if not isinstance(ev, dict) or not str(ev.get("eventid", "")).startswith("cowrie."):
                    continue
                dia = ts.astimezone(dt.timezone.utc).date()
                if (desde and dia < desde) or (ate and dia > ate):
                    continue
                ev["_dia"] = dia
                yield ev
    if ruins:
        print(f"aviso: {ruins} linha(s) ignorada(s) por JSON invalido", file=sys.stderr)


def tabela(cabecalho: list[str], linhas: list[list[str]]) -> str:
    if not linhas:
        return "_Nada no período._\n"
    out = ["| " + " | ".join(cabecalho) + " |", "|" + "---|" * len(cabecalho)]
    out += ["| " + " | ".join(l) + " |" for l in linhas]
    return "\n".join(out) + "\n"


def barra(n: int, maximo: int, largura: int = 24) -> str:
    return "█" * max(1, round(largura * n / maximo)) if n else ""


class Exclusao:
    """Filtra eventos cuja origem esta numa das redes excluidas e conta o que saiu."""

    def __init__(self, redes: list) -> None:
        self.redes = redes
        self.eventos = 0
        self.origens: set[str] = set()

    def filtrar(self, eventos):
        for ev in eventos:
            src = str(ev.get("src_ip", ""))
            try:
                addr = ipaddress.ip_address(src)
            except ValueError:
                addr = None
            if addr is not None and any(addr in r for r in self.redes):
                self.eventos += 1
                self.origens.add(src)
                continue
            yield ev


def rede_excluida(s: str):
    try:
        return ipaddress.ip_network(s.strip(), strict=False)
    except ValueError:
        raise argparse.ArgumentTypeError(f"IP ou rede invalida: {s!r}") from None


def gerar(eventos, top: int, min_senha: int, titulo: str, exclusao: "Exclusao | None" = None) -> str:
    c = collections.Counter()
    por_dia = collections.Counter()
    usuarios = collections.Counter()
    senhas = collections.Counter()
    redes = collections.Counter()
    comandos = collections.Counter()
    tecnicas = collections.Counter()
    malware: dict[str, int] = collections.Counter()
    ips = set()
    sensores = set()
    dias = set()

    for ev in eventos:
        eid = ev["eventid"]
        dias.add(ev["_dia"])
        if ev.get("sensor"):
            sensores.add(limpar(ev["sensor"], 40))
        src = str(ev.get("src_ip", ""))
        if src:
            ips.add(src)
        if eid == "cowrie.session.connect":
            c["conexoes"] += 1
            if (r := rede24(src)):
                redes[r] += 1
        elif eid in ("cowrie.login.failed", "cowrie.login.success"):
            c["logins"] += 1
            por_dia[ev["_dia"]] += 1
            usuarios[str(ev.get("username", ""))] += 1
            senhas[str(ev.get("password", ""))] += 1
            if eid == "cowrie.login.success":
                c["aceitos"] += 1
        elif eid == "cowrie.command.input":
            c["comandos"] += 1
            comandos[limpar(ev.get("input", ""), 80)] += 1
        elif eid in ("cowrie.session.file_download", "cowrie.session.file_upload"):
            c["arquivos"] += 1
            sha = str(ev.get("shasum", ""))
            if re.fullmatch(r"[0-9a-f]{64}", sha):
                malware[sha] += 1
        if eid in MITRE:
            tecnicas[MITRE[eid]] += 1

    redes_total = {rede24(i) for i in ips} - {None}
    periodo = (f"{min(dias):%d/%m/%Y} a {max(dias):%d/%m/%Y}" if dias else "sem eventos")
    md = [f"# {titulo}\n",
          f"Período (UTC): **{periodo}**. Sensor: {', '.join(sorted(sensores)) or 'n/d'}.\n",
          "## Números\n",
          tabela(["Indicador", "Total"], [
              ["Conexões SSH", f"{c['conexoes']:,}".replace(",", ".")],
              ["Tentativas de login", f"{c['logins']:,}".replace(",", ".")],
              ["Logins aceitos (encenados)", f"{c['aceitos']:,}".replace(",", ".")],
              ["Comandos executados", f"{c['comandos']:,}".replace(",", ".")],
              ["Arquivos baixados ou enviados", f"{c['arquivos']:,}".replace(",", ".")],
              ["Endereços de origem distintos", f"{len(ips):,}".replace(",", ".")],
              ["Redes /24 de origem distintas", f"{len(redes_total):,}".replace(",", ".")],
          ]),
          "## Tentativas de login por dia\n"]
    maximo = max(por_dia.values(), default=0)
    md.append(tabela(["Dia", "Tentativas", ""],
                     [[f"{d:%d/%m}", str(n), barra(n, maximo)] for d, n in sorted(por_dia.items())]))
    md.append("## Técnicas MITRE ATT&CK observadas\n")
    md.append(tabela(["Técnica", "Nome", "Eventos"],
                     [[f"[{t}](https://attack.mitre.org/techniques/{t.replace('.', '/')}/)", nome, str(n)]
                      for (t, nome), n in tecnicas.most_common()]))
    md.append(f"## Usuários mais tentados (top {top})\n")
    md.append(tabela(["Usuário", "Tentativas"], [[cod(u, 40), str(n)] for u, n in usuarios.most_common(top)]))
    md.append(f"## Senhas mais tentadas (top {top}, vistas {min_senha}+ vezes)\n")
    md.append(tabela(["Senha", "Tentativas"],
                     [[cod(s, 40), str(n)] for s, n in senhas.most_common() if n >= min_senha][:top]))
    md.append(f"## Redes de origem mais ativas (top {top}, por /24)\n")
    md.append(tabela(["Rede", "Conexões"], [[f"`{r}`", str(n)] for r, n in redes.most_common(top)]))
    md.append(f"## Comandos mais comuns (top {top}, normalizados)\n")
    md.append(tabela(["Comando", "Vezes"], [[f"`{k}`", str(n)] for k, n in comandos.most_common(top)]))
    md.append("## Arquivos capturados\n")
    md.append(tabela(["SHA-256 (início)", "Vezes"],
                     [[f"`{h[:12]}…`", str(n)] for h, n in malware.most_common(top)]))
    md.append("## Método\n\n"
              "Dados do honeypot SSH Cowrie da VELAR Cyber, numa VPS isolada e com saída "
              "bloqueada: os \"logins aceitos\" e comandos são encenação, nenhum sistema real "
              "foi acessado. Os arquivos de evidência são lacrados diariamente por hash "
              "encadeado. Sem IPs completos (só redes /24); senhas só a partir de "
              f"{min_senha} ocorrências; comandos com URLs, IPs e hashes mascarados.\n")
    if exclusao and exclusao.eventos:
        md.append(f"Fora das contagens: {exclusao.eventos} evento(s) de {len(exclusao.origens)} "
                  "origem(ns) interna(s) excluído(s) (testes da própria VELAR).\n")
    return "\n".join(md)


def checar_mascara(md: str) -> None:
    for m in IPV4.finditer(md):
        ip = m.group(0)
        depois = md[m.end(): m.end() + 3]
        if ip.endswith(".0") and depois.startswith("/24"):
            continue
        raise SystemExit(f"ERRO: IPv4 sem mascara no relatorio ({ip}); nada foi impresso.")


def data(s: str) -> dt.date:
    return dt.date.fromisoformat(s)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("arquivos", nargs="+", type=Path, help="cowrie.json e/ou cowrie.json.AAAA-MM-DD")
    ap.add_argument("--desde", type=data, help="AAAA-MM-DD (UTC, inclusivo)")
    ap.add_argument("--ate", type=data, help="AAAA-MM-DD (UTC, inclusivo)")
    ap.add_argument("--top", type=int, default=10)
    ap.add_argument("--min-senha", type=int, default=3)
    ap.add_argument("--titulo", default="Relatório de ameaças do honeypot SSH")
    ap.add_argument("--excluir", type=rede_excluida, action="append", default=[], metavar="IP_OU_REDE",
                    help="origem interna a tirar das contagens (repetivel), ex.: 203.0.113.5 ou 198.51.100.0/24")
    a = ap.parse_args(argv)
    exclusao = Exclusao(a.excluir)
    eventos = exclusao.filtrar(ler_eventos(a.arquivos, a.desde, a.ate))
    md = gerar(eventos, a.top, a.min_senha, limpar(a.titulo, 120), exclusao)
    checar_mascara(md)
    # Console do Windows nao e UTF-8 por padrao; o relatorio tem acentos e barras.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    sys.stdout.write(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
