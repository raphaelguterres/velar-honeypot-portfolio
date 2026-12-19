"""Leitura incremental do log do Cowrie pelo ssh, so com comandos fixos de leitura.

O ponto salvo e guardado pela identidade do arquivo (hash da primeira linha),
nao pelo nome: quando o Cowrie gira o cowrie.json, o arquivo rotacionado
mantem a primeira linha e a leitura continua de onde parou.
"""

from __future__ import annotations

import hashlib
import ipaddress
import subprocess
from dataclasses import dataclass
from datetime import date, timedelta
from typing import Callable

from painel import coleta
from painel.modelo import ler_lista_excluir

ATUAL = "cowrie.json"
JANELA_DIAS = 15


class SemConexao(Exception):
    """O ssh nao conectou (codigo de saida 255)."""


class FalhaRemota(Exception):
    """O comando remoto terminou com erro: a saida nao e confiavel."""


class LeituraVazia(FalhaRemota):
    """O ssh saiu sem erro, mas a listagem nao trouxe nenhum arquivo do Cowrie."""


@dataclass
class Resumo:
    lidas: int = 0
    enfileiradas: int = 0
    arquivos: int = 0


def _caminho(nome: str) -> str:
    if nome != ATUAL and not coleta.PADRAO_ROTACIONADO.fullmatch(nome):
        raise ValueError(f"nome de arquivo recusado: {nome!r}")
    return f"{coleta.PASTA_LOG}/{nome}"


def remoto_primeira_linha(nome: str) -> list[str]:
    return ["sudo", "head", "-n", "1", _caminho(nome)]


def remoto_a_partir(nome: str, inicio: int) -> list[str]:
    if inicio < 0:
        raise ValueError("inicio negativo")
    return ["sudo", "tail", "-c", f"+{inicio + 1}", _caminho(nome)]


def identidade(primeira_linha: bytes) -> str:
    return hashlib.sha256(primeira_linha.rstrip(b"\r\n")).hexdigest()


def linhas_completas(dados: bytes) -> tuple[list[bytes], int]:
    fim = dados.rfind(b"\n")
    if fim < 0:
        return [], 0
    linhas = [l.rstrip(b"\r") for l in dados[:fim].split(b"\n")]
    return [l for l in linhas if l], fim + 1


class ListaExcluida:
    """IPs e redes do excluir.txt; `ip in lista` diz se o IP fica no PC."""

    def __init__(self, redes) -> None:
        self.redes = tuple(redes)

    def __contains__(self, ip) -> bool:
        try:
            endereco = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(endereco in rede for rede in self.redes)


def ler_excluidos(texto: str) -> ListaExcluida:
    """Mesmo formato do painel: um IP ou rede por linha, '#' comeca comentario."""
    redes, _invalidas = ler_lista_excluir(texto)
    return ListaExcluida(redes)


def executar_ssh(argv: list[str], limite: int) -> bytes:
    """Roda o ssh e devolve no maximo `limite` bytes da saida."""
    with subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as processo:
        dados = processo.stdout.read(limite)
        cortado = len(dados) >= limite and processo.poll() is None
        if cortado:
            processo.kill()
        processo.wait()
    if not cortado and processo.returncode == coleta.SEM_CONEXAO:
        raise SemConexao("o ssh nao conectou ao honeypot")
    if not cortado and processo.returncode != 0:
        raise FalhaRemota(f"comando remoto terminou com codigo {processo.returncode}")
    return dados


class Leitor:
    def __init__(self, estado, *, ssh: str, host: str = "honeypot", executar=None,
                 limite_bytes: int = 64 * 1024 * 1024) -> None:
        self.estado = estado
        self.ssh = ssh
        self.host = host
        self._executar = executar or executar_ssh
        self.limite_bytes = limite_bytes

    def _rodar(self, remoto: list[str], limite: int) -> bytes:
        return self._executar(coleta.comando_ssh(self.ssh, self.host, remoto), limite)

    def excluidos(self) -> ListaExcluida:
        texto = self._rodar(coleta.remoto_excluir(), 1024 * 1024).decode("utf-8", errors="replace")
        return ler_excluidos(texto)

    def _arquivos(self, hoje: date) -> list[str]:
        nomes = self._rodar(coleta.remoto_listar(), 1024 * 1024).decode("utf-8", errors="replace").split()
        # O ssh ja saiu com codigo 0 sem ter chegado ao servidor (19/12): sem isso, parece um dia quieto
        if not any(n == ATUAL or coleta.PADRAO_ROTACIONADO.fullmatch(n) for n in nomes):
            raise LeituraVazia("a listagem nao trouxe nenhum arquivo do Cowrie")
        desde = hoje - timedelta(days=JANELA_DIAS)
        rotacionados = [n for n in coleta.rotacionados_na_janela(nomes, desde) if not self.estado.concluido(n)]
        return rotacionados + ([ATUAL] if ATUAL in nomes else [])

    def ler(self, processar: Callable[[list[bytes]], list[dict]], hoje: date) -> Resumo:
        resumo = Resumo()
        restante = self.limite_bytes
        for nome in self._arquivos(hoje):
            if restante <= 0:
                break
            primeira = self._rodar(remoto_primeira_linha(nome), coleta.LIMITE_LINHA + 1)
            if not primeira.endswith(b"\n"):
                continue  # arquivo vazio ou primeira linha ainda sendo escrita
            ident = identidade(primeira)
            inicio = self.estado.posicao(ident)
            dados = self._rodar(remoto_a_partir(nome, inicio), restante)
            linhas, consumidos = linhas_completas(dados)
            concluido = nome != ATUAL and len(dados) < restante and consumidos == len(dados)
            restante -= len(dados)
            resumo.arquivos += 1
            resumo.lidas += len(linhas)
            resumo.enfileiradas += self.estado.enfileirar_e_avancar(
                processar(linhas), ident, nome, inicio + consumidos, concluido)
        return resumo
