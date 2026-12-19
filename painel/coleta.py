"""Coleta dos eventos do Cowrie pelo ssh, so com comandos fixos de leitura.

O painel nunca muda nada no honeypot: le a pasta de log com sudo ls/cat/tail e
o excluir.txt com cat. Cada palavra do comando remoto passa por uma lista
branca de caracteres, porque o ssh junta tudo numa linha de shell no servidor.

Como nada se repete nem se perde:
- ao vivo: "tail -n +1 -F" rele o arquivo atual a cada conexao; o Deduplicador
  descarta o que ja foi visto;
- reconexao: antes de seguir de novo, le pelo Deduplicador os arquivos que
  giraram desde a ultima linha vista (cobre a queda na virada do dia);
- historico: cada arquivo girado e lido uma vez so; linhas a partir da
  primeira vista ao vivo ficam de fora, porque o ao vivo ja as trouxe.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import threading
import time
from datetime import date, datetime, timezone
from typing import IO, Callable, Iterator

from painel import modelo

PASTA_LOG = "/srv/cowrie/log"
ARQUIVO_EXCLUIR = "/home/velar/relatorios/excluir.txt"
LIMITE_LINHA = 1024 * 1024
PADRAO_ROTACIONADO = re.compile(r"^cowrie\.json\.(\d{4})[-_](\d{1,2})[-_](\d{1,2})$")
ESPERAS = (1, 2, 4, 8, 16, 30, 60)
LIMITE_AVISOS = 20
SEM_CONEXAO = 255  # codigo de saida do ssh quando a conexao falha

_PALAVRA = re.compile(r"[A-Za-z0-9_./+-]+")
_HOST = re.compile(r"[A-Za-z0-9_.@][A-Za-z0-9_.@-]*")


def comando_ssh(ssh: str, host: str, remoto: list[str]) -> list[str]:
    if not _HOST.fullmatch(host):
        raise ValueError(f"host recusado: {host!r}")
    for palavra in remoto:
        if not _PALAVRA.fullmatch(palavra):
            raise ValueError(f"palavra remota recusada: {palavra!r}")
    return [ssh, "-T", "-C", "-o", "BatchMode=yes", "-o", "ServerAliveInterval=15",
            "-o", "ServerAliveCountMax=3", host, *remoto]


def remoto_listar() -> list[str]:
    return ["sudo", "ls", "-1", PASTA_LOG]


def remoto_historico(nomes: list[str]) -> list[str]:
    if not nomes:
        raise ValueError("nenhum arquivo para ler")
    for nome in nomes:
        if not PADRAO_ROTACIONADO.fullmatch(nome):
            raise ValueError(f"nome de arquivo recusado: {nome!r}")
    return ["sudo", "cat", *(f"{PASTA_LOG}/{nome}" for nome in nomes)]


def remoto_ao_vivo() -> list[str]:
    return ["sudo", "tail", "-n", "+1", "-F", f"{PASTA_LOG}/cowrie.json"]


def remoto_excluir() -> list[str]:
    return ["cat", ARQUIVO_EXCLUIR]


def _data_do_nome(nome: str) -> date | None:
    m = PADRAO_ROTACIONADO.fullmatch(nome)
    if not m:
        return None
    try:
        return date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        return None


def rotacionados_na_janela(nomes: list[str], desde: date) -> list[str]:
    com_data = [(d, nome) for nome in nomes if (d := _data_do_nome(nome)) is not None and d >= desde]
    return [nome for _d, nome in sorted(com_data)]


def ler_linhas(fluxo: IO[bytes]) -> Iterator[str]:
    """Linhas completas do fluxo em texto; nunca guarda mais que LIMITE_LINHA bytes de uma vez.

    Um pedaco final sem quebra de linha vem de uma conexao que caiu no meio da
    linha: fica de fora, para a retomada ler a linha inteira.
    """
    while True:
        bruto = fluxo.readline(LIMITE_LINHA + 1)
        if not bruto.endswith(b"\n"):
            if len(bruto) <= LIMITE_LINHA:
                return  # fim do fluxo, com ou sem um pedaco de linha
            while bruto and not bruto.endswith(b"\n"):  # linha gigante: descarta o resto dela
                bruto = fluxo.readline(LIMITE_LINHA + 1)
            continue
        linha = bruto.rstrip(b"\r\n")
        if linha:
            yield linha.decode("utf-8", errors="replace")


def horario_da_linha(linha: str) -> datetime | None:
    try:
        evento = json.loads(linha)
    except (ValueError, RecursionError):
        return None
    return modelo.ler_horario(evento.get("timestamp")) if isinstance(evento, dict) else None


class Deduplicador:
    """Aceita cada linha uma vez, supondo o arquivo em ordem de horario."""

    def __init__(self) -> None:
        self.ultimo: datetime | None = None
        self._vistas: set[bytes] = set()  # linhas aceitas com horario igual a ultimo

    def novo(self, linha: str) -> bool:
        quando = horario_da_linha(linha)
        if quando is None:
            return True  # o modelo descarta depois
        resumo = hashlib.sha1(linha.encode("utf-8"), usedforsecurity=False).digest()
        if self.ultimo is None or quando > self.ultimo:
            self.ultimo = quando
            self._vistas = {resumo}
            return True
        if quando < self.ultimo or resumo in self._vistas:
            return False
        self._vistas.add(resumo)
        return True


class Coletor:
    def __init__(self, painel, *, ssh: str, host: str = "honeypot", executar=subprocess.Popen,
                 dormir: Callable[[float], None] = time.sleep,
                 relogio: Callable[[], datetime] = lambda: datetime.now(timezone.utc)) -> None:
        self._painel = painel
        self._ssh = ssh
        self._host = host
        self._executar = executar
        self._dormir = dormir
        self._relogio = relogio
        # Lidos por outras threads sem trava: cada mudanca troca o objeto inteiro.
        self.estado = "iniciando"
        self.avisos: list[str] = []
        self.janelas_carregadas: set[str] = set()
        self._internos_ok = False
        self._carregados: set[str] = set()  # arquivos girados ja lidos por inteiro
        self._lidas: dict[str, int] = {}  # linhas ja lidas de um arquivo interrompido
        self._dedup = Deduplicador()
        self._inicio_ao_vivo: datetime | None = None
        self._trava_historico = threading.Lock()
        self._trava_proc = threading.Lock()
        self._proc = None
        self._parar = threading.Event()

    # ---- apoio ---------------------------------------------------------

    def _avisar(self, texto: str) -> None:
        if texto not in self.avisos:
            self.avisos = [*self.avisos, texto][-LIMITE_AVISOS:]

    def _abrir(self, remoto: list[str]):
        try:
            return self._executar(comando_ssh(self._ssh, self._host, remoto), stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        except OSError as erro:
            self._avisar(f"não consegui rodar o ssh ({self._ssh}): {erro}")
            return None

    def _listar(self) -> list[str] | None:
        """Nomes na pasta de log; None sem conexao."""
        proc = self._abrir(remoto_listar())
        if proc is None:
            return None
        with proc.stdout:
            nomes = [linha.strip() for linha in ler_linhas(proc.stdout)]
        codigo = proc.wait()
        if codigo == SEM_CONEXAO:
            return None
        if codigo != 0:
            self._avisar(f"não consegui listar {PASTA_LOG} no honeypot (código {codigo})")
            return []
        return nomes

    def _ler_arquivo(self, nome: str, aceitar: Callable[[str], bool]) -> bool | None:
        """True: lido inteiro; False: sem conexao; None: erro do lado do honeypot."""
        proc = self._abrir(remoto_historico([nome]))
        if proc is None:
            return False
        pular = self._lidas.get(nome, 0)
        lidas = 0
        with proc.stdout:
            for linha in ler_linhas(proc.stdout):
                lidas += 1
                if lidas <= pular:
                    continue
                self._lidas[nome] = lidas
                if aceitar(linha):
                    self._painel.adicionar_linha(linha)
        codigo = proc.wait()
        if codigo == 0:
            self._carregados.add(nome)
            self._lidas.pop(nome, None)
            return True
        if codigo == SEM_CONEXAO:
            return False
        self._avisar(f"não consegui ler {nome} no honeypot (código {codigo})")
        return None

    def _antes_do_ao_vivo(self, linha: str) -> bool:
        inicio = self._inicio_ao_vivo
        if inicio is None:
            return True
        quando = horario_da_linha(linha)
        return quando is None or quando < inicio

    def _novo_ao_vivo(self, linha: str) -> bool:
        if not self._dedup.novo(linha):
            return False
        if self._inicio_ao_vivo is None:
            self._inicio_ao_vivo = self._dedup.ultimo
        return True

    # ---- carga ---------------------------------------------------------

    def carregar_internos(self) -> bool:
        """Le o excluir.txt; False so quando nao houve conexao."""
        proc = self._abrir(remoto_excluir())
        if proc is None:
            return False
        with proc.stdout:
            dados = proc.stdout.read(LIMITE_LINHA)
            while proc.stdout.read(1 << 16):  # esvazia o resto para o ssh nao travar
                pass
        codigo = proc.wait()
        if codigo == SEM_CONEXAO:
            return False
        texto = dados.decode("utf-8", errors="replace")
        if codigo != 0:
            self._avisar("excluir.txt não foi lido; nenhum IP foi marcado como interno")
            texto = ""
        redes, invalidas = modelo.ler_lista_excluir(texto)
        for item in invalidas:
            self._avisar(f"excluir.txt: entrada inválida ignorada: {item[:80]}")
        self._painel.definir_internos(redes)
        self._internos_ok = True
        return True

    def carregar_historico(self, janela: str) -> bool:
        """Le os arquivos girados da janela que faltam; False sem conexao."""
        duracao = modelo.JANELAS[janela]
        with self._trava_historico:
            if not self._internos_ok and not self.carregar_internos():
                return False  # sem o excluir.txt, o IP interno entraria nas contagens
            if janela in self.janelas_carregadas:
                return True
            nomes = self._listar()
            if nomes is None:
                return False
            desde = (self._relogio() - duracao).date()
            inicio = self._inicio_ao_vivo
            for nome in rotacionados_na_janela(nomes, desde):
                if inicio is not None and _data_do_nome(nome) >= inicio.date():
                    continue  # dias a partir do ao vivo: ele e o _alcancar leem esses arquivos
                if nome not in self._carregados and self._ler_arquivo(nome, self._antes_do_ao_vivo) is False:
                    return False
            cobertas = {j for j, d in modelo.JANELAS.items() if d <= duracao}
            self.janelas_carregadas = self.janelas_carregadas | cobertas
            return True

    def _alcancar(self) -> bool:
        """Antes de reconectar: le os arquivos que giraram desde a ultima linha vista."""
        ultimo = self._dedup.ultimo
        if ultimo is None:
            return True
        with self._trava_historico:
            nomes = self._listar()
            if nomes is None:
                return False
            for nome in rotacionados_na_janela(nomes, ultimo.date()):
                if nome not in self._carregados and self._ler_arquivo(nome, self._novo_ao_vivo) is False:
                    return False
            return True

    # ---- ao vivo -------------------------------------------------------

    def _ao_vivo(self, parar: threading.Event) -> bool:
        """Segue o arquivo atual ate a conexao cair; True se trouxe linha nova."""
        with self._trava_proc:
            if parar.is_set():
                return False
            proc = self._abrir(remoto_ao_vivo())
            self._proc = proc
        if proc is None:
            return False
        novas = False
        try:
            with proc.stdout:
                for linha in ler_linhas(proc.stdout):
                    self.estado = "conectado"
                    if self._novo_ao_vivo(linha):
                        novas = True
                        self._painel.adicionar_linha(linha)
        except BaseException:
            proc.terminate()  # o tail -F nunca termina sozinho
            raise
        finally:
            with self._trava_proc:
                self._proc = None
            proc.wait()
        return novas

    def _registrar_erro(self, erro: Exception) -> None:
        self._avisar(f"erro inesperado na coleta: {type(erro).__name__}: {erro}"[:200])

    def seguir(self, parar: threading.Event) -> None:
        indice = 0
        primeira = True
        while not parar.is_set():
            novas = False
            try:  # um defeito numa linha nao pode parar a coleta; o Deduplicador evita repetir
                if primeira or self._alcancar():
                    novas = self._ao_vivo(parar)
            except Exception as erro:
                self._registrar_erro(erro)
            primeira = False
            if parar.is_set():
                break
            self.estado = "reconectando"
            if novas:
                indice = 0
            espera = ESPERAS[indice]
            if not novas:
                indice = min(indice + 1, len(ESPERAS) - 1)
            self._dormir(espera)

    def _rodar(self) -> None:
        indice = 0
        while not self._parar.is_set():
            self.estado = "carregando"
            try:
                if (self._internos_ok or self.carregar_internos()) and self.carregar_historico("24h"):
                    break
            except Exception as erro:
                self._registrar_erro(erro)
            self.estado = "reconectando"
            self._dormir(ESPERAS[indice])
            indice = min(indice + 1, len(ESPERAS) - 1)
        self.seguir(self._parar)

    def iniciar(self) -> threading.Thread:
        """Internos, depois o historico de 24 h, depois o ao vivo, numa thread daemon."""
        fio = threading.Thread(target=self._rodar, name="coleta-honeypot", daemon=True)
        fio.start()
        return fio

    def encerrar(self) -> None:
        self._parar.set()
        with self._trava_proc:
            if self._proc is not None:
                try:
                    self._proc.terminate()
                except OSError:
                    pass
