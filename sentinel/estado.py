"""Estado do enviador em SQLite: ponto salvo por arquivo, fila, cota diaria e hashes.

A fila deduplica por EventId. Enfileirar e avancar o ponto salvo acontecem na
mesma transacao: se a execucao cair no meio, ou os dois aconteceram, ou nenhum.
"""

from __future__ import annotations

import json
import os
import sqlite3
import time
from contextlib import closing, contextmanager
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

TRAVA_VELHA = 2 * 3600
REVER_NAO_ACHADO = timedelta(days=7)

_TABELAS = """
CREATE TABLE IF NOT EXISTS posicoes (
    identidade TEXT PRIMARY KEY,
    nome TEXT NOT NULL,
    bytes INTEGER NOT NULL CHECK (bytes >= 0),
    concluido INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS fila (
    event_id TEXT PRIMARY KEY,
    fluxo TEXT NOT NULL,
    corpo TEXT NOT NULL,
    tamanho INTEGER NOT NULL,
    sha256 TEXT,
    criado TEXT NOT NULL,
    enviado TEXT
);
CREATE INDEX IF NOT EXISTS fila_pendentes ON fila (fluxo, enviado, criado);
CREATE TABLE IF NOT EXISTS cota (
    dia TEXT PRIMARY KEY,
    bytes INTEGER NOT NULL,
    eventos INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS hashes (
    sha256 TEXT PRIMARY KEY,
    consultado TEXT NOT NULL,
    nao_achado INTEGER NOT NULL
);
"""


class Ocupado(Exception):
    """Outra execucao do enviador segura a trava."""


def _iso(quando: datetime) -> str:
    return quando.astimezone(timezone.utc).isoformat()


def _chave(registro: dict, fluxo: str) -> str:
    if fluxo == "hash":
        return f"vt_{registro['FileSha256']}_{registro['LookupTime']}"
    return registro["EventId"]


class Estado:
    def __init__(self, caminho: Path) -> None:
        self.caminho = Path(caminho)
        self._db: sqlite3.Connection | None = None
        self._ordem = 0

    def __enter__(self) -> Estado:
        self.caminho.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(self.caminho, timeout=5, isolation_level=None)
        self._db.executescript(_TABELAS)
        return self

    def __exit__(self, *_exc) -> None:
        if self._db is not None:
            self._db.close()
            self._db = None

    @contextmanager
    def _transacao(self):
        db = self._db
        db.execute("BEGIN IMMEDIATE")
        try:
            yield db
        except BaseException:
            db.execute("ROLLBACK")
            raise
        db.execute("COMMIT")

    # ponto salvo
    def posicao(self, identidade: str) -> int:
        linha = self._db.execute("SELECT bytes FROM posicoes WHERE identidade = ?", (identidade,)).fetchone()
        return linha[0] if linha else 0

    def concluido(self, nome: str) -> bool:
        linha = self._db.execute("SELECT 1 FROM posicoes WHERE nome = ? AND concluido = 1", (nome,)).fetchone()
        return linha is not None

    # fila
    def _inserir(self, db, registros: list[dict], fluxo: str) -> int:
        agora = time.time_ns()
        novos = 0
        for registro in registros:
            corpo = json.dumps(registro, ensure_ascii=False, separators=(",", ":"))
            self._ordem += 1
            cur = db.execute(
                "INSERT OR IGNORE INTO fila (event_id, fluxo, corpo, tamanho, sha256, criado) VALUES (?, ?, ?, ?, ?, ?)",
                (_chave(registro, fluxo), fluxo, corpo, len(corpo.encode("utf-8")),
                 registro.get("FileSha256"), f"{agora:020d}{self._ordem:010d}"),
            )
            novos += cur.rowcount
        return novos

    def enfileirar(self, registros: list[dict], fluxo: str = "principal") -> int:
        with self._transacao() as db:
            return self._inserir(db, registros, fluxo)

    def enfileirar_e_avancar(self, registros: list[dict], identidade: str, nome: str, bytes_: int,
                             concluido: bool) -> int:
        with self._transacao() as db:
            novos = self._inserir(db, registros, "principal")
            db.execute(
                "INSERT INTO posicoes (identidade, nome, bytes, concluido) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(identidade) DO UPDATE SET nome = excluded.nome, bytes = excluded.bytes, "
                "concluido = excluded.concluido",
                (identidade, nome, bytes_, int(concluido)),
            )
            return novos

    def pendentes(self, limite_bytes: int, fluxo: str = "principal") -> list[tuple[str, str]]:
        pares: list[tuple[str, str]] = []
        total = 2  # colchetes do array JSON
        cursor = self._db.execute(
            "SELECT event_id, corpo, tamanho FROM fila WHERE fluxo = ? AND enviado IS NULL ORDER BY criado",
            (fluxo,),
        )
        for event_id, corpo, tamanho in cursor:
            extra = tamanho + (1 if pares else 0)
            if total + extra > limite_bytes:
                break
            pares.append((event_id, corpo))
            total += extra
        return pares

    def descartar(self, ids: list[str]) -> None:
        with self._transacao() as db:
            db.executemany("DELETE FROM fila WHERE event_id = ? AND enviado IS NULL", [(i,) for i in ids])

    def descartar_grandes(self, limite_bytes: int, fluxo: str = "principal") -> int:
        """Tira da fila o registro que sozinho nao cabe num lote (senao ele trava a fila)."""
        with self._transacao() as db:
            return db.execute("DELETE FROM fila WHERE fluxo = ? AND enviado IS NULL AND tamanho + 2 > ?",
                              (fluxo, limite_bytes)).rowcount

    def marcar_enviados(self, ids: list[str], agora: datetime) -> None:
        with self._transacao() as db:
            db.executemany("UPDATE fila SET enviado = ? WHERE event_id = ?", [(_iso(agora), i) for i in ids])

    def quantos_pendentes(self, fluxo: str = "principal") -> int:
        return self._db.execute("SELECT COUNT(*) FROM fila WHERE fluxo = ? AND enviado IS NULL", (fluxo,)).fetchone()[0]

    def limpar(self, antes_de: datetime) -> int:
        with self._transacao() as db:
            return db.execute("DELETE FROM fila WHERE enviado IS NOT NULL AND enviado < ?", (_iso(antes_de),)).rowcount

    # cota
    def reservar_cota(self, dia: date, bytes_: int, eventos: int, limite_bytes: int, limite_eventos: int) -> bool:
        with self._transacao() as db:
            linha = db.execute("SELECT bytes, eventos FROM cota WHERE dia = ?", (dia.isoformat(),)).fetchone()
            usados_bytes, usados_eventos = linha or (0, 0)
            if usados_bytes + bytes_ > limite_bytes or usados_eventos + eventos > limite_eventos:
                return False
            db.execute(
                "INSERT INTO cota (dia, bytes, eventos) VALUES (?, ?, ?) ON CONFLICT(dia) DO UPDATE SET "
                "bytes = excluded.bytes, eventos = excluded.eventos",
                (dia.isoformat(), usados_bytes + bytes_, usados_eventos + eventos),
            )
            return True

    # hashes para o VirusTotal
    def hashes_para_consultar(self, agora: datetime, limite: int) -> list[str]:
        rever = _iso(agora - REVER_NAO_ACHADO)
        linhas = self._db.execute(
            "SELECT f.sha256 FROM fila f LEFT JOIN hashes h ON h.sha256 = f.sha256 "
            "WHERE f.fluxo = 'principal' AND f.sha256 IS NOT NULL "
            "AND (h.sha256 IS NULL OR (h.nao_achado = 1 AND h.consultado < ?)) "
            "GROUP BY f.sha256 ORDER BY MIN(f.criado) LIMIT ?",
            (rever, limite),
        ).fetchall()
        return [linha[0] for linha in linhas]

    def registrar_consulta(self, sha256: str, agora: datetime, nao_achado: bool) -> None:
        with self._transacao() as db:
            db.execute(
                "INSERT INTO hashes (sha256, consultado, nao_achado) VALUES (?, ?, ?) ON CONFLICT(sha256) "
                "DO UPDATE SET consultado = excluded.consultado, nao_achado = excluded.nao_achado",
                (sha256, _iso(agora), int(nao_achado)),
            )


@contextmanager
def trava(caminho: Path):
    """Uma execucao por vez. Trava com mais de 2 h e de uma execucao que morreu."""
    caminho = Path(caminho)
    caminho.parent.mkdir(parents=True, exist_ok=True)
    for _tentativa in range(2):
        try:
            fd = os.open(caminho, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            break
        except FileExistsError:
            try:
                idade = time.time() - caminho.stat().st_mtime
            except FileNotFoundError:
                continue
            if idade <= TRAVA_VELHA:
                raise Ocupado(str(caminho)) from None
            caminho.unlink(missing_ok=True)
    else:
        raise Ocupado(str(caminho))
    with closing(os.fdopen(fd, "w")) as arquivo:
        arquivo.write(f"{os.getpid()} {int(time.time())}\n")
    try:
        yield
    finally:
        caminho.unlink(missing_ok=True)
