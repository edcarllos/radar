"""Conexões SQLite com as configurações do projeto e transações explícitas."""

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path


def abrir(caminho: Path | str, *, leitura: bool = False) -> sqlite3.Connection:
    caminho = Path(caminho)
    if leitura:
        con = sqlite3.connect(f"file:{caminho}?mode=ro", uri=True, autocommit=True, check_same_thread=False)
        con.execute("PRAGMA query_only=1")
    else:
        caminho.parent.mkdir(parents=True, exist_ok=True)
        con = sqlite3.connect(caminho, autocommit=True)
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA synchronous=NORMAL")
    con.execute("PRAGMA busy_timeout=10000")
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA cache_size=-16000")  # 16 MB
    return con


@contextmanager
def transacao(con: sqlite3.Connection, modo: str = "IMMEDIATE") -> Iterator[sqlite3.Connection]:
    if modo not in ("DEFERRED", "IMMEDIATE", "EXCLUSIVE"):
        raise ValueError(modo)
    con.execute(f"BEGIN {modo}")
    try:
        yield con
    except BaseException:
        con.execute("ROLLBACK")
        raise
    con.execute("COMMIT")


ESQUEMA_COMUM = """
CREATE TABLE IF NOT EXISTS cursor(
  fonte TEXT PRIMARY KEY,
  valor TEXT NOT NULL,
  atualizado TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);
-- Eventos notáveis desde a última publicação (entrou no KEV, EPSS subiu de faixa...); a publicação
-- copia para o state.db e apaga.
CREATE TABLE IF NOT EXISTS evento_pendente(
  id INTEGER PRIMARY KEY,
  fonte TEXT NOT NULL,
  tipo TEXT NOT NULL,
  cve INTEGER NOT NULL,
  detalhe TEXT NOT NULL DEFAULT '',
  quando TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);
-- CVEs alterados por fonte desde a última publicação (a publicação consome e apaga).
CREATE TABLE IF NOT EXISTS alterado(
  fonte TEXT NOT NULL,
  cve INTEGER NOT NULL,
  PRIMARY KEY(fonte, cve)
) WITHOUT ROWID;
"""


def preparar(con: sqlite3.Connection, *esquemas: str) -> None:
    con.executescript(ESQUEMA_COMUM + "".join(esquemas))


def ler_cursor(con: sqlite3.Connection, fonte: str) -> str | None:
    linha = con.execute("SELECT valor FROM cursor WHERE fonte=?", (fonte,)).fetchone()
    return linha[0] if linha else None


def gravar_cursor(con: sqlite3.Connection, fonte: str, valor: str) -> None:
    con.execute(
        "INSERT INTO cursor(fonte, valor) VALUES(?, ?) ON CONFLICT(fonte) DO UPDATE SET valor=excluded.valor, "
        "atualizado=strftime('%Y-%m-%dT%H:%M:%SZ','now')",
        (fonte, valor),
    )


def apagar_cursor(con: sqlite3.Connection, fonte: str) -> None:
    con.execute("DELETE FROM cursor WHERE fonte=?", (fonte,))
