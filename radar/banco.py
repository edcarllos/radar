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


def substituir(con: sqlite3.Connection, tabela: str, colunas: tuple[str, ...], linhas, fonte: str, *,
               onde: str = "", args: tuple = (), minimo: float = 0.95, lote: int = 20_000) -> dict:
    """Troca o conteúdo de `tabela` (ou só das linhas que casam com `onde`) pelas `linhas` novas, numa transação.

    - Grava em `alterado` os CVEs (coluna `cve`) de toda linha que entrou, saiu ou mudou.
    - Recusa (ErroFonte, sem mexer em nada) se o novo conjunto tiver menos que `minimo` do anterior:
      arquivo truncado ou mudança de formato não apagam os dados bons.
    """
    from .rede import ErroFonte

    cols = ", ".join(colunas)
    filtro = f" WHERE {onde}" if onde else ""
    marcas = ",".join("?" * len(colunas))
    with transacao(con):
        atual = con.execute(f"SELECT count(*) FROM {tabela}{filtro}", args).fetchone()[0]
        con.execute(f"CREATE TEMP TABLE _novo AS SELECT {cols} FROM {tabela} WHERE 0")
        n, buf = 0, []
        for linha in linhas:
            buf.append(linha)
            if len(buf) >= lote:
                con.executemany(f"INSERT INTO _novo VALUES({marcas})", buf)
                n, buf = n + len(buf), []
        con.executemany(f"INSERT INTO _novo VALUES({marcas})", buf)
        n += len(buf)
        if atual and n < minimo * atual:
            con.execute("DROP TABLE _novo")
            raise ErroFonte(f"{tabela}: encolheu de {atual} para {n} linhas; mantendo a cópia anterior")
        velho = f"(SELECT {cols} FROM {tabela}{filtro})"
        alterados = con.execute(
            f"INSERT OR IGNORE INTO alterado(fonte, cve) "
            f"SELECT ?, cve FROM (SELECT {cols} FROM _novo EXCEPT SELECT * FROM {velho}) "
            f"UNION SELECT ?, cve FROM (SELECT * FROM {velho} EXCEPT SELECT {cols} FROM _novo)",
            (fonte, *args, fonte, *args),  # ordem dos ? no SQL acima
        ).rowcount
        con.execute(f"DELETE FROM {tabela}{filtro}", args)
        con.execute(f"INSERT OR REPLACE INTO {tabela}({cols}) SELECT {cols} FROM _novo")
        con.execute("DROP TABLE _novo")
    return {"linhas": n, "antes": atual, "alterados": alterados}
