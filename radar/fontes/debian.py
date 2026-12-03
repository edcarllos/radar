"""Debian Security Tracker (tracker/data/json, cerca de 96 MB), lido em streaming um pacote por vez.

Guarda o estado bruto de cada (CVE, versão, pacote), inclusive "unimportant" e "not affected", que a v1
descartava: a página do CVE mostra tudo, e o código resumido da v1 é derivado na publicação.
"""

import re
from collections.abc import Iterator
from pathlib import Path

from .. import banco, cve, rede

URL = "https://security-tracker.debian.org/tracker/data/json"
RELEASES = {"bullseye": "deb11", "bookworm": "deb12", "trixie": "deb13"}
RE_PKG = re.compile(r"^[a-z0-9][a-z0-9+.-]{0,62}$")
MINIMO_RELATIVO = 0.95
LOTE = 20_000

ESQUEMA = """
CREATE TABLE IF NOT EXISTS deb_estado(
  cve INTEGER NOT NULL,
  release TEXT NOT NULL,
  pacote TEXT NOT NULL,
  status TEXT NOT NULL,     -- resolved | open | undetermined
  urgencia TEXT NOT NULL,   -- unimportant, low, medium, high, end-of-life, not yet assigned...
  versao TEXT NOT NULL,     -- fixed_version ("0" = não afetado)
  nodsa TEXT NOT NULL,
  PRIMARY KEY(cve, release, pacote)
) WITHOUT ROWID;
"""
COLUNAS = "cve, release, pacote, status, urgencia, versao, nodsa"


def ler(caminho: Path) -> Iterator[tuple]:
    import ijson

    with open(caminho, "rb") as f:
        for pkg, cves in ijson.kvitems(f, "", use_float=True):
            if not RE_PKG.match(pkg) or not isinstance(cves, dict):
                continue
            for cid, info in cves.items():
                try:
                    n = cve.para_int(cid)
                except ValueError:  # TEMP-xxxx: sem CVE ainda
                    continue
                for rel, r in ((info or {}).get("releases") or {}).items():
                    if rel in RELEASES and isinstance(r, dict):
                        yield (
                            n,
                            RELEASES[rel],
                            pkg,
                            str(r.get("status") or ""),
                            str(r.get("urgency") or ""),
                            str(r.get("fixed_version") or ""),
                            str(r.get("nodsa") or ""),
                        )


def atualizar(con, downloads: Path) -> dict:
    banco.preparar(con, ESQUEMA)
    arq = downloads / "debian.json"
    mudou = rede.baixar(URL, arq)
    atual = con.execute("SELECT count(*) FROM deb_estado").fetchone()[0]
    if not mudou and atual:
        return {"mudou": False, "linhas": atual}
    with banco.transacao(con):
        con.execute(f"CREATE TEMP TABLE deb_novo AS SELECT {COLUNAS} FROM deb_estado WHERE 0")
        n, lote = 0, []
        for linha in ler(arq):
            lote.append(linha)
            if len(lote) >= LOTE:
                con.executemany(f"INSERT INTO deb_novo VALUES({','.join('?' * 7)})", lote)
                n, lote = n + len(lote), []
        con.executemany(f"INSERT INTO deb_novo VALUES({','.join('?' * 7)})", lote)
        n += len(lote)
        if atual and n < MINIMO_RELATIVO * atual:
            raise rede.ErroFonte(f"Debian encolheu de {atual} para {n} linhas; mantendo a cópia anterior")
        alterados = con.execute(
            "INSERT OR IGNORE INTO alterado(fonte, cve) "
            f"SELECT 'debian', cve FROM (SELECT {COLUNAS} FROM deb_novo EXCEPT SELECT {COLUNAS} FROM deb_estado) "
            f"UNION SELECT 'debian', cve FROM (SELECT {COLUNAS} FROM deb_estado EXCEPT SELECT {COLUNAS} FROM deb_novo)"
        ).rowcount
        con.execute("DELETE FROM deb_estado")
        con.execute(f"INSERT INTO deb_estado SELECT {COLUNAS} FROM deb_novo ORDER BY cve, release, pacote")
        con.execute("DROP TABLE deb_novo")
    return {"mudou": True, "linhas": n, "alterados": alterados}
