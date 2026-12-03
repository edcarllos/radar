"""Debian Security Tracker (tracker/data/json, cerca de 96 MB), lido em streaming um pacote por vez.

Guarda o estado bruto de cada (CVE, versão, pacote), inclusive "unimportant" e "not affected", que a v1
descartava: a página do CVE mostra tudo, e o código resumido da v1 é derivado na publicação.
Um par (pacote, CVE) sem nenhuma das versões acompanhadas vira uma linha com release "-".
"""

import re
from collections.abc import Iterator
from pathlib import Path

from .. import banco, cve, rede

URL = "https://security-tracker.debian.org/tracker/data/json"
RELEASES = {"bookworm": "deb12", "trixie": "deb13"}  # as mesmas da v1 (o 11 saiu do LTS em 08/2026)
RE_PKG = re.compile(r"^[a-z0-9][a-z0-9+.-]{0,62}$")
MINIMO_RELATIVO = 0.95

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
                algum = False
                for rel, r in ((info or {}).get("releases") or {}).items():
                    if rel in RELEASES and isinstance(r, dict):
                        algum = True
                        yield (
                            n,
                            RELEASES[rel],
                            pkg,
                            str(r.get("status") or ""),
                            str(r.get("urgency") or ""),
                            str(r.get("fixed_version") or ""),
                            str(r.get("nodsa") or ""),
                        )
                if not algum:
                    # o par existe, mas sem entrada nas versões acompanhadas: a v1 distinguia "não empacotado"
                    # (par conhecido) de "sem dado" (par ausente) nos itens curados
                    yield (n, "-", pkg, "", "", "", "")


def atualizar(con, downloads: Path) -> dict:
    banco.preparar(con, ESQUEMA)
    arq = downloads / "debian.json"
    mudou = rede.baixar(URL, arq)
    if not mudou and con.execute("SELECT 1 FROM deb_estado LIMIT 1").fetchone():
        return {"mudou": False}
    return {"mudou": True, **banco.substituir(con, "deb_estado", tuple(COLUNAS.split(", ")), ler(arq), "debian",
                                              minimo=MINIMO_RELATIVO)}
