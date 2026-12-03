"""Ubuntu: OVAL de CVEs da Canonical por versão LTS, lido em streaming (parser da v1).

Fase 0: mede o OVAL. O Ubuntu CVE Tracker (estados "needed", "deferred"...) e os USNs entram na fase 2.
"""

import bz2
import re
import xml.etree.ElementTree as ET  # noqa: S405 - arquivo oficial da Canonical, sem entidades externas no expat
from collections.abc import Iterator
from pathlib import Path

from .. import banco, cve, rede

URL = "https://security-metadata.canonical.com/oval/com.ubuntu.{codinome}.cve.oval.xml.bz2"
RELEASES = {"focal": "u2004", "jammy": "u2204", "noble": "u2404", "resolute": "u2604"}
NS = "{http://oval.mitre.org/XMLSchema/oval-definitions-5}"
RE_PKG = re.compile(r"^[a-z0-9][a-z0-9+.-]{0,62}$")
RE_VER = re.compile(r"^[0-9][0-9A-Za-z.+~:-]{0,80}$")
RX_SRC = re.compile(
    r"^(\S+) source package in (esm-\w+/)?\w+, (is affected and has been fixed|might be affected and may need fixing)"
    r"(?:\s*\(note: '([^']*)'\))?"
)
RX_KER = re.compile(r"^'(\S+)' kernel in \w+ was vulnerable but has been fixed \(note: '([^']*)'\)")

ESQUEMA = """
CREATE TABLE IF NOT EXISTS ubu_oval(
  cve INTEGER NOT NULL,
  release TEXT NOT NULL,
  pacote TEXT NOT NULL,
  estado TEXT NOT NULL,     -- c corrigido, p só Ubuntu Pro, u pode precisar de correção, k kernel corrigido
  versao TEXT NOT NULL,
  prioridade TEXT NOT NULL,
  PRIMARY KEY(cve, release, pacote)
) WITHOUT ROWID;
"""


def ler(caminho: Path, release: str) -> Iterator[tuple]:
    with bz2.open(caminho) as f:
        for _, el in ET.iterparse(f, events=("end",)):  # noqa: S314
            if el.tag != NS + "definition":
                continue
            cves = []
            for c in el.iter(NS + "cve"):
                try:
                    cves.append((cve.para_int((c.text or "").strip()), c.get("priority") or ""))
                except ValueError:
                    continue
            for cr in el.iter(NS + "criterion"):
                com = cr.get("comment", "")
                m = RX_SRC.match(com)
                if m and RE_PKG.match(m[1]):
                    if m[3].startswith("is affected and has been fixed"):
                        if not (m[4] and RE_VER.match(m[4])):
                            continue
                        estado, versao = ("p" if m[2] else "c"), m[4]
                    else:
                        estado, versao = "u", ""
                    for n, prio in cves:
                        yield (n, release, m[1], estado, versao, prio)
                    continue
                m = RX_KER.match(com)
                if m and RE_PKG.match(m[1]) and RE_VER.match(m[2]):
                    for n, prio in cves:
                        yield (n, release, m[1], "k", m[2], prio)
            el.clear()


def atualizar(con, downloads: Path) -> dict:
    banco.preparar(con, ESQUEMA)
    total = 0
    por_release = {}
    for codinome, rel in RELEASES.items():
        arq = downloads / f"ubuntu-{codinome}.oval.xml.bz2"
        mudou = rede.baixar(URL.format(codinome=codinome), arq)
        if not mudou and con.execute("SELECT 1 FROM ubu_oval WHERE release=? LIMIT 1", (rel,)).fetchone():
            continue
        with banco.transacao(con):
            con.execute("DELETE FROM ubu_oval WHERE release=?", (rel,))
            n = 0
            lote = []
            for linha in ler(arq, rel):
                lote.append(linha)
                if len(lote) >= 20_000:
                    con.executemany("INSERT OR REPLACE INTO ubu_oval VALUES(?,?,?,?,?,?)", lote)
                    n, lote = n + len(lote), []
            con.executemany("INSERT OR REPLACE INTO ubu_oval VALUES(?,?,?,?,?,?)", lote)
            n += len(lote)
        por_release[rel] = n
        total += n
    return {"linhas": total, "por_release": por_release}
