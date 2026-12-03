"""Avisos de segurança do Debian (DSA e DLA): as listas `data/DSA/list` e `data/DLA/list` do security-tracker.

Dão, por aviso, os CVEs e a versão publicada por (versão do Debian, pacote). A v1 usava isso para:
- os CVEs dos itens curados citados por aviso (`cves_de`);
- o piso da versão mínima de um pacote (a versão que o aviso publicou);
- o aviso de uma versão corrigida (DSA/DLA na linha do pacote).
A ordem do arquivo importa: na v1, a última linha lida (aviso mais antigo) vencia no mapa (versão -> aviso).
"""

import re
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path

from .. import banco, cve, rede

BASE = "https://salsa.debian.org/security-tracker-team/security-tracker/-/raw/master/data/{tipo}/list"
RE_CAB = re.compile(r"^\[(\d+ \w+ \d{4})\] (D[SL]A-\d+-\d+) ")
RE_CVES = re.compile(r"^\s+\{(.*)\}")
RE_PKG = re.compile(r"^\s+\[(\w+)\] - (\S+) (\S+)")

ESQUEMA = """
CREATE TABLE IF NOT EXISTS deb_aviso(
  aviso TEXT PRIMARY KEY,
  data TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS deb_aviso_cve(aviso TEXT NOT NULL, cve INTEGER NOT NULL, ordem INTEGER NOT NULL,
  PRIMARY KEY(aviso, cve)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS deb_aviso_pacote(
  aviso TEXT NOT NULL,
  codinome TEXT NOT NULL,
  pacote TEXT NOT NULL,
  versao TEXT NOT NULL,
  ordem INTEGER NOT NULL,   -- posição na leitura (DSA e depois DLA, na ordem do arquivo): a maior vence, como na v1
  PRIMARY KEY(aviso, codinome, pacote, versao)
) WITHOUT ROWID;
"""


def ler(texto: str, inicio: int = 0) -> Iterator[tuple]:
    """Gera ("a", aviso, data) | ("c", aviso, cve_int, ordem) | ("p", aviso, codinome, pacote, versao, ordem)."""
    atual = None
    ordem = inicio
    for linha in texto.splitlines():
        ordem += 1
        m = RE_CAB.match(linha)
        if m:
            atual = m[2]
            try:
                data = datetime.strptime(m[1], "%d %b %Y").strftime("%Y-%m-%d")
            except ValueError:
                data = ""
            yield ("a", atual, data)
            continue
        if not atual:
            continue
        m = RE_CVES.match(linha)
        if m:
            for i, c in enumerate(m[1].split()):
                try:
                    yield ("c", atual, cve.para_int(c), ordem * 1000 + i)  # a ordem dentro do aviso conta (v1)
                except ValueError:
                    continue
            continue
        m = RE_PKG.match(linha)
        if m:
            yield ("p", atual, m[1], m[2], m[3], ordem)


def atualizar(con, downloads: Path) -> dict:
    banco.preparar(con, ESQUEMA)
    mudou = False
    for tipo in ("DSA", "DLA"):
        mudou |= rede.baixar(BASE.format(tipo=tipo), downloads / f"debian-{tipo.lower()}-list.txt")
    if not mudou and con.execute("SELECT 1 FROM deb_aviso LIMIT 1").fetchone():
        return {"mudou": False}
    avisos, cves, pacotes = {}, {}, {}
    inicio = 0
    for tipo in ("DSA", "DLA"):
        texto = (downloads / f"debian-{tipo.lower()}-list.txt").read_text(encoding="utf-8", errors="replace")
        for x in ler(texto, inicio):
            if x[0] == "a":
                avisos[x[1]] = x[2]
            elif x[0] == "c":
                cves[(x[1], x[2])] = x[3]
            else:
                pacotes[x[1:5]] = x[5]
        inicio += 100_000_000
    if len(avisos) < 5000:
        raise rede.ErroFonte(f"listas DSA/DLA com só {len(avisos)} avisos")
    with banco.transacao(con):
        con.execute("DELETE FROM deb_aviso")
        con.execute("DELETE FROM deb_aviso_cve")
        con.execute("DELETE FROM deb_aviso_pacote")
        con.executemany("INSERT INTO deb_aviso VALUES(?,?)", avisos.items())
        con.executemany("INSERT INTO deb_aviso_cve VALUES(?,?,?)", ((a, c, o) for (a, c), o in cves.items()))
        con.executemany("INSERT INTO deb_aviso_pacote VALUES(?,?,?,?,?)", ((*k, o) for k, o in pacotes.items()))
        # os avisos ligam versão a CVE: na publicação, a linha do Debian ganha o DSA/DLA
        con.execute("INSERT OR IGNORE INTO alterado(fonte, cve) SELECT 'dsa', cve FROM deb_aviso_cve "
                    "WHERE aviso IN (SELECT aviso FROM deb_aviso ORDER BY data DESC LIMIT 50)")
    return {"mudou": True, "avisos": len(avisos), "cves": len(cves), "pacotes": len(pacotes)}
