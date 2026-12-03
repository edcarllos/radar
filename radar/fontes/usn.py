"""Avisos USN recentes da Ubuntu (`notices.json`), como na v1: as 16 páginas de 20 avisos mais novos.

O OVAL pode atrasar em relação aos avisos; a v1 juntava ao índice as versões corrigidas (pacotes-fonte) desses
320 avisos. O VEX da Canonical também traz os avisos, mas atrasa (dias) e não segue a mesma ordem; por isso a
janela vem daqui. Fonte leve (16 pedidos): roda em toda coleta, não só uma vez por dia.
"""

import contextlib
import re
import time

from .. import banco, cve, rede
from .ubuntu import RE_PKG, RE_VER, RELEASES

URL = "https://ubuntu.com/security/notices.json?limit=20&offset={offset}&order=newest"
PAGINAS = 16
RE_USN = re.compile(r"^USN-\d{3,5}-\d{1,2}$")

ESQUEMA = """
CREATE TABLE IF NOT EXISTS ubu_usn_recente(
  usn TEXT NOT NULL,
  publicado TEXT NOT NULL,
  release TEXT NOT NULL,
  pacote TEXT NOT NULL,
  versao TEXT NOT NULL,
  cve INTEGER NOT NULL,
  PRIMARY KEY(usn, release, pacote, versao, cve)
) WITHOUT ROWID;
-- os CVEs de cada aviso da janela, com ou sem pacote nas versões acompanhadas (os itens citam avisos: `cves_de`)
CREATE TABLE IF NOT EXISTS ubu_usn_aviso(usn TEXT NOT NULL, publicado TEXT NOT NULL, cve INTEGER NOT NULL,
  ordem INTEGER NOT NULL, PRIMARY KEY(usn, cve)) WITHOUT ROWID;
"""
COLUNAS = ("usn", "publicado", "release", "pacote", "versao", "cve")


def linhas_pagina(d: dict, vistos: set, avisos: list | None = None) -> list[tuple]:
    out = []
    for n in d.get("notices") or []:
        uid = str(n.get("id") or "")
        if not RE_USN.match(uid) or uid in vistos:
            continue
        vistos.add(uid)
        cves = []
        for c in n.get("cves_ids") or []:
            with contextlib.suppress(ValueError):
                cves.append(cve.para_int(str(c)))
        quando = str(n.get("published") or "")[:19]
        if avisos is not None:
            avisos.extend((uid, quando, c, i) for i, c in enumerate(cves))
        for cod, pacotes in (n.get("release_packages") or {}).items():
            rel = RELEASES.get(cod)
            if not rel:
                continue
            for p in pacotes or []:
                nome, ver = str(p.get("name") or ""), str(p.get("version") or "")
                if p.get("is_source") and RE_PKG.match(nome) and RE_VER.match(ver):
                    out.extend((uid, quando, rel, nome, ver, c) for c in cves)
    return out


def atualizar(con, _downloads, espera: float = 1.0) -> dict:
    banco.preparar(con, ESQUEMA)
    vistos: set = set()
    linhas: list = []
    avisos: list = []
    for i in range(PAGINAS):
        if i:
            time.sleep(espera)
        d = rede.obter_json(URL.format(offset=20 * i), cabecalhos={"Accept": "application/json"})
        linhas.extend(linhas_pagina(d if isinstance(d, dict) else {}, vistos, avisos))
    if len(vistos) < PAGINAS * 20 * 0.9:  # página vazia ou formato novo: fica a janela anterior
        raise rede.ErroFonte(f"notices.json da Ubuntu com só {len(vistos)} avisos")
    # a janela anda: o número de linhas varia muito (um aviso de kernel cita milhares de CVEs), sem trava de encolher
    r = banco.substituir(con, "ubu_usn_recente", COLUNAS, linhas, "usn", minimo=0)
    unicos = list({(a[0], a[2]): a for a in reversed(avisos)}.values())  # um CVE repetido no aviso: a 1ª posição
    banco.substituir(con, "ubu_usn_aviso", ("usn", "publicado", "cve", "ordem"), unicos, "usn", minimo=0)
    return {"avisos": len(vistos), **r}
