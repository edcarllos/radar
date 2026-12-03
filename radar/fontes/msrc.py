"""Microsoft Security Update Guide: documentos CVRF mensais (API v3.0).

Extrai, para Windows Server 2016 a 2025, o KB e o build corrigido de cada CVE, e se a Microsoft marca
a falha como explorada. Só os meses cujo CurrentReleaseDate mudou são baixados de novo.

Nas entradas antigas o guia traz o KB mas não o build. Como na v1, o build desses KBs vem, por correspondência
exata de KB, das páginas de histórico de atualizações da Microsoft; KB sem correspondência fica sem estimativa.
Sem licença aberta declarada: o Radar usa só fatos (CVE, KB, build, link para o guia), com atribuição.
"""

import json
import re
from collections.abc import Iterator
from pathlib import Path

from .. import banco, cve, rede

LISTA = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
RE_WS = re.compile(r"^Windows Server (2016|2019|2022|2025)( \(Server Core installation\))?$")  # sem "23H2 Edition"
RE_ID = re.compile(r"^\d{4}-[A-Z][a-z]{2}$")
JSON = {"Accept": "application/json"}
LEITOR = "2"  # versão da regra de leitura do CVRF; mudar força reler todos os meses

ESQUEMA = """
CREATE TABLE IF NOT EXISTS ms_fix(
  cve INTEGER NOT NULL,
  versao TEXT NOT NULL,      -- 2016, 2019, 2022, 2025
  produto TEXT NOT NULL,     -- nome completo (ex.: "Windows Server 2022 (Server Core installation)")
  kb TEXT NOT NULL,
  build TEXT NOT NULL,
  explorado INTEGER NOT NULL,
  mes TEXT NOT NULL,
  subtipo TEXT NOT NULL DEFAULT '',  -- "Security Update" (a cumulativa); hotpatch e outras ficam de lado
  PRIMARY KEY(cve, produto, kb)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS ms_build(kb TEXT NOT NULL, major TEXT NOT NULL, build TEXT NOT NULL,
  PRIMARY KEY(kb, major)) WITHOUT ROWID;
"""
HISTORICO = (
    "windows-10-and-windows-server-2016-update-history-4acfbc84-a290-1b54-536a-1c0430e9f3fd",
    "windows-10-and-windows-server-2019-update-history-725fc2e1-4443-6831-a5ca-51ff5cbcb059",
    "windows-server-2022-update-history-e1caa597-00c5-4ab9-9f3e-8212fe80b2ee",
)
MAJORES = {"14393", "17763", "20348", "26100"}
RE_HIST = re.compile(r"KB(\d{6,8}) \(OS Builds? ([^)]{1,120})\)")
RE_NUM = re.compile(r"\b(\d{5})\.(\d{1,6})\b")


def _texto(x) -> str:
    return str((x or {}).get("Value") or "") if isinstance(x, dict) else str(x or "")


def linhas_doc(doc: dict, mes: str):
    produtos = {}
    for p in (doc.get("ProductTree") or {}).get("FullProductName") or []:
        m = RE_WS.match(p.get("Value", ""))
        if m:
            produtos[p.get("ProductID")] = (m[1], p["Value"])
    for v in doc.get("Vulnerability") or []:
        try:
            n = cve.para_int(v.get("CVE", ""))
        except ValueError:
            continue
        explorado = any("Exploited:Yes" in _texto(t.get("Description")) for t in v.get("Threats") or [])
        for r in v.get("Remediations") or []:
            if r.get("Type") != 2:  # 2 = Vendor Fix; 3 e 6 repetem o KB sem build e apagariam a linha boa
                continue
            kb = _texto(r.get("Description"))
            if not kb.isdigit():
                continue
            for pid in r.get("ProductID") or []:
                if pid in produtos:
                    versao, nome = produtos[pid]
                    yield (n, versao, nome, kb, str(r.get("FixedBuild") or ""), int(explorado), mes,
                           str(r.get("SubType") or ""))


def atualizar(con, downloads: Path) -> dict:
    banco.preparar(con, ESQUEMA)
    lista = rede.obter_json(LISTA, cabecalhos=JSON)
    docs = [d for d in (lista or {}).get("value", []) if RE_ID.match(str(d.get("ID", "")))]
    pasta = downloads / "msrc"
    pasta.mkdir(parents=True, exist_ok=True)
    vistos = json.loads(banco.ler_cursor(con, "msrc.versoes") or "{}")
    if banco.ler_cursor(con, "msrc.leitor") != LEITOR:
        vistos = {}  # regra de leitura mudou: relê todos os meses
    baixados = linhas = 0
    tamanho = 0
    for d in docs:
        mes = d["ID"]
        if vistos.get(mes) == d.get("CurrentReleaseDate"):
            continue
        arq = pasta / f"{mes}.json"
        rede.baixar(f"https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/{mes}", arq, cabecalhos=JSON, condicional=False)
        tamanho += arq.stat().st_size
        doc = json.loads(arq.read_bytes())
        novas = list(linhas_doc(doc, mes))
        with banco.transacao(con):
            antes = con.execute("SELECT cve FROM ms_fix WHERE mes=?", (mes,)).fetchall()
            con.executemany("INSERT OR IGNORE INTO alterado(fonte, cve) VALUES('msrc', ?)",
                            {(x[0],) for x in antes} | {(x[0],) for x in novas})
            con.execute("DELETE FROM ms_fix WHERE mes=?", (mes,))
            con.executemany("INSERT OR REPLACE INTO ms_fix VALUES(?,?,?,?,?,?,?,?)", novas)
            vistos[mes] = d.get("CurrentReleaseDate")
            banco.gravar_cursor(con, "msrc.versoes", json.dumps(vistos))
            banco.gravar_cursor(con, "msrc.leitor", LEITOR)
        baixados += 1
        linhas += len(novas)
    builds = _historico(con, pasta)
    com_build = con.execute("SELECT count(*) FROM ms_fix WHERE build != ''").fetchone()[0]
    total = con.execute("SELECT count(*) FROM ms_fix").fetchone()[0]
    return {"documentos": len(docs), "baixados": baixados, "linhas_novas": linhas, "linhas": total,
            "com_build": com_build, "mb_baixados": round(tamanho / 2**20, 1), "historico": builds}


def ler_historico(html: str) -> Iterator[tuple[str, str, str]]:
    """Pares (KB, build major, build completo) das páginas de histórico; em "OS Builds X and Y", vale o menor."""
    for kb, dentro in RE_HIST.findall(html):
        for maj, ubr in RE_NUM.findall(dentro):
            if maj in MAJORES:
                yield kb, maj, f"10.0.{maj}.{ubr}"


def _t(b: str) -> tuple[int, ...]:
    return tuple(int(x) for x in b.split("."))


def _historico(con, pasta: Path) -> dict:
    """O mapa KB -> build só cresce (um KB nunca muda de build). Página fora do ar não apaga nada."""
    novos, falhas = 0, 0
    for pg in HISTORICO:
        try:
            url = f"https://support.microsoft.com/en-us/topic/{pg}"
            html = rede.obter(url, tentativas=3).decode("utf-8", "replace")
        except rede.ErroFonte:
            falhas += 1
            continue
        with banco.transacao(con):
            for kb, maj, b in ler_historico(html):
                atual = con.execute("SELECT build FROM ms_build WHERE kb=? AND major=?", (kb, maj)).fetchone()
                if atual is None or _t(b) < _t(atual[0]):
                    novos += atual is None
                    con.execute("INSERT OR REPLACE INTO ms_build VALUES(?,?,?)", (kb, maj, b))
    total = con.execute("SELECT count(*) FROM ms_build").fetchone()[0]
    if falhas == len(HISTORICO) and not total:
        raise rede.ErroFonte("páginas de histórico de atualizações da Microsoft fora do ar")
    return {"pares": total, "novos": novos, "paginas_com_falha": falhas}
