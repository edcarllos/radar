"""Microsoft Security Update Guide: documentos CVRF mensais (API v3.0).

Extrai, para Windows Server 2016 a 2025, o KB e o build corrigido de cada CVE, e se a Microsoft marca
a falha como explorada. Só os meses cujo CurrentReleaseDate mudou são baixados de novo.
"""

import json
import re
from pathlib import Path

from .. import banco, cve, rede

LISTA = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
RE_WS = re.compile(r"^Windows Server (2016|2019|2022|2025)\b")
RE_ID = re.compile(r"^\d{4}-[A-Z][a-z]{2}$")
JSON = {"Accept": "application/json"}

ESQUEMA = """
CREATE TABLE IF NOT EXISTS ms_fix(
  cve INTEGER NOT NULL,
  versao TEXT NOT NULL,      -- 2016, 2019, 2022, 2025
  produto TEXT NOT NULL,     -- nome completo (ex.: "Windows Server 2022 (Server Core installation)")
  kb TEXT NOT NULL,
  build TEXT NOT NULL,
  explorado INTEGER NOT NULL,
  mes TEXT NOT NULL,
  PRIMARY KEY(cve, produto, kb)
) WITHOUT ROWID;
"""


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
            kb = _texto(r.get("Description"))
            if not kb.isdigit():
                continue
            for pid in r.get("ProductID") or []:
                if pid in produtos:
                    versao, nome = produtos[pid]
                    yield (n, versao, nome, kb, str(r.get("FixedBuild") or ""), int(explorado), mes)


def atualizar(con, downloads: Path) -> dict:
    banco.preparar(con, ESQUEMA)
    lista = rede.obter_json(LISTA, cabecalhos=JSON)
    docs = [d for d in (lista or {}).get("value", []) if RE_ID.match(str(d.get("ID", "")))]
    pasta = downloads / "msrc"
    pasta.mkdir(parents=True, exist_ok=True)
    vistos = json.loads(banco.ler_cursor(con, "msrc.versoes") or "{}")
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
            con.execute("DELETE FROM ms_fix WHERE mes=?", (mes,))
            con.executemany("INSERT OR REPLACE INTO ms_fix VALUES(?,?,?,?,?,?,?)", novas)
            vistos[mes] = d.get("CurrentReleaseDate")
            banco.gravar_cursor(con, "msrc.versoes", json.dumps(vistos))
        baixados += 1
        linhas += len(novas)
    com_build = con.execute("SELECT count(*) FROM ms_fix WHERE build != ''").fetchone()[0]
    total = con.execute("SELECT count(*) FROM ms_fix").fetchone()[0]
    return {"documentos": len(docs), "baixados": baixados, "linhas_novas": linhas, "linhas": total,
            "com_build": com_build, "mb_baixados": round(tamanho / 2**20, 1)}
