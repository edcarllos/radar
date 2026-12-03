"""Catálogo KEV da CISA (CC0): baixado inteiro a cada coleta (cerca de 2 MB), com GET condicional."""

import json
from pathlib import Path

from .. import banco, cve, rede

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MINIMO_RELATIVO = 0.95  # o catálogo só cresce; uma queda grande indica arquivo truncado ou mudança de formato

ESQUEMA = """
CREATE TABLE IF NOT EXISTS kev(
  cve INTEGER PRIMARY KEY,
  fornecedor TEXT NOT NULL,
  produto TEXT NOT NULL,
  nome TEXT NOT NULL,
  descricao TEXT NOT NULL,
  adicionado TEXT NOT NULL,
  prazo TEXT NOT NULL,
  ransomware TEXT NOT NULL,
  acao TEXT NOT NULL,
  notas TEXT NOT NULL,
  cwes TEXT NOT NULL
);
"""
COLUNAS = "cve, fornecedor, produto, nome, descricao, adicionado, prazo, ransomware, acao, notas, cwes"


def ler(caminho: Path) -> list[tuple]:
    d = json.loads(caminho.read_bytes())
    vulns = d.get("vulnerabilities") if isinstance(d, dict) else None
    if not isinstance(vulns, list):
        raise rede.ErroFonte("KEV sem a lista 'vulnerabilities'")
    linhas = {}
    for v in vulns:
        try:
            n = cve.para_int(v.get("cveID", ""))
        except ValueError:
            continue
        linhas[n] = (
            n,
            str(v.get("vendorProject", "")),
            str(v.get("product", "")),
            str(v.get("vulnerabilityName", "")),
            str(v.get("shortDescription", "")),
            str(v.get("dateAdded", "")),
            str(v.get("dueDate", "")),
            str(v.get("knownRansomwareCampaignUse", "")),
            str(v.get("requiredAction", "")),
            str(v.get("notes", "")),
            json.dumps(v.get("cwes") or [], ensure_ascii=False),
        )
    return list(linhas.values())


def atualizar(con, downloads: Path) -> dict:
    banco.preparar(con, ESQUEMA)
    arq = downloads / "kev.json"
    mudou = rede.baixar(URL, arq)
    atual = con.execute("SELECT count(*) FROM kev").fetchone()[0]
    if not mudou and atual:
        return {"mudou": False, "linhas": atual}
    linhas = ler(arq)
    if atual and len(linhas) < MINIMO_RELATIVO * atual:
        raise rede.ErroFonte(f"KEV encolheu de {atual} para {len(linhas)} entradas; mantendo a cópia anterior")
    with banco.transacao(con):
        con.execute(f"CREATE TEMP TABLE kev_novo AS SELECT {COLUNAS} FROM kev WHERE 0")
        con.executemany(f"INSERT INTO kev_novo({COLUNAS}) VALUES({','.join('?' * 11)})", linhas)
        alterados = con.execute(
            "INSERT OR IGNORE INTO alterado(fonte, cve) "
            f"SELECT 'kev', cve FROM (SELECT {COLUNAS} FROM kev_novo EXCEPT SELECT {COLUNAS} FROM kev) "
            "UNION SELECT 'kev', cve FROM kev WHERE cve NOT IN (SELECT cve FROM kev_novo)"
        ).rowcount
        if atual:  # na primeira carga não há "novidade"
            con.execute(
                "INSERT INTO evento_pendente(fonte, tipo, cve, detalhe) SELECT 'kev', 'kev_entrou', cve, adicionado "
                "FROM kev_novo WHERE cve NOT IN (SELECT cve FROM kev)"
            )
            con.execute(
                "INSERT INTO evento_pendente(fonte, tipo, cve) SELECT 'kev', 'kev_saiu', cve FROM kev "
                "WHERE cve NOT IN (SELECT cve FROM kev_novo)"
            )
            con.execute(
                "INSERT INTO evento_pendente(fonte, tipo, cve) SELECT 'kev', 'ransomware', n.cve FROM kev_novo n "
                "JOIN kev v USING(cve) WHERE n.ransomware = 'Known' AND v.ransomware != 'Known'"
            )
        con.execute("DELETE FROM kev")
        con.execute(f"INSERT INTO kev({COLUNAS}) SELECT {COLUNAS} FROM kev_novo")
        con.execute("DROP TABLE kev_novo")
    return {"mudou": True, "linhas": len(linhas), "alterados": alterados}
