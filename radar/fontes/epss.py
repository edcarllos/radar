"""EPSS da FIRST: CSV diário comprimido (cerca de 300 mil linhas), lido em streaming.

Só conta como "alterado" o CVE cuja nota mudou 0,01 ou mais ou que cruzou uma faixa de percentil;
as demais variações pequenas entram nas tabelas de consulta sem recalcular o resto do CVE.
"""

import gzip
from pathlib import Path

from .. import banco, cve, rede

URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
MINIMO_RELATIVO = 0.95
LOTE = 10_000
FAIXAS = (0.5, 0.9, 0.95, 0.99)

ESQUEMA = """
CREATE TABLE IF NOT EXISTS epss(
  cve INTEGER PRIMARY KEY,
  nota REAL NOT NULL,
  percentil REAL NOT NULL
);
"""


def _faixa(p: float) -> int:
    return sum(p >= f for f in FAIXAS)


def ler(caminho: Path):
    """Gera (cabeçalho, linhas em lotes). O cabeçalho traz a versão do modelo e a data da nota."""
    with gzip.open(caminho, "rt", encoding="utf-8") as f:
        primeira = f.readline().strip()
        cab = dict(p.split(":", 1) for p in primeira.lstrip("#").split(",") if ":" in p)
        if f.readline().strip() != "cve,epss,percentile":
            raise rede.ErroFonte("EPSS com colunas inesperadas")
        yield cab
        lote = []
        for linha in f:
            partes = linha.rstrip("\n").split(",")
            if len(partes) != 3:
                continue
            try:
                lote.append((cve.para_int(partes[0]), float(partes[1]), float(partes[2])))
            except ValueError:
                continue
            if len(lote) >= LOTE:
                yield lote
                lote = []
        if lote:
            yield lote


def atualizar(con, downloads: Path) -> dict:
    banco.preparar(con, ESQUEMA)
    con.create_function("faixa", 1, _faixa, deterministic=True)
    arq = downloads / "epss.csv.gz"
    mudou = rede.baixar(URL, arq)
    atual = con.execute("SELECT count(*) FROM epss").fetchone()[0]
    if not mudou and atual:
        return {"mudou": False, "linhas": atual}
    partes = ler(arq)
    cab = next(partes)
    with banco.transacao(con):
        con.execute("CREATE TEMP TABLE epss_novo(cve INTEGER PRIMARY KEY, nota REAL NOT NULL, percentil REAL NOT NULL)")
        n = 0
        for lote in partes:
            con.executemany("INSERT OR REPLACE INTO epss_novo VALUES(?,?,?)", lote)
            n += len(lote)
        if atual and n < MINIMO_RELATIVO * atual:
            raise rede.ErroFonte(f"EPSS encolheu de {atual} para {n} linhas; mantendo a cópia anterior")
        alterados = con.execute(
            "INSERT OR IGNORE INTO alterado(fonte, cve) SELECT 'epss', novo.cve FROM epss_novo novo "
            "LEFT JOIN epss velho USING(cve) WHERE velho.cve IS NULL OR abs(novo.nota - velho.nota) >= 0.01 "
            "OR faixa(novo.percentil) != faixa(velho.percentil)"
        ).rowcount
        if atual:
            con.execute(
                "INSERT INTO evento_pendente(fonte, tipo, cve, detalhe) SELECT 'epss', 'epss_subiu', novo.cve, "
                "printf('%.2f', novo.percentil) FROM epss_novo novo JOIN epss velho USING(cve) "
                "WHERE faixa(novo.percentil) > faixa(velho.percentil) AND faixa(novo.percentil) >= 2"
            )
        con.execute("DELETE FROM epss")
        con.execute("INSERT INTO epss SELECT * FROM epss_novo")
        con.execute("DROP TABLE epss_novo")
        banco.gravar_cursor(con, "epss.modelo", f"{cab.get('model_version', '')} {cab.get('score_date', '')}".strip())
    return {"mudou": True, "linhas": n, "alterados": alterados, "modelo": cab}
