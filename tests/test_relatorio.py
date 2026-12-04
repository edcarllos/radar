import json
import sqlite3
from datetime import date

from radar import cve, relatorio


def _bancos():
    con = sqlite3.connect(":memory:")
    con.executescript("""
    CREATE TABLE cve(cve INTEGER PRIMARY KEY, publicado TEXT, status TEXT, severidade TEXT, epss REAL);
    CREATE TABLE kev(cve INTEGER PRIMARY KEY, adicionado TEXT, ransomware TEXT, fornecedor TEXT, produto TEXT);
    CREATE TABLE cve_distro(cve INTEGER, rel TEXT, estado TEXT, versao TEXT, pacote TEXT);
    CREATE TABLE distro(cve INTEGER, rel TEXT, tipo TEXT, pacote TEXT, estado TEXT, versao TEXT, aviso TEXT);
    """)
    a, b, c = (cve.para_int(x) for x in ("CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"))
    con.executemany("INSERT INTO cve VALUES(?,?,?,?,?)", [(a, "2026-11-02", "Analyzed", "HIGH", 0.95),
                                                          (b, "2026-11-03", "Analyzed", "CRITICAL", 0.02),
                                                          (c, "2026-10-01", "Analyzed", "HIGH", 0.6)])
    con.executemany("INSERT INTO kev VALUES(?,?,?,?,?)", [(a, "2026-11-10", "Known", "Linux", "Kernel"),
                                                          (b, "2026-11-20", "Unknown", "OpenSSL", "OpenSSL"),
                                                          (c, "2026-10-05", "Unknown", "X", "Y")])
    con.executemany("INSERT INTO cve_distro VALUES(?,?,?,?,?)", [
        (a, "deb12", "c", "1.0", "linux"), (b, "deb12", "a", "", "openssl"), (a, "el9", "c", "1.1", "kernel"),
        (b, "u2404", "n", "", "openssl")])
    con.executemany("INSERT INTO distro VALUES(?,?,?,?,?,?,?)", [
        (a, "deb12", "src", "linux", "c", "1.0", "DSA-6000-1")])
    src = sqlite3.connect(":memory:")
    src.executescript("CREATE TABLE deb_aviso(aviso TEXT PRIMARY KEY, data TEXT);")
    src.execute("INSERT INTO deb_aviso VALUES('DSA-6000-1', '2026-11-14')")
    return con, src


def test_indicadores_do_mes():
    con, src = _bancos()
    r = relatorio.montar_mes(con, src, "2026-11", date(2026, 12, 3))
    assert not r["parcial"] and r["kev"]["total"] == 2 and r["kev"]["ransomware"] == 1
    assert r["nvd"]["publicados"] == 2
    deb = {x["rel"]: x for x in r["distros"]}["deb12"]
    # 1 corrigido (aviso 4 dias depois da entrada no KEV), 1 sem correção
    assert (deb["afetados"], deb["corrigidos"], deb["sem_correcao"], deb["ate7"], deb["mediana_dias"]) == (
        2, 1, 1, 1, 4)
    el9 = {x["rel"]: x for x in r["distros"]}["el9"]
    assert el9["corrigidos"] == 1 and el9["datados"] == 0  # RHEL: sem data do aviso
    assert "u2404" not in {x["rel"] for x in r["distros"]}  # não afetado não entra
    assert [k["cve"] for k in r["kev"]["lista"]] == ["CVE-2026-0001", "CVE-2026-0002"]


def test_meses_fechados_ficam_congelados():
    con, src = _bancos()
    novos = relatorio.publicar(con, src, None, date(2026, 12, 3))
    assert list(novos) == ["2026-11"]  # dezembro é parcial: não congela
    est = sqlite3.connect(":memory:")
    est.executescript(relatorio.ESQUEMA_ESTADO)
    congelado = dict(novos["2026-11"], kev={**novos["2026-11"]["kev"], "total": 99})
    est.execute("INSERT INTO relatorio VALUES('2026-11', '2026-12-01', ?)", (json.dumps(congelado),))
    con.execute("DROP TABLE relatorio")
    assert relatorio.publicar(con, src, est, date(2026, 12, 3)) == {}
    d = json.loads(con.execute("SELECT dados FROM relatorio WHERE mes='2026-11'").fetchone()[0])
    assert d["kev"]["total"] == 99
    assert relatorio.meses(date(2027, 1, 5)) == ["2026-11", "2026-12", "2027-01"]
