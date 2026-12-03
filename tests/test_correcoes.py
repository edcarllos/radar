import sqlite3

import pytest

from radar import banco, correcoes, cve
from radar.fontes import debian, msrc, redhat, ubuntu, usn

C = cve.para_int
A, B = C("CVE-2024-0001"), C("CVE-2024-0002")


@pytest.mark.parametrize("args,esperado", [
    (("resolved", "high", "1.2-1+deb12u1", ""), "c"), (("resolved", "low", "0", ""), "n"),
    (("resolved", "low", "", ""), None), (("open", "unimportant", "", ""), None),
    (("undetermined", "", "", ""), "t"), (("open", "low", "", "minor issue"), "d"),
    (("open", "end-of-life", "", ""), "d"), (("open", "high", "", ""), "a"),
])
def test_codigo_debian(args, esperado):
    assert correcoes.codigo_debian(*args) == esperado


@pytest.fixture
def fontes(tmp_path):
    src = banco.abrir(tmp_path / "s.db")
    banco.preparar(src, debian.ESQUEMA, ubuntu.ESQUEMA, usn.ESQUEMA, redhat.ESQUEMA, msrc.ESQUEMA)
    src.executemany("INSERT INTO deb_estado VALUES(?,?,?,?,?,?,?)", [
        (A, "deb12", "openssl", "resolved", "high", "3.0.15-1~deb12u1", ""),
        (A, "deb12", "openssl-ibmca", "open", "high", "", ""),       # a vence c (pior caso)
        (B, "deb12", "zlib", "open", "unimportant", "", ""),         # fora do índice
        (A, "deb13", "openssl", "resolved", "high", "0", ""),        # não afetado
    ])
    src.executemany("INSERT INTO ubu_oval VALUES(?,?,?,?,?,?)", [
        (A, "u2404", "P", "openssl", "c", "3.0.13-0ubuntu3.4"),
        (A, "u2404", "P", "vim", "u", "-"),
        (A, "u2404", "K", "linux-aws", "c", "6.8.0-1009.9"),
        (B, "u2404", "P", "curl", "u", "-"),
    ])
    src.executemany("INSERT INTO ubu_vex VALUES(?,?,?,?)", [(A, "u2404", "vim", "d"), (B, "u2404", "curl", "n")])
    src.executemany("INSERT INTO ubu_usn VALUES(?,?,?,?,?,?)", [  # VEX: só liga versão ao aviso
        ("USN-7000-1", "2026-11-30T00:00:00", "u2404", "openssl", "3.0.13-0ubuntu3.4", A),
        ("USN-6999-1", "2026-11-29T00:00:00", "u2404", "zlib", "1:1.3-1ubuntu1", B),  # não entra no índice
    ])
    src.executemany("INSERT INTO ubu_usn_recente VALUES(?,?,?,?,?,?)", [  # janela da v1: entra no índice
        ("USN-7001-1", "2026-12-01T00:00:00", "u2404", "openssl", "3.0.13-0ubuntu3.5", A),
    ])
    src.executemany("INSERT INTO rh_estado VALUES(?,?,?,?,?,?)", [
        (A, "9", "openssl", "c", "1:3.0.7-27.el9", "RHSA-2024:1"),
        (A, "9", "edk2", "c", "0:20240524-1.el9", "RHSA-2024:2"),
        (A, "9", "mingw-openssl", "a", "", ""),                      # ignorado (v1)
        (B, "9", "curl", "d", "", ""),
        (B, "8", "curl", "n", "", ""),
    ])
    src.executemany("INSERT INTO ms_fix VALUES(?,?,?,?,?,?,?,?)", [
        (A, "2022", "Windows Server 2022", "5044281", "10.0.20348.2762", 1, "2024-Oct", "Security Update"),
        (A, "2022", "Windows Server 2022", "5044999", "10.0.20348.2700", 1, "2024-Oct", "Security Hotpatch Update"),
        (A, "2019", "Windows Server 2019", "4601318", "", 0, "2021-Feb", "Security Update"),
        (B, "2016", "Windows Server 2016", "4500000", "", 0, "2019-Jan", "Security Update"),  # sem build conhecido
    ])
    src.execute("INSERT INTO ms_build VALUES('4601318', '17763', '10.0.17763.1757')")
    return src


def test_montar(fontes):
    con = sqlite3.connect(":memory:")
    contagem = correcoes.montar(fontes, con)
    pior = {(c, r): (e, v, p) for c, r, e, v, p in con.execute("SELECT * FROM cve_distro")}
    assert pior == {
        (A, "deb12"): ("a", "-", "openssl-ibmca"),
        (A, "u2404"): ("d", "-", "vim"),
        (B, "u2404"): ("t", "-", "curl"),  # VEX "não afetado" não é estado do UCT: fica em triagem, como na v1
        (A, "el9"): ("c", "1:3.0.7-27.el9", "openssl"),  # a maior versão entre os pacotes
        (B, "el9"): ("d", "-", "curl"),
        (A, "ws2022"): ("c", "10.0.20348.2762", "KB5044281"),  # só a cumulativa
        (A, "ws2019"): ("c", "10.0.17763.1757", "KB4601318"),  # build pelo histórico
    }
    linhas = con.execute("SELECT estado, versao, aviso FROM distro WHERE rel='u2404' AND pacote='openssl' "
                         "ORDER BY versao").fetchall()
    assert linhas == [("c", "3.0.13-0ubuntu3.4", "USN-7000-1"), ("c", "3.0.13-0ubuntu3.5", "USN-7001-1")]
    assert con.execute("SELECT estado FROM distro WHERE rel='deb13'").fetchall() == [("n",)]
    assert not con.execute("SELECT 1 FROM distro WHERE pacote='zlib' AND rel='u2404'").fetchall()
    assert contagem["el9"] == {"linhas": 3, "cves": 2}  # mingw-* fica de fora
