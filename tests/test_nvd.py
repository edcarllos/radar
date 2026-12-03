import json

import pytest

from radar import banco, cve
from radar.fontes import nvd


def registro(cid, mod="2026-01-01T00:00:00.000", status="Analyzed"):
    return {"cve": {"id": cid, "published": "2025-01-01T00:00:00.000", "lastModified": mod, "vulnStatus": status,
                    "descriptions": [{"lang": "en", "value": "teste"}], "metrics": {}}}


class ClienteFalso:
    """Devolve páginas de uma lista fixa; pode falhar numa página para simular kill -9."""

    def __init__(self, registros, por_pagina=2, falhar_no_indice=None):
        self.registros, self.por_pagina, self.falhar = registros, por_pagina, falhar_no_indice
        self.pedidos = 0

    def pagina(self, **p):
        self.pedidos += 1
        i = p.get("startIndex", 0)
        if self.falhar is not None and i == self.falhar:
            raise RuntimeError("caiu")
        return {"totalResults": len(self.registros), "vulnerabilities": self.registros[i:i + self.por_pagina]}


@pytest.fixture
def con(tmp_path):
    c = banco.abrir(tmp_path / "s.db")
    banco.preparar(c, nvd.ESQUEMA)
    return c


def test_carga_retoma_depois_de_queda(con):
    regs = [registro(f"CVE-2024-{i:04d}") for i in range(1, 8)]
    with pytest.raises(RuntimeError):
        nvd.carga_completa(con, ClienteFalso(regs, falhar_no_indice=4))
    assert con.execute("SELECT count(*) FROM nvd_cve").fetchone()[0] == 4
    assert json.loads(banco.ler_cursor(con, "nvd.carga"))["indice"] == 4
    r = nvd.carga_completa(con, ClienteFalso(regs))
    assert r["gravados"] == 3
    assert con.execute("SELECT count(*) FROM nvd_cve").fetchone()[0] == 7
    assert banco.ler_cursor(con, "nvd.carga") is None
    assert banco.ler_cursor(con, "nvd.modificado")


def test_so_regrava_registro_mais_novo(con):
    with banco.transacao(con):
        assert nvd.gravar(con, [registro("CVE-2024-0001", "2026-02-01T00:00:00.000")]) == (1, 0)
    con.execute("DELETE FROM alterado")
    with banco.transacao(con):
        assert nvd.gravar(con, [registro("CVE-2024-0001", "2026-01-01T00:00:00.000", "Modified")]) == (0, 0)
        assert nvd.gravar(con, [registro("CVE-2024-0001", "2026-02-01T00:00:00.000")]) == (0, 0)
    assert con.execute("SELECT count(*) FROM alterado").fetchone()[0] == 0
    with banco.transacao(con):
        assert nvd.gravar(con, [registro("CVE-2024-0001", "2026-03-01T00:00:00.000", "Modified"),
                                registro("CVE-2024-ABCD")]) == (1, 1)
    assert nvd.registro(con, "CVE-2024-0001")["vulnStatus"] == "Modified"
    assert con.execute("SELECT cve FROM alterado").fetchall() == [(cve.para_int("CVE-2024-0001"),)]


def test_incremental_usa_janelas_de_ate_119_dias(con):
    from datetime import UTC, datetime

    banco.gravar_cursor(con, "nvd.modificado", "2026-01-01T00:00:00.000+00:00")
    janelas = []

    class Cli(ClienteFalso):
        def pagina(self, **p):
            janelas.append((p["lastModStartDate"], p["lastModEndDate"]))
            return {"totalResults": 0, "vulnerabilities": []}

    nvd.incremental(con, Cli([]), log=lambda _: None, agora=datetime(2026, 9, 1, tzinfo=UTC))
    assert janelas[0][0] == "2025-12-31T23:00:00.000+00:00"
    assert janelas[-1][1] == "2026-09-01T00:00:00.000+00:00"
    for a, b in janelas:
        assert (datetime.fromisoformat(b) - datetime.fromisoformat(a)).days <= 119
    assert banco.ler_cursor(con, "nvd.modificado") == "2026-09-01T00:00:00.000+00:00"
