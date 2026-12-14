import fcntl
import importlib.util
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from radar import banco, cve
from radar.fontes import nvd
from radar.web import status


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


def _utc(s):
    d = datetime.fromisoformat(s)
    return d if d.tzinfo else d.replace(tzinfo=UTC)


class NvdFalsa:
    """Responde como a API: só os registros com lastModified dentro da janela pedida, em páginas.
    Com `fora`, imita a NVD de 09/12/2026: totalResults 0 para qualquer janela."""

    def __init__(self, registros=(), por_pagina=2):
        self.registros, self.por_pagina = list(registros), por_pagina
        self.fora = False
        self.pedidos = 0
        self.janelas = []

    def pagina(self, **p):
        self.pedidos += 1
        i = p.get("startIndex", 0)
        if i == 0:
            self.janelas.append((p["lastModStartDate"], p["lastModEndDate"]))
        ini, fim = _utc(p["lastModStartDate"]), _utc(p["lastModEndDate"])
        achados = [] if self.fora else [r for r in self.registros if ini <= _utc(r["cve"]["lastModified"]) <= fim]
        return {"totalResults": len(achados), "vulnerabilities": achados[i:i + self.por_pagina]}


def _incremental(con, cli, agora):
    return nvd.incremental(con, cli, log=lambda _: None, agora=agora)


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
    banco.gravar_cursor(con, "nvd.modificado", "2026-01-01T00:00:00.000+00:00")
    regs = [registro(f"CVE-2026-{m:04d}", f"2026-{m:02d}-15T00:00:00.000") for m in range(1, 9)]
    regs.append(registro("CVE-2026-0030", "2026-08-30T00:00:00.000"))  # a última janela tem só 5 dias
    cli = NvdFalsa(regs)
    r = _incremental(con, cli, datetime(2026, 9, 1, tzinfo=UTC))
    assert len(cli.janelas) == 3
    assert cli.janelas[0][0] == "2025-12-31T23:00:00.000+00:00"
    assert cli.janelas[-1][1] == "2026-09-01T00:00:00.000+00:00"
    for a, b in cli.janelas:
        assert (datetime.fromisoformat(b) - datetime.fromisoformat(a)).days <= 119
    assert r["gravados"] == 9
    assert banco.ler_cursor(con, "nvd.modificado") == r["cursor"] == "2026-09-01T00:00:00.000+00:00"


def test_janela_vazia_nao_avanca_cursor(con):
    banco.gravar_cursor(con, "nvd.modificado", "2026-12-13T02:00:00.000+00:00")
    cli = NvdFalsa()
    r = _incremental(con, cli, datetime(2026, 12, 13, 4, tzinfo=UTC))
    assert cli.pedidos == 1  # pergunta vazia custa um pedido
    assert r["vistos"] == 0
    assert banco.ler_cursor(con, "nvd.modificado") == r["cursor"] == "2026-12-13T02:00:00.000+00:00"
    # a NVD estava só quieta: o primeiro registro novo leva o cursor até o fim da janela
    cli.registros.append(registro("CVE-2026-0001", "2026-12-13T05:00:00.000"))
    r = _incremental(con, cli, datetime(2026, 12, 13, 6, tzinfo=UTC))
    assert cli.janelas[-1] == ("2026-12-13T01:00:00.000+00:00", "2026-12-13T06:00:00.000+00:00")
    assert r["gravados"] == 1
    assert banco.ler_cursor(con, "nvd.modificado") == "2026-12-13T06:00:00.000+00:00"


def test_varias_janelas_cursor_para_na_primeira_vazia(con):
    banco.gravar_cursor(con, "nvd.modificado", "2026-01-01T00:00:00.000+00:00")
    cli = NvdFalsa([registro("CVE-2026-0001", "2026-02-01T00:00:00.000"),    # 1ª janela
                    registro("CVE-2026-0003", "2026-08-30T00:00:00.000")])   # 3ª janela; a 2ª fica vazia
    r = _incremental(con, cli, datetime(2026, 9, 1, tzinfo=UTC))
    assert len(cli.janelas) == 2  # parou na vazia: a 3ª nem foi pedida
    assert cli.janelas[1][1] == "2026-08-26T23:00:00.000+00:00"
    assert banco.ler_cursor(con, "nvd.modificado") == r["cursor"] == cli.janelas[0][1] == (
        "2026-04-29T23:00:00.000+00:00")
    assert nvd.registro(con, "CVE-2026-0001") and nvd.registro(con, "CVE-2026-0003") is None


def test_nvd_vazia_por_horas_como_em_09_12(con):
    """09/12/2026: de 03:37Z a 17:39Z, 8 coletas seguidas com 0 registros; antes o cursor andava mesmo assim e os
    CVEs publicados ou modificados nesse período não vinham mais."""
    with banco.transacao(con):
        nvd.gravar(con, [registro("CVE-2026-0100", "2026-12-08T20:00:00.000", "Received")])
    banco.gravar_cursor(con, "nvd.modificado", "2026-12-09T01:37:00.000+00:00")  # última coleta com registros
    no_periodo = [registro(f"CVE-2026-{200 + h:04d}", f"2026-12-09T{h:02d}:10:00.000") for h in range(4, 18)]
    modificado = registro("CVE-2026-0100", "2026-12-09T10:00:00.000", "Analyzed")
    cli = NvdFalsa([*no_periodo, modificado])
    cli.fora = True
    coletas = [datetime(2026, 12, 9, h, 37, tzinfo=UTC) for h in (3, 5, 7, 9, 11, 13, 15)]
    coletas.append(datetime(2026, 12, 9, 17, 39, tzinfo=UTC))
    for quando in coletas:
        r = _incremental(con, cli, quando)
        assert r["vistos"] == 0
        assert banco.ler_cursor(con, "nvd.modificado") == "2026-12-09T01:37:00.000+00:00"
    assert cli.pedidos == 8
    # o vigia do servidor já sabe: a fonte "dá certo" a cada coleta, mas o cursor está parado há 16 h
    est = {"pulso": "2026-12-09T17:40:00Z",
           "fontes": [{"nome": "nvd", "ultimo_ok": "2026-12-09T17:39:00Z", "erro": None, "info": r}]}
    assert [a["texto"] for a in status.avisos(est, datetime(2026, 12, 9, 17, 40, tzinfo=UTC))] == [
        "fonte nvd sem registros novos há 16 h"]

    cli.fora = False  # a NVD volta, com o que mudou durante o período vazio
    r = _incremental(con, cli, datetime(2026, 12, 9, 19, 39, tzinfo=UTC))
    assert cli.janelas[-1] == ("2026-12-09T00:37:00.000+00:00", "2026-12-09T19:39:00.000+00:00")
    assert r["vistos"] == r["gravados"] == len(no_periodo) + 1
    for reg in no_periodo:
        assert nvd.registro(con, reg["cve"]["id"])
    assert nvd.registro(con, "CVE-2026-0100")["vulnStatus"] == "Analyzed"
    assert banco.ler_cursor(con, "nvd.modificado") == "2026-12-09T19:39:00.000+00:00"
    est = {"pulso": "2026-12-09T19:40:00Z",
           "fontes": [{"nome": "nvd", "ultimo_ok": "2026-12-09T19:39:00Z", "erro": None, "info": r}]}
    assert status.avisos(est, datetime(2026, 12, 9, 19, 40, tzinfo=UTC)) == []


def test_status_avisa_cursor_da_nvd_parado():
    agora = datetime(2026, 12, 13, 12, tzinfo=UTC)

    def est(cursor, ultimo_ok="2026-12-13T11:00:00Z", **extra):
        info = {"vistos": 0} if cursor is None else {"vistos": 0, "cursor": cursor}
        return {"pulso": "2026-12-13T11:59:00Z",
                "fontes": [{"nome": "nvd", "ultimo_ok": ultimo_ok, "erro": None, "info": info, **extra}]}

    assert status.avisos(est("2026-12-13T02:30:00.000+00:00"), agora) == []  # 9,5 h: ainda no prazo
    assert status.avisos(est("2026-12-13T01:30:00.000+00:00"), agora) == [  # 10,5 h
        {"chave": "parada-nvd", "texto": "fonte nvd sem registros novos há 10 h"}]
    assert status.avisos(est(None), agora) == []  # estado de antes desta versão, sem o cursor
    sem_info = est(None)
    del sem_info["fontes"][0]["info"]
    assert status.avisos(sem_info, agora) == []
    # com a fonte falhando, o cursor envelhece junto: só o aviso de atraso, que traz o erro
    av = status.avisos(est("2026-12-13T00:00:00.000+00:00", "2026-12-13T00:00:00Z", erro="ErroFonte: 503"), agora)
    assert [a["chave"] for a in av] == ["atraso-nvd"]
    # outra fonte com algo chamado "cursor" não entra nessa conta
    outra = est("2026-12-12T20:00:00.000+00:00")  # 16 h
    outra["fontes"][0]["nome"] = "kev"
    assert status.avisos(outra, agora) == []


def _ferramenta():
    caminho = Path(__file__).resolve().parent.parent / "ferramentas" / "recuar_nvd.py"
    spec = importlib.util.spec_from_file_location("recuar_nvd", caminho)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_ferramenta_recua_o_cursor_respeitando_a_trava(tmp_path):
    recuar = _ferramenta().recuar
    fontes_db, ctl = tmp_path / "src" / "sources.db", tmp_path / "ctl"
    ctl.mkdir()
    con = banco.abrir(fontes_db)
    banco.preparar(con, nvd.ESQUEMA)
    banco.gravar_cursor(con, "nvd.modificado", "2026-12-09T17:39:00.000+00:00")

    with open(ctl / "coleta.trava", "w") as coleta:  # uma coleta em andamento segura a trava
        fcntl.flock(coleta, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert recuar(fontes_db, ctl, "2026-12-09T02:00:00Z") == 1
        assert banco.ler_cursor(con, "nvd.modificado") == "2026-12-09T17:39:00.000+00:00"

    assert recuar(fontes_db, ctl, "2026-12-09T02:00:00") == 2  # sem fuso
    assert recuar(fontes_db, ctl, "ontem") == 2
    assert recuar(fontes_db, ctl, "2026-12-10T00:00:00Z") == 1  # não avança
    assert recuar(tmp_path / "nada.db", ctl, "2026-12-09T02:00:00Z") == 2
    assert not (tmp_path / "nada.db").exists()
    assert banco.ler_cursor(con, "nvd.modificado") == "2026-12-09T17:39:00.000+00:00"

    assert recuar(fontes_db, ctl, "2026-12-09T02:00:00Z") == 0
    assert banco.ler_cursor(con, "nvd.modificado") == "2026-12-09T02:00:00.000+00:00"
    with open(ctl / "coleta.trava", "w") as coleta:  # soltou a trava: a coleta seguinte pega
        fcntl.flock(coleta, fcntl.LOCK_EX | fcntl.LOCK_NB)

    # a próxima coleta pergunta desde 01:00Z (1 h de sobreposição) e traz o que mudou no período vazio
    cli = NvdFalsa([registro("CVE-2026-0201", "2026-12-09T03:00:00.000"),
                    registro("CVE-2026-0202", "2026-12-09T16:00:00.000")])
    r = _incremental(con, cli, datetime(2026, 12, 14, 10, tzinfo=UTC))
    assert cli.janelas == [("2026-12-09T01:00:00.000+00:00", "2026-12-14T10:00:00.000+00:00")]
    assert r["gravados"] == 2

    banco.gravar_cursor(con, "nvd.carga", '{"inicio": "2026-12-14T10:00:00Z", "indice": 2000}')
    assert recuar(fontes_db, ctl, "2026-12-09T02:00:00Z") == 1  # carga completa em andamento: não mexe
    assert banco.ler_cursor(con, "nvd.modificado") == "2026-12-14T10:00:00.000+00:00"
