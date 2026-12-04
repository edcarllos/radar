import json

from radar import banco, coletor, cve
from radar.fontes import kev, nvd
from tests.test_nvd import registro


def fonte_nvd(regs):
    def f(con, _d):
        banco.preparar(con, nvd.ESQUEMA)
        with banco.transacao(con):
            g, _ = nvd.gravar(con, regs)
        return {"gravados": g}
    return f


def fonte_kev(ids):
    def f(con, _d):
        banco.preparar(con, kev.ESQUEMA)
        atual = con.execute("SELECT count(*) FROM kev").fetchone()[0]
        with banco.transacao(con):
            for i in ids:
                if not con.execute("SELECT 1 FROM kev WHERE cve=?", (cve.para_int(i),)).fetchone():
                    con.execute("INSERT INTO kev VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                                (cve.para_int(i), "v", "p", "n", "d", "2026-12-01", "2026-12-22", "Unknown", "a", "", "[]"))
                    con.execute("INSERT OR IGNORE INTO alterado VALUES('kev', ?)", (cve.para_int(i),))
                    if atual:
                        con.execute("INSERT INTO evento_pendente(fonte, tipo, cve) VALUES('kev','kev_entrou',?)",
                                    (cve.para_int(i),))
        return {}
    return f


def quebrada(_con, _d):
    raise RuntimeError("fonte fora do ar")


def test_coleta_publica_geracao_e_registra_falha(tmp_path):
    regs = [registro("CVE-2024-0001"), registro("CVE-2024-0002")]
    c = coletor.Coletor(tmp_path, {"nvd": fonte_nvd(regs), "kev": fonte_kev(["CVE-2024-0001"]), "x": quebrada})
    assert c.motivo() == "inicial"
    r = c.coletar("inicial")
    assert r["publicada"]["geracao"] == 1 and r["publicada"]["cves"] == 2
    assert "fonte fora do ar" in r["fontes"]["x"]["erro"]
    assert (tmp_path / "serve" / "atual").resolve().name == "gen-1"
    painel = json.loads((tmp_path / "ctl" / "estado.json").read_text())
    assert painel["coletando"] is None and painel["ultima_coleta"]["publicada"]
    assert {f["nome"]: f["erro"] for f in painel["fontes"]}["x"].startswith("RuntimeError")
    assert c.motivo() is None
    assert coletor.saude(tmp_path / "ctl")


def test_sem_mudanca_nao_publica_e_evento_vai_para_o_site(tmp_path):
    regs = [registro("CVE-2024-0001")]
    fontes = {"nvd": fonte_nvd(regs), "kev": fonte_kev([])}
    c = coletor.Coletor(tmp_path, fontes)
    c.coletar("inicial")
    fontes["kev"] = fonte_kev([])
    assert c.coletar("agenda")["publicada"] is None  # nada mudou
    banco.abrir(tmp_path / "src" / "sources.db").execute("SELECT 1")
    c.fontes = {"nvd": fonte_nvd(regs), "kev": fonte_kev(["CVE-2024-0001"])}
    c.coletar("agenda")  # primeira carga do KEV: sem evento
    c.fontes = {"nvd": fonte_nvd(regs), "kev": fonte_kev(["CVE-2024-0001", "CVE-2024-0002"])}
    r = c.coletar("pedido")
    assert r["publicada"]["geracao"] == 3
    serve = banco.abrir(tmp_path / "serve" / "atual" / "serve.db", leitura=True)
    assert serve.execute("SELECT tipo, cve FROM evento").fetchall() == [("kev_entrou", cve.para_int("CVE-2024-0002"))]
    assert sorted(p.name for p in (tmp_path / "serve").glob("gen-*")) == ["gen-2", "gen-3"]


def test_pedido_de_atualizacao_e_trava(tmp_path):
    c = coletor.Coletor(tmp_path, {})
    c.coletar("inicial")
    c.pedido.touch()
    assert c.motivo() == "pedido"
    import fcntl
    with open(tmp_path / "ctl" / "coleta.trava", "w") as t:
        fcntl.flock(t, fcntl.LOCK_EX)
        assert c.coletar("pedido") is None  # outra coleta em andamento
    assert c.coletar("pedido") is not None
    assert not c.pedido.exists()


def test_saude_sem_pulso(tmp_path):
    assert not coletor.saude(tmp_path)


def test_publicacao_morta_no_meio_nao_deixa_sobra(tmp_path, monkeypatch):
    from radar import publicar

    regs = [registro("CVE-2024-0001")]
    c = coletor.Coletor(tmp_path, {"nvd": fonte_nvd(regs)})
    c.coletar("inicial")  # gen-1 no ar
    serve = tmp_path / "serve"
    (serve / "gen-2").mkdir()  # sobra de um kill -9 durante a montagem
    (serve / "gen-2" / "serve.db").write_bytes(b"incompleto")
    c.fontes = {"nvd": fonte_nvd([registro("CVE-2024-0001", mod="2026-02-01T00:00:00.000")])}
    r = c.coletar("agenda")
    assert r["publicada"]["geracao"] == 2
    assert sorted(p.name for p in serve.glob("gen-*")) == ["gen-1", "gen-2"]
    assert (serve / "atual").resolve().name == "gen-2"
    assert (serve / "gen-2" / "serve.db").stat().st_size > 100

    # falha na montagem: a geração no ar continua e alterado fica para a próxima
    def quebra(*a, **k):
        raise RuntimeError("disco cheio")
    monkeypatch.setattr(publicar, "montar", quebra)
    c.fontes = {"nvd": fonte_nvd([registro("CVE-2024-0001", mod="2026-03-01T00:00:00.000")])}
    assert c.coletar("agenda")["publicada"] is None
    assert (serve / "atual").resolve().name == "gen-2"
    src = banco.abrir(tmp_path / "src" / "sources.db", leitura=True)
    assert src.execute("SELECT count(*) FROM alterado").fetchone()[0] == 1


def test_fontes_diarias_nao_rodam_no_pedido_nem_duas_vezes_no_dia(tmp_path, monkeypatch):
    chamadas = []

    def pesada(_con, _d):
        chamadas.append(1)
        return {}

    c = coletor.Coletor(tmp_path, {"nvd": fonte_nvd([registro("CVE-2024-0001")]), "debian": pesada})
    assert c.diarias == {"debian"}
    c.coletar("inicial")
    c.coletar("agenda")
    c.coletar("pedido")
    assert len(chamadas) == 1
    # 21 h depois, a agenda roda de novo
    from datetime import timedelta
    real = coletor._agora
    monkeypatch.setattr(coletor, "_agora", lambda: real() + timedelta(hours=21))
    c.coletar("pedido")
    assert len(chamadas) == 1
    c.coletar("agenda")
    assert len(chamadas) == 2


def test_fontes_lentas_ficam_fora_do_pedido(tmp_path):
    chamadas = []
    c = coletor.Coletor(tmp_path, {"nvd": fonte_nvd([registro("CVE-2024-0001")]),
                                   "usn": lambda _c, _d: chamadas.append("usn") or {}})
    c.coletar("pedido")
    assert chamadas == []
    c.coletar("agenda")
    assert chamadas == ["usn"]


def test_copia_do_estado_para_backup(tmp_path):
    import sqlite3
    c = coletor.Coletor(tmp_path, {"nvd": fonte_nvd([registro("CVE-2024-0001")])})
    c.coletar("inicial")
    copia = tmp_path / "backup" / "state.db"
    assert copia.exists() and not copia.with_suffix(".tmp").exists()
    con = sqlite3.connect(copia)
    assert con.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert con.execute("SELECT count(*) FROM coleta WHERE fim IS NOT NULL").fetchone()[0] == 1
