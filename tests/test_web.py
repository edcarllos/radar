import io
import json

import pytest

from radar import coletor, config
from radar.web import app as webapp
from tests.test_coletor import fonte_kev, fonte_nvd
from tests.test_nvd import registro


def chamar(a, caminho, qs="", metodo="GET", **cab):
    out = {}

    def start(status, headers):
        out["status"], out["cab"] = status, headers

    env = {"REQUEST_METHOD": metodo, "PATH_INFO": caminho, "QUERY_STRING": qs, "wsgi.input": io.BytesIO(),
           **{f"HTTP_{k.upper()}": v for k, v in cab.items()}}
    corpo = b"".join(a(env, start))
    return int(out["status"].split()[0]), {k.lower(): v for k, v in out["cab"]}, corpo


@pytest.fixture
def app(tmp_path, monkeypatch):
    regs = [registro(f"CVE-2024-{i:04d}", mod=f"2026-01-{1 + i % 28:02d}T00:00:00.000") for i in range(1, 121)]
    regs[0]["cve"]["descriptions"][0]["value"] = "Remote code execution in openssl"
    def fonte_debian(con, _d):
        from radar import banco, cve
        from radar.fontes import debian
        banco.preparar(con, debian.ESQUEMA)
        con.executemany("INSERT INTO deb_estado VALUES(?,?,?,?,?,?,?)", [
            (cve.para_int("CVE-2024-0001"), "deb12", "openssl", "resolved", "high", "3.0.15-1~deb12u1", ""),
            (cve.para_int("CVE-2024-0002"), "deb12", "vim", "open", "low", "", ""),
        ])
        return {}

    c = coletor.Coletor(tmp_path, {"nvd": fonte_nvd(regs), "kev": fonte_kev(["CVE-2024-0001"]),
                                   "debian": fonte_debian})
    c.coletar("inicial")
    monkeypatch.setattr(config, "SERVE", tmp_path / "serve")
    monkeypatch.setattr(config, "CTL", tmp_path / "ctl")
    return webapp.App()


def test_paginas_basicas_e_cabecalhos(app):
    for caminho in ("/pt/", "/pt/cves", "/pt/cve/CVE-2024-0001", "/pt/sobre"):
        s, cab, corpo = chamar(app, caminho)
        assert s == 200, caminho
        assert "default-src 'self'" in cab["content-security-policy"]
        assert cab["x-content-type-options"] == "nosniff"
        assert "set-cookie" not in cab
        assert b"<script>" not in corpo and b"http://" not in corpo.split(b"<main")[0]
    s, cab, _ = chamar(app, "/")
    assert s == 301 and cab["location"] == "/pt/"


def test_sem_terceiros_no_html(app):
    _, _, corpo = chamar(app, "/pt/cve/CVE-2024-0001")
    html = corpo.decode()
    for marca in ('src="http', "src='http", 'href="//', "@import"):
        assert marca not in html
    assert 'rel="stylesheet" href="/static/' in html


def test_etag_e_304(app):
    s, cab, _ = chamar(app, "/pt/cves")
    assert s == 200 and cab["etag"]
    s, _, corpo = chamar(app, "/pt/cves", if_none_match=cab["etag"])
    assert s == 304 and corpo == b""


def test_parametros_fechados_e_canonicos(app):
    assert chamar(app, "/pt/cves", "xyz=1")[0] == 400
    assert chamar(app, "/pt/cves", "kev=1&kev=1")[0] == 400
    assert chamar(app, "/api/v1/cves", "epss=7")[0] == 400
    s, cab, _ = chamar(app, "/pt/cves", "ordem=recentes&kev=1")
    assert s == 301 and cab["location"] == "/pt/cves?kev=1&ordem=recentes"
    s, cab, _ = chamar(app, "/pt/cves", "ordem=prioridade")  # padrão sai da URL
    assert s == 301 and cab["location"] == "/pt/cves"


def test_busca_por_id_redireciona(app):
    s, cab, _ = chamar(app, "/pt/cves", "q=cve-2024-0005")
    assert s == 302 and cab["location"] == "/pt/cve/CVE-2024-0005"


def test_api_lista_paginacao_por_cursor(app):
    vistos, qs = [], "limite=50"
    while True:
        s, _, corpo = chamar(app, "/api/v1/cves", qs)
        assert s == 200
        d = json.loads(corpo)
        vistos += [x["id"] for x in d["itens"]]
        if not d["proxima"]:
            break
        from urllib.parse import urlencode
        qs = urlencode(sorted({"depois": d["proxima"], "limite": "50"}.items()))
    assert len(vistos) == len(set(vistos)) == 120
    assert d["total"] == 120


def test_api_busca_kev_e_detalhe(app):
    d = json.loads(chamar(app, "/api/v1/cves", "q=openssl")[2])
    assert [x["id"] for x in d["itens"]] == ["CVE-2024-0001"]
    d = json.loads(chamar(app, "/api/v1/cves", "kev=1")[2])
    assert d["total"] == 1 and d["itens"][0]["kev"] is True
    s, _, corpo = chamar(app, "/api/v1/cve/CVE-2024-0001")
    d = json.loads(corpo)
    assert s == 200 and d["kev"]["cve"] == "CVE-2024-0001" and d["decisao"]["rotulo"] == "sugestão do Radar"


def test_nao_encontrado_e_metodo(app):
    assert chamar(app, "/pt/cve/CVE-2099-9999")[0] == 404
    assert chamar(app, "/api/v1/cve/CVE-2099-9999")[0] == 404
    assert chamar(app, "/pt/nada")[0] == 404
    assert chamar(app, "/static/x/radar.css")[0] == 404
    assert chamar(app, "/pt/cves", metodo="POST")[0] == 405


def test_estaticos_com_hash(app):
    s, cab, _ = chamar(app, f"/static/{app.versao_estaticos}/radar.css")
    assert s == 200 and "immutable" in cab["cache-control"] and cab["content-type"].startswith("text/css")


def test_healthz_e_estado(app):
    s, cab, corpo = chamar(app, "/healthz")
    assert s == 200 and json.loads(corpo)["ok"] and cab["cache-control"] == "no-store"
    d = json.loads(chamar(app, "/api/v1/estado")[2])
    assert d["ultima_coleta"]["publicada"] and d["publicado"]["coleta"]


def test_sem_banco_publicado(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "SERVE", tmp_path)
    a = webapp.App()
    s, _, corpo = chamar(a, "/healthz")
    assert s == 200 and json.loads(corpo)["dados"] is False
    assert chamar(a, "/pt/")[0] == 503


def test_correcao_por_distro(app):
    d = json.loads(chamar(app, "/api/v1/cve/CVE-2024-0001")[2])
    deb = {x["rel"]: x for x in d["distros"]}["deb12"]
    assert deb["pior"] == {"rel": "deb12", "estado": "c", "versao": "3.0.15-1~deb12u1", "pacote": "openssl"}
    assert deb["url"] == "https://security-tracker.debian.org/tracker/CVE-2024-0001"
    s, _, corpo = chamar(app, "/pt/cve/CVE-2024-0001")
    assert s == 200 and "Debian 12 (bookworm)" in corpo.decode() and "3.0.15-1~deb12u1" in corpo.decode()
    d = json.loads(chamar(app, "/api/v1/cves", "distro=deb12&situacao=sem_correcao")[2])
    assert [x["id"] for x in d["itens"]] == ["CVE-2024-0002"]
    d = json.loads(chamar(app, "/api/v1/cves", "distro=deb12")[2])
    assert d["total"] == 2
    assert chamar(app, "/api/v1/cves", "distro=deb11")[0] == 400
    assert chamar(app, "/pt/cves", "situacao=talvez")[0] == 400
    assert chamar(app, "/pt/cves", "distro=deb12&situacao=corrigido")[0] == 200
