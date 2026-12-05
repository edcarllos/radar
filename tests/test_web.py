import io
import json
import re
from datetime import date

import pytest

from radar import coletor, config
from radar.web import app as webapp
from radar.web import textos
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


def preparar_dados(tmp_path):
    """Coleta e publica um conjunto pequeno de dados em `tmp_path` (também usado pelo teste no navegador)."""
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

    def fonte_curadoria(con, _d):
        from radar import banco
        from radar.fontes import curadoria
        banco.preparar(con, curadoria.ESQUEMA)
        itens_json = {"tecnologias": {"openssl": "OpenSSL"}, "itens": [{
            "id": "openssl-2026-01", "titulo": "OpenSSL: execução remota", "tecnologia": "openssl", "tipo": "pacote",
            "situacao": "urgente", "publicado_em": "2026-11-20", "cves": ["CVE-2024-0001"],
            "resumo": "Falha grave no OpenSSL.", "fontes": {"deb12": ["openssl"]},
            "mitigacao": ["Atualizar o pacote"], "como_verificar": "dpkg -l openssl"}]}
        with banco.transacao(con):
            for nome, d in (("itens.json", itens_json), ("criticidade.json", {"padrao": "alta"}),
                            ("categorias-kev.json", {})):
                con.execute("INSERT OR REPLACE INTO curadoria VALUES(?,?,?,?)", (nome, json.dumps(d), "-", "-"))
            con.execute("INSERT OR IGNORE INTO alterado(fonte, cve) VALUES('curadoria', 0)")
        return {}

    def fonte_nacionais(con, _d):
        from radar import banco
        from radar.fontes import nacionais
        banco.preparar(con, nacionais.ESQUEMA)
        with banco.transacao(con):
            nacionais._gravar(con, {"url": "https://www.gov.br/gsi/alerta-1", "fonte": "CTIR Gov",
                                    "data": date.today().isoformat(), "titulo": "Alerta OpenSSL",
                                    "cves": ["CVE-2024-0001"]}, "n/a", "-")
        return {}

    c = coletor.Coletor(tmp_path, {"nvd": fonte_nvd(regs), "kev": fonte_kev(["CVE-2024-0001"]),
                                   "debian": fonte_debian, "curadoria": fonte_curadoria,
                                   "nacionais": fonte_nacionais})
    c.coletar("inicial")


@pytest.fixture
def app(tmp_path, monkeypatch):
    preparar_dados(tmp_path)
    monkeypatch.setattr(config, "SERVE", tmp_path / "serve")
    monkeypatch.setattr(config, "CTL", tmp_path / "ctl")
    monkeypatch.setattr(config, "PEDIDOS", tmp_path / "pedidos")
    return webapp.App()


def test_paginas_basicas_e_cabecalhos(app):
    for caminho in ("/pt/", "/pt/cves", "/pt/cve/CVE-2024-0001", "/pt/sobre", "/pt/itens", "/pt/alertas",
                    "/pt/privacidade", "/pt/api", "/pt/conformidade", "/en/", "/en/sobre", "/en/item/openssl-2026-01",
                    "/pt/fontes", "/pt/item/openssl-2026-01"):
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


def test_itens_alertas_e_fontes(app):
    d = json.loads(chamar(app, "/api/v1/itens")[2])
    assert [x["id"] for x in d["itens"]] == ["openssl-2026-01"]
    x = d["itens"][0]
    # KEV no CVE: o item vira explorado; missão do item vem de criticidade.json (padrão "alta")
    assert x["situacao"] == "explorado" and x["decisao"]["missao"] == "alta"
    i = json.loads(chamar(app, "/api/v1/item/openssl-2026-01")[2])
    assert i["decisao"]["rotulo"] == "sugestão do Radar" and "revisao" not in i
    assert [a["url"] for a in i["alertas_nacionais"]] == ["https://www.gov.br/gsi/alerta-1"]
    assert chamar(app, "/api/v1/item/nada")[0] == 404 and chamar(app, "/pt/item/nada")[0] == 404
    _, _, corpo = chamar(app, "/pt/item/openssl-2026-01")
    html = corpo.decode()
    assert "OpenSSL: execução remota" in html and "Debian 12 (bookworm)" in html and "sugestão do Radar" in html
    assert "dpkg -l openssl" in html
    # filtros fechados e URL canônica
    assert chamar(app, "/pt/itens", "situacao=talvez")[0] == 400
    assert chamar(app, "/pt/itens", "tecnologia=nada")[0] == 400
    s, cab, _ = chamar(app, "/pt/itens", "tecnologia=openssl&situacao=explorado")
    assert s == 301 and cab["location"] == "/pt/itens?situacao=explorado&tecnologia=openssl"
    assert "openssl-2026-01" in chamar(app, "/pt/itens", "situacao=explorado")[2].decode()
    assert "openssl-2026-01" not in chamar(app, "/pt/itens", "situacao=urgente")[2].decode()
    # alertas: só título, data, CVEs e link
    a = json.loads(chamar(app, "/api/v1/alertas", "fonte=ctir")[2])["alertas"]
    assert a == [{"url": "https://www.gov.br/gsi/alerta-1", "fonte": "CTIR Gov", "data": date.today().isoformat(),
                  "titulo": "Alerta OpenSSL", "cves": ["CVE-2024-0001"], "assinatura": "n/a"}]
    assert json.loads(chamar(app, "/api/v1/alertas", "fonte=cais")[2])["alertas"] == []
    assert chamar(app, "/pt/alertas", "fonte=x")[0] == 400
    # alertas agrupados por mês, com o nome do mês nas duas línguas
    hoje = date.today()
    for lingua, mes in (("pt", "mes.titulo"), ("en", "mes.titulo")):
        t = textos.Textos(lingua)
        corpo = chamar(app, f"/{lingua}/alertas")[2].decode()
        assert f'id="mes-{hoje:%Y-%m}"' in corpo and t(mes, mes=t(f"mes.{hoje.month}"), ano=hoje.year) in corpo
    # contexto na página do CVE e na Hoje
    c = json.loads(chamar(app, "/api/v1/cve/CVE-2024-0001")[2])
    assert [x["id"] for x in c["itens"]] == ["openssl-2026-01"] and c["alertas"][0]["fonte"] == "CTIR Gov"
    assert c["decisao"]["missao"] == "alta"
    hoje = chamar(app, "/pt/")[2].decode()
    assert "/pt/item/openssl-2026-01" in hoje and "Alerta OpenSSL" in hoje
    # fontes: as que rodaram estão em dia, as que nunca rodaram aparecem sem coleta
    f = chamar(app, "/pt/fontes")[2].decode()
    assert "Em dia" in f and "Sem coleta ainda" in f and "CC0 1.0" in f


def _refresh(app, origem="http://radar.test", **cab):
    return chamar(app, "/api/v1/refresh", metodo="POST", host="radar.test", origin=origem,
                  x_radar_atualizar="1", **cab)


def test_atualizar_agora(app, tmp_path, monkeypatch):
    monkeypatch.setattr(config, "PEDIDOS", tmp_path / "pedidos")
    assert chamar(app, "/api/v1/refresh")[0] == 405
    # sem o cabeçalho próprio, de outra origem ou de outro site: 403
    assert chamar(app, "/api/v1/refresh", metodo="POST", host="radar.test", origin="http://radar.test")[0] == 403
    assert _refresh(app, origem="https://mal.example")[0] == 403
    assert _refresh(app, sec_fetch_site="cross-site")[0] == 403
    # a coleta inicial do fixture acabou agora: dentro da janela de 30 min
    s, cab, corpo = _refresh(app)
    assert s == 429 and int(cab["retry-after"]) > 1700 and json.loads(corpo)["resultado"] == "aguarde"
    assert not (tmp_path / "pedidos" / "atualizar.pedido").exists()


def test_atualizar_agora_um_pedido_so(app, tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    monkeypatch.setattr(config, "PEDIDOS", tmp_path / "pedidos")
    monkeypatch.setattr(webapp.App, "estado_coletor", staticmethod(lambda: {"ultima_coleta": {
        "fim": "2026-01-01T00:00:00Z"}}))
    with ThreadPoolExecutor(32) as ex:
        res = list(ex.map(lambda _: _refresh(app), range(100)))
    corpos = [json.loads(r[2])["resultado"] for r in res]
    assert corpos.count("pedido_aceito") == 1
    assert all(r[0] == 202 for r in res) and set(corpos) == {"pedido_aceito", "em_andamento"}
    assert (tmp_path / "pedidos" / "atualizar.pedido").exists()
    # o coletor consome o pedido: dentro da janela, o próximo recebe 429
    (tmp_path / "pedidos" / "atualizar.pedido").unlink()
    assert _refresh(app)[0] == 429
    e = json.loads(chamar(app, "/api/v1/estado")[2])["atualizar"]
    assert e["espera_s"] > 1700 and not e["na_fila"]


def test_i18n_chaves_iguais_e_usadas():
    import re
    from pathlib import Path
    pasta = Path(webapp.__file__).parent
    pt = json.loads((pasta / "i18n" / "pt.json").read_text(encoding="utf-8"))
    en = json.loads((pasta / "i18n" / "en.json").read_text(encoding="utf-8"))
    assert set(pt) == set(en)
    assert all(v.strip() for v in en.values())
    usadas = set()
    for arq in (pasta / "templates").glob("*.html"):
        usadas |= set(re.findall(r"(?<![\w.])t\('([a-z_.]+[a-z_])'[,)]", arq.read_text(encoding="utf-8")))
    assert usadas - set(pt) == set()


def test_paginas_em_ingles(app):
    s, _, corpo = chamar(app, "/en/item/openssl-2026-01")
    html = corpo.decode()
    assert s == 200 and '<html lang="en">' in html and "Curated text is in Portuguese only." in html
    assert 'lang="pt-BR">OpenSSL: execução remota' in html  # texto curado marcado como português
    assert 'href="/pt/item/openssl-2026-01"' in html  # troca de idioma na mesma página
    s, _, corpo = chamar(app, "/en/")
    assert s == 200 and "Update now" in corpo.decode() and "Atualizar agora" not in corpo.decode()
    s, cab, corpo = chamar(app, "/.well-known/security.txt")
    assert s == 200 and corpo.startswith(b"Contact: https://github.com/edcarllos/radar/security")


def test_downloads(app):
    import csv
    import gzip
    s, cab, corpo = chamar(app, "/downloads/cves.csv.gz")
    assert s == 200 and cab["content-type"] == "application/gzip" and int(cab["content-length"]) == len(corpo)
    linhas = list(csv.reader(io.StringIO(gzip.decompress(corpo).decode())))
    assert linhas[0][:3] == ["cve", "publicado", "status"] and len(linhas) == 121
    kev = list(csv.reader(io.StringIO(chamar(app, "/downloads/kev-distros.csv")[2].decode())))
    assert kev[1][:4] == ["CVE-2024-0001", kev[1][1], "deb12", "c"]
    itens = json.loads(chamar(app, "/downloads/itens.json")[2])["itens"]
    assert itens[0]["id"] == "openssl-2026-01" and "revisao" not in itens[0]
    assert b"not endorsed or certified by the NVD" in chamar(app, "/downloads/NOTICE.txt")[2]
    assert chamar(app, "/downloads/../serve.db")[0] == 404 and chamar(app, "/downloads/x.csv")[0] == 404
    assert chamar(app, "/downloads/cves.csv.gz", metodo="HEAD")[2] == b""


def test_feeds_atom(app, monkeypatch):
    import xml.etree.ElementTree as ET
    monkeypatch.setattr(config, "SITE", "https://radar.exemplo")
    ns = {"a": "http://www.w3.org/2005/Atom"}
    for nome in ("itens", "kev", "alertas"):
        s, cab, corpo = chamar(app, f"/pt/feeds/{nome}.atom", host="outro.host")
        assert s == 200 and cab["content-type"].startswith("application/atom+xml")
        raiz = ET.fromstring(corpo)
        entradas = raiz.findall("a:entry", ns)
        assert entradas, nome
        assert "outro.host" not in corpo.decode()  # links nunca vêm do Host
    raiz = ET.fromstring(chamar(app, "/en/feeds/itens.atom")[2])
    e = raiz.find("a:entry", ns)
    assert e.find("a:link", ns).get("href") == "https://radar.exemplo/en/item/openssl-2026-01"
    assert "Radar suggestion" in e.find("a:summary", ns).text
    assert chamar(app, "/pt/feeds/nada.atom")[0] == 404


def test_relatorio_e_exploradas(app):
    from datetime import date
    mes = date.today().strftime("%Y-%m")
    s, _, corpo = chamar(app, "/pt/relatorio")
    assert s == 200 and f"/pt/relatorio/{mes}" in corpo.decode() and "/pt/relatorio/2026-11" in corpo.decode()
    s, _, corpo = chamar(app, f"/pt/relatorio/{mes}")
    assert s == 200 and "parciais" in corpo.decode()
    d = json.loads(chamar(app, f"/api/v1/relatorio/{mes}")[2])
    assert d["parcial"] and d["mes"] == mes and "distros" in d
    assert chamar(app, "/pt/relatorio/1999-01")[0] == 404 and chamar(app, "/pt/relatorio/2026-13")[0] == 404
    s, _, corpo = chamar(app, "/pt/exploradas")
    html = corpo.decode()
    assert s == 200 and "CVE-2024-0001" in html and "estado-c" in html
    assert "CVE-2024-0001" in chamar(app, "/en/exploradas", "familia=debian")[2].decode()
    assert chamar(app, "/pt/exploradas", "pagina=1")[0] == 400  # a página 1 é a URL sem parâmetro
    assert chamar(app, "/pt/exploradas", "pagina=5")[0] == 404
    assert chamar(app, "/pt/exploradas", "familia=bsd")[0] == 400
    # versão corrigida visível na célula, não escondida em title; link para o catálogo inteiro
    tabela = html.split("<table", 1)[1].split("</table>", 1)[0]
    assert 'title="' not in tabela and "exploradas?todos=1" in html
    # por padrão só os CVEs que alguma versão lista: nenhuma versão do Windows lista o CVE-2024-0001
    assert "CVE-2024-0001" not in chamar(app, "/pt/exploradas", "familia=windows")[2].decode()
    assert "CVE-2024-0001" in chamar(app, "/pt/exploradas", "familia=windows&todos=1")[2].decode()
    assert chamar(app, "/pt/exploradas", "todos=0")[0] == 400
    s, cab, _ = chamar(app, "/pt/exploradas", "todos=1&familia=windows")
    assert s == 301 and cab["location"] == "/pt/exploradas?familia=windows&todos=1"


def test_status_de_operacao():
    from datetime import UTC, datetime

    from radar.web import status
    agora = datetime(2026, 12, 4, 12, tzinfo=UTC)
    est = {"pulso": "2026-12-04T11:59:40Z", "coletando": None, "fontes": [
        {"nome": "kev", "ultimo_ok": "2026-12-04T10:00:00Z", "erro": None},
        {"nome": "usn", "ultimo_ok": "2026-12-04T02:00:00Z", "erro": "ErroFonte: só 282 avisos"},
        {"nome": "debian", "ultimo_ok": "2026-12-03T08:00:00Z", "erro": None},
        {"nome": "redhat", "ultimo_ok": "2026-12-02T08:00:00Z", "erro": None}]}
    av = {a["chave"]: a["texto"] for a in status.avisos(est, agora)}
    assert set(av) == {"atraso-usn", "atraso-redhat"}  # debian é diária: 28 h ainda está no prazo
    assert "282 avisos" in av["atraso-usn"]
    est = {"pulso": "2026-12-04T11:30:00Z", "coletando": {"id": 9, "inicio": "2026-12-04T08:00:00Z",
                                                       "motivo": "agenda", "fonte": "nvd"}, "fontes": []}
    assert {a["chave"] for a in status.avisos(est, agora)} == {"sem-pulso", "presa-9"}
    est["coletando"]["motivo"] = "inicial"  # a carga inicial leva horas de propósito
    assert {a["chave"] for a in status.avisos(est, agora)} == {"sem-pulso"}


def test_rota_status(app):
    s, cab, corpo = chamar(app, "/api/v1/status")
    assert s == 200 and "no-store" in cab["cache-control"]
    assert set(json.loads(corpo)) == {"ok", "avisos"}


def test_nenhuma_chave_de_texto_crua_nas_paginas(app):
    """Chave sem texto vira o próprio nome (ex.: "prazo.vencido_n"). Varre as páginas do fixture, que incluem
    a faixa de fontes com problema, nas duas línguas, procurando qualquer chave conhecida no HTML."""
    import json
    from pathlib import Path
    chaves = json.loads((Path(__file__).parent.parent / "radar" / "web" / "i18n" / "pt.json").read_text("utf-8"))
    prefixos = sorted({k.split(".")[0] for k in chaves})
    padrao = re.compile(r">[^<]*\b(?:" + "|".join(prefixos) + r")\.[a-z_]+[^<]*<")
    for lingua in ("pt", "en"):
        for caminho in ("/", "/cves", "/cves?kev=1", "/cve/CVE-2024-0001", "/itens", "/item/openssl-2026-01",
                        "/alertas", "/fontes", "/exploradas", "/relatorio", "/sobre", "/nao-existe"):
            caminho, _, qs = caminho.partition("?")
            html = chamar(app, f"/{lingua}{caminho}", qs)[2].decode()
            assert padrao.findall(html.split("<main", 1)[1]) == [], (lingua, caminho)


def test_fontes_rotula_o_horario_do_coletor(app, monkeypatch):
    """O rótulo "horário de Brasília" aparece uma vez no parágrafo do coletor, com ou sem a frase da última coleta."""
    from radar.web.app import App

    def paragrafo(est):
        monkeypatch.setattr(App, "estado_coletor", staticmethod(lambda: dict(est)))
        m = chamar(app, "/pt/fontes")[2].decode().split("<main", 1)[1]
        return re.sub(r"\s+", " ", re.sub("<[^>]+>", "", re.search(r"</header>\s*(<p class=\"fontes-coletor\">.*?</p>)", m, re.S).group(1)))

    com = paragrafo({"ultima_coleta": {"fim": "2026-12-04T02:07:00Z"}, "proxima": "2026-12-04T03:59:00Z"})
    assert "03/12/2026 23:07 (horário de Brasília). Próxima pela agenda às 00:59." in com
    assert com.count("horário de Brasília") == 1
    sem = paragrafo({"coletando": {"id": 3}, "proxima": "2026-12-04T03:59:00Z"})
    assert sem.count("horário de Brasília") == 1 and sem.rstrip().endswith("(horário de Brasília).")


def _todas_as_paginas(a, qs: str) -> tuple[list[str], int, bool]:
    from urllib.parse import parse_qsl, urlencode
    vistos, atual = [], qs
    while True:
        s, _, corpo = chamar(a, "/api/v1/cves", atual)
        assert s == 200, (atual, corpo)
        d = json.loads(corpo)
        vistos += [x["id"] for x in d["itens"]]
        if not d["proxima"]:
            return vistos, d["total"], d["total_mais"]
        atual = urlencode(sorted({**dict(parse_qsl(qs)), "depois": d["proxima"]}.items()))


@pytest.fixture
def app_variado(tmp_path, monkeypatch):
    """300 CVEs com descrição, CWE, produto, nota, data e status variados (para comparar planos de consulta)."""
    regs = []
    for i in range(1, 301):
        r = registro(f"CVE-2024-{i:04d}", status="Rejected" if i % 13 == 0 else "Analyzed")
        c = r["cve"]
        c["published"] = f"20{20 + i % 6}-{1 + i % 12:02d}-{1 + i % 27:02d}T00:00:00.000"
        c["descriptions"][0]["value"] = ("remote code execution " if i % 3 else "sql injection ") + f"falha {i}"
        c["weaknesses"] = [{"type": "Primary", "description": [{"value": "CWE-79" if i % 2 else "CWE-89"}]}]
        c["configurations"] = [{"nodes": [{"cpeMatch": [
            {"vulnerable": True, "criteria": f"cpe:2.3:a:exemplo:{'produto' if i % 4 else 'raro'}:1.0:*:*:*:*:*:*:*"}]}]}]
        if i % 5:
            nota = (i * 7) % 100 / 10
            c["metrics"] = {"cvssMetricV31": [{"type": "Primary", "source": "nvd", "cvssData": {
                "baseScore": nota, "baseSeverity": "HIGH",
                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" if i % 7 == 0 else "CVSS:3.1/AV:L"}}]}
        regs.append(r)
    kevs = [f"CVE-2024-{i:04d}" for i in range(7, 301, 21)]

    def fonte_debian(con, _d):
        from radar import banco, cve
        from radar.fontes import debian
        banco.preparar(con, debian.ESQUEMA)
        con.executemany("INSERT INTO deb_estado VALUES(?,?,?,?,?,?,?)", [
            (cve.para_int(f"CVE-2024-{i:04d}"), "deb12", "pacote", "resolved" if i % 3 else "open", "high",
             "1.0-1" if i % 3 else "", "") for i in range(2, 301, 2)])
        return {}

    coletor.Coletor(tmp_path, {"nvd": fonte_nvd(regs), "kev": fonte_kev(kevs),
                               "debian": fonte_debian}).coletar("inicial")
    monkeypatch.setattr(config, "SERVE", tmp_path / "serve")
    monkeypatch.setattr(config, "CTL", tmp_path / "ctl")
    monkeypatch.setattr(config, "PEDIDOS", tmp_path / "pedidos")
    return webapp.App()


@pytest.mark.parametrize("qs", [
    "limite=7&q=remote", "limite=7&ordem=recentes&q=remote", "cwe=CWE-79&limite=7", "distro=deb12&limite=7",
    "distro=deb12&limite=7&situacao=sem_correcao", "limite=7&situacao=corrigido", "limite=7&ordem=cvss&q=remote",
    "limite=7&ordem=kev&q=remote", "limite=7&q=remote&rejeitados=1",
    "cwe=CWE-79&limite=7&q=remote", "kev=1&limite=7&q=remote", "limite=7&produto=exemplo%3Aproduto",
    "limite=7&produto=exemplo%3Araro", "limite=7&ordem=recentes&q=sql", "cwe=CWE-89&limite=7&ordem=cvss",
    "cwe=CWE-79&decisao=agir_agora&limite=7", "distro=deb12&kev=1&limite=3", "cwe=CWE-79&limite=3&ordem=kev",
])
def test_plano_adaptativo_nao_muda_o_resultado(app_variado, monkeypatch, qs):
    """Percorrer o índice da ordem e o atalho da contagem dão exatamente as mesmas páginas e o mesmo total."""
    from radar.web import consultas
    a = app_variado
    monkeypatch.setattr(consultas, "VARRER_MIN", 10**9)  # nunca percorre (o plano antigo)
    base = _todas_as_paginas(a, qs)
    assert base[0], "o filtro precisa trazer resultados para a comparação valer"
    monkeypatch.setattr(consultas, "VARRER_MIN", 0)  # sempre percorre o índice da ordem
    assert _todas_as_paginas(a, qs) == base
    monkeypatch.setattr(consultas, "LIMITE_CONTAGEM", 3)  # o atalho decide "3+" sem contar linha por linha
    _, total, mais = _todas_as_paginas(a, qs)
    assert (total, mais) == ((3, True) if base[1] > 3 else (base[1], False))


def test_atalho_da_contagem_so_com_um_conjunto():
    from radar.web import consultas
    assert consultas.sql_estimativa(consultas.ler("cwe=CWE-79"), 10)[2] == consultas.LIMITE_CONTAGEM + 11
    assert consultas.sql_estimativa(consultas.ler("cwe=CWE-79&rejeitados=1"), 10)[2] == consultas.LIMITE_CONTAGEM + 1
    for qs in ("cwe=CWE-79&kev=1", "cwe=CWE-79&q=x", "ordem=epss&q=x", "situacao=corrigido", "kev=1", "",
               "distro=deb12", "distro=deb12&situacao=corrigido"):
        assert consultas.sql_estimativa(consultas.ler(qs), 10) is None, qs
    assert consultas.so_conjuntos(consultas.ler("distro=deb12&ordem=recentes&q=x"))
    assert not consultas.so_conjuntos(consultas.ler("decisao=agir_agora&q=x"))
    sql = consultas.sql_lista(consultas.ler("ordem=recentes&q=x"), 10, varrer=True)[0]
    assert "INDEXED BY cve_pub" in sql and "+c.cve IN" in sql  # percorre o índice na ordem, sem skip-scan
    # conjunto junto de uma coluna com poucas linhas: o índice da coluna é o ponto de partida
    assert "+c.cve IN" in consultas.sql_lista(consultas.ler("cwe=CWE-79&kev=1"), 10)[0]
    assert "+c.cve IN" in consultas.sql_lista(consultas.ler("decisao=agir_agora&distro=u2404"), 10)[0]
    assert "+c.cve IN" not in consultas.sql_lista(consultas.ler("decisao=acompanhar&distro=u2404"), 10)[0]
    assert "+c.cve IN" not in consultas.sql_lista(consultas.ler("cwe=CWE-79"), 10)[0]
    # geração anterior aos índices novos: o conjunto continua sendo o ponto de partida
    velha = frozenset({"cve_prio", "cve_pub", "cve_epss", "cve_cvss", "cve_kev"})
    assert "+c.cve IN" not in consultas.sql_lista(consultas.ler("decisao=agir_agora&distro=u2404"), 10, indices=velha)[0]
    assert "+c.cve IN" not in consultas.sql_contagem(consultas.ler("distro=u2404&ransomware=1"), velha)[0]
    assert "+c.cve IN" in consultas.sql_lista(consultas.ler("cwe=CWE-79&kev=1"), 10, indices=velha)[0]
