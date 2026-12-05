import json

import pytest

from radar import banco, cve, itens
from radar.fontes import curadoria, debian, dsa, kev, nacionais, nvd, redhat, ubuntu_cve, usn

C = cve.para_int


def test_dsa_ler():
    texto = ("[02 Dec 2026] DSA-6700-1 php8.2 - security update\n"
             "\t{CVE-2026-0002 CVE-2026-0001}\n"
             "\t[bookworm] - php8.2 8.2.36-1~deb12u1\n"
             "[01 Dec 2026] DSA-6699-1 curl - security update\n"
             "\tNOTE: sem CVE\n")
    x = list(dsa.ler(texto))
    assert x[0] == ("a", "DSA-6700-1", "2026-12-02")
    assert [y[2] for y in x if y[0] == "c"] == [C("CVE-2026-0002"), C("CVE-2026-0001")]
    cs = [y for y in x if y[0] == "c"]
    assert cs[0][3] < cs[1][3]  # a ordem dentro do aviso fica guardada
    assert x[3][:5] == ("p", "DSA-6700-1", "bookworm", "php8.2", "8.2.36-1~deb12u1")
    assert x[-1] == ("a", "DSA-6699-1", "2026-12-01")


def test_curadoria_validar():
    ok = {"tecnologias": {"php": "PHP"}, "itens": [
        {"id": "php-1", "tecnologia": "php", "tipo": "pacote", "situacao": "urgente", "fontes": {"deb12": ["php8.2"]}}]}
    assert curadoria.validar_itens(ok) == []
    ruim = {"tecnologias": {"php": "PHP"}, "itens": [
        {"id": "a", "tecnologia": "x", "tipo": "pacote", "situacao": "urgente"},
        {"id": "a", "tecnologia": "php", "tipo": "outro", "situacao": "y", "fontes": {"deb11": []},
         "nvd": {"regex": "("}}]}
    erros = curadoria.validar_itens(ruim)
    assert len(erros) == 6


def test_cais_e_ctir():
    txt = ("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n"
           "CAIS-Alerta 19/11/2026: Vulnerabilidade crítica no NGINX\n\nPrezados,\n\nTexto CVE-2026-123007.\n"
           "-----BEGIN PGP SIGNATURE-----\nxx CVE-2026-9999999\n")
    a = nacionais.ler_cais(txt, "https://plataforma.rnp.br/arquivos/documents/CAIS-Alerta%2019_11_2026_%20x.txt")
    assert a == {"fonte": "CAIS/RNP", "data": "2026-11-19", "titulo": "Vulnerabilidade crítica no NGINX",
                 "cves": ["CVE-2026-123007"], "url": a["url"]}
    assert "resumo" not in a
    pag = ('<h1 class="documentFirstHeading">ALERTA 102/2026</h1><p class="documentDescription">Brotli</p>'
           '"dateModified": "2026-10-28T10:00"<div id="content">CVE-2026-111497</div>'
           '<div id="viewlet-below-content">CVE-2020-0001</div>')
    u = "https://www.gov.br/gsi/pt-br/assuntos/ctir/alertas/2026/alerta-102-2026"
    assert nacionais.ler_ctir(pag, u) == {"fonte": "CTIR Gov", "data": "2026-10-28", "titulo": "ALERTA 102/2026: Brotli",
                                          "cves": ["CVE-2026-111497"], "url": u}
    assert nacionais.links_ctir(f'<a href="{u}">x</a><a href="{u}">y</a>') == [u]


def test_cais_assinatura_sem_dados():
    assert nacionais.verificar_cais(b"nada assinado") in ("falha", "sem-gpg")


# Amostras sintéticas: só a forma do que o CAIS publica, sem o texto dos alertas.
ARQ = "https://plataforma.rnp.br/arquivos/documents/CAIS-Alerta%2026_11_2026_%20Vulnerabilidade%20cr%C3%ADtica%20"
U_SEM = ARQ + "CVE-2026-0001%20no%20Navegador.txt?VersionId=v1"
LISTA = ('<div class="artigoslist alertadocaislist"><p id="artigostitulo">CAIS-Alerta 26/11/2026: Vulnerabilidade '
         f'CVE-2026-0001 no Navegador</p><p id="artigosdownload"><a href="{U_SEM}">baixar txt</a></p></div>'
         '<div class="artigoslist alertadocaislist"><p id="artigostitulo">CAIS-Alerta 13/07/2026: Sem link</p></div>')
SO_ASSINATURA = b"\x89\x02\x4f\x04\x00\x01\x08\x00" + bytes(range(256)) * 2


def test_cais_arquivo_so_com_a_assinatura():
    assert nacionais.so_assinatura(SO_ASSINATURA) and nacionais.so_assinatura(b"\xc2\xc1\x4f")
    assert nacionais.so_assinatura(b"-----BEGIN PGP SIGNATURE-----\n\nxx\n")
    for txt in (b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n", b"\xef\xbb\xbf-----BEGIN PGP SIGNED MESSAGE",
                b"CAIS-Alerta 01/01/2026: texto sem assinatura", b"", b"\xc3\x89 texto"):
        assert not nacionais.so_assinatura(txt), txt
    assert nacionais.titulos_cais(LISTA) == {U_SEM: "CAIS-Alerta 26/11/2026: Vulnerabilidade CVE-2026-0001 no Navegador"}
    a, ass = nacionais.ler_arquivo_cais(SO_ASSINATURA, U_SEM, nacionais.titulos_cais(LISTA)[U_SEM])
    assert ass == "sem-texto"
    assert (a["data"], a["titulo"], a["cves"]) == ("2026-11-26", "Vulnerabilidade CVE-2026-0001 no Navegador",
                                                   ["CVE-2026-0001"])
    # título da lista com outra data (bloco trocado) ou sem lista: nome do arquivo limpo, nunca o binário
    for lista in ("CAIS-Alerta 25/11/2026: Outro alerta CVE-2026-0002", None):
        a, ass = nacionais.ler_arquivo_cais(SO_ASSINATURA, U_SEM, lista)
        assert (ass, a["titulo"], a["cves"]) == ("sem-texto", "Vulnerabilidade crítica CVE-2026-0001 no Navegador",
                                                 ["CVE-2026-0001"])
    u0 = ARQ.replace("cr%C3%ADtica%20", "") + "no%20Servidor_0.txt?VersionId=v2"
    assert nacionais.ler_arquivo_cais(SO_ASSINATURA, u0)[0]["titulo"] == "Vulnerabilidade no Servidor"
    # texto assinado sem a linha de título: título da lista, CVEs do texto
    txt = b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nPrezados, CVE-2026-0003.\n-----BEGIN PGP SIGNATURE-----\n"
    a = nacionais.ler_cais(txt.decode(), U_SEM, "CAIS-Alerta 26/11/2026: Do site")
    assert (a["titulo"], a["cves"]) == ("Do site", ["CVE-2026-0003"])


def test_cais_relido_uma_vez_por_dia():
    import datetime as dt
    agora = dt.datetime(2026, 12, 4, 12, tzinfo=dt.UTC)
    ontem, hoje = "2026-12-03T10:00:00+00:00", "2026-12-04T09:00:00+00:00"
    assert nacionais._reler_cais("falha", ontem, agora) and nacionais._reler_cais("sem-texto", ontem, agora)
    assert not nacionais._reler_cais("falha", hoje, agora) and not nacionais._reler_cais("ok", ontem, agora)
    assert not nacionais._reler_cais("falha", "-", agora) and not nacionais._reler_cais("sem-texto", None, agora)
    # gravado pela leitura antiga com o nome do arquivo: relê sem esperar o dia
    assert nacionais._reler_cais("falha", hoje, agora, "CAIS-Alerta 26_11_2026_ Vulnerabilidade X.txt")
    assert not nacionais._reler_cais("ok", hoje, agora, "CAIS-Alerta 26_11_2026_ Vulnerabilidade X.txt")
    assert not nacionais._reler_cais("sem-texto", hoje, agora, "Vulnerabilidade CVE-2026-0001 no Navegador")


def test_cais_coleta_corrige_alerta_gravado_com_o_nome_do_arquivo(tmp_path, monkeypatch):
    import datetime as dt

    from radar import rede
    con = banco.abrir(tmp_path / "s.db")
    banco.preparar(con, nacionais.ESQUEMA)
    with banco.transacao(con):  # como a coleta antiga gravou: nome do arquivo, sem CVE, "falha"
        nacionais._gravar(con, {"url": U_SEM, "fonte": "CAIS/RNP", "data": "2026-11-26", "cves": [],
                                "titulo": "Vulnerabilidade crítica CVE-2026-0001 no Navegador.txt"}, "falha",
                          "2026-12-04T11:00:00+00:00")  # lido há 1 h: só o título com ".txt" faz reler
    pedidos = []

    def obter(u, **_):
        pedidos.append(u)
        return LISTA.encode() if u in nacionais.CAIS_PAGINAS else SO_ASSINATURA
    monkeypatch.setattr(rede, "obter", obter)
    r = nacionais._cais(con, dt.datetime(2026, 12, 4, 12, tzinfo=dt.UTC), 0)
    assert (r["lidos"], r["mudaram"], r["assinaturas"]) == (1, 1, {"sem-texto": 1})
    linha = con.execute("SELECT titulo, cves, assinatura FROM alerta WHERE url=?", (U_SEM,)).fetchone()
    assert tuple(linha) == ("Vulnerabilidade CVE-2026-0001 no Navegador", '["CVE-2026-0001"]', "sem-texto")
    # na mesma hora não relê; o arquivo só é pedido de novo no dia seguinte
    pedidos.clear()
    assert nacionais._cais(con, dt.datetime(2026, 12, 4, 13, tzinfo=dt.UTC), 0)["lidos"] == 0
    assert U_SEM not in pedidos
    # o CAIS publica o mesmo arquivo com texto (outra versão): o "sem-texto" sai da lista
    with banco.transacao(con):
        nacionais._gravar(con, {"url": U_SEM.replace("v1", "v2").replace(".txt", "_0.txt"), "fonte": "CAIS/RNP",
                                "data": "2026-11-26", "titulo": "Vulnerabilidade CVE-2026-0001 no Navegador",
                                "cves": ["CVE-2026-0001"]}, "ok", "2026-12-05T12:00:00+00:00")
    itens_a, _ = nacionais.alertas(con, "2026-12-05")
    assert [a["assinatura"] for a in itens_a] == ["ok"]


def test_ubuntu_reduzir():
    d = {"id": "CVE-2026-0001", "cvss3": 9.8, "priority": "high",
         "impact": {"baseMetricV3": {"cvssV3": {"vectorString": "CVSS:3.1/AV:N"}}},
         "packages": [{"name": "php8.3", "statuses": [
             {"release_codename": "noble", "status": "released", "description": "8.3.6-0ubuntu0.24.04.5"},
             {"release_codename": "xenial", "status": "DNE", "description": ""}]}]}
    r = ubuntu_cve.reduzir(d)
    assert r["vetor"] == "CVSS:3.1/AV:N"
    assert r["packages"] == [{"name": "php8.3", "statuses": [
        {"release_codename": "noble", "status": "released", "description": "8.3.6-0ubuntu0.24.04.5"}]}]


@pytest.mark.parametrize("args,esperado", [
    (("active", False, False, "media"), "agir_em_breve"), (("active", False, False, "alta"), "agir_agora"),
    (("poc", True, True, "alta"), "agir_agora"), (("poc", True, False, "media"), "agir_em_breve"),
    (("poc", False, False, "media"), "acompanhar_de_perto"), (("none", True, True, "alta"), "acompanhar_de_perto"),
    (("none", True, True, "media"), "acompanhar"),
])
def test_decidir(args, esperado):
    assert itens.decidir(*args) == esperado


def _nvd(cid, pub, desc, crit=(), nota=9.8, vetor="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"):
    return {"cve": {"id": cid, "published": pub, "lastModified": pub, "vulnStatus": "Analyzed",
                    "descriptions": [{"lang": "en", "value": desc}],
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": nota, "vectorString": vetor}}]},
                    "configurations": [{"nodes": [{"cpeMatch": [
                        {"vulnerable": True, "criteria": c, "versionEndExcluding": "4.5.1"} for c in crit]}]}]}}


@pytest.fixture
def fontes(tmp_path):
    src = banco.abrir(tmp_path / "s.db")
    banco.preparar(src, curadoria.ESQUEMA, debian.ESQUEMA, dsa.ESQUEMA, usn.ESQUEMA, ubuntu_cve.ESQUEMA, kev.ESQUEMA,
                   nvd.ESQUEMA, redhat.ESQUEMA, nacionais.ESQUEMA)
    A, B, K = C("CVE-2026-0001"), C("CVE-2026-0002"), C("CVE-2026-0003")
    itens_def = {"tecnologias": {"php": "PHP", "moodle": "Moodle"}, "itens": [
        {"id": "php-2026-12", "titulo": "PHP", "tecnologia": "php", "tipo": "pacote", "situacao": "urgente",
         "publicado_em": "2026-12-01", "cves_de": ["DSA-6700-1"], "cves": ["CVE-2026-0003"],
         "fontes": {"deb12": ["php8.2"], "deb13": ["php8.4"], "u2404": ["php8.3"]},
         "softwares": [], "mitigacao": [], "referencias": [{"t": "x", "u": "http://inseguro"}]},
        {"id": "moodle-nvd", "titulo": "Moodle", "tecnologia": "moodle", "tipo": "app", "situacao": "atencao",
         "nvd": {"cpe": ["cpe:2.3:a:moodle:moodle"], "palavra": "Moodle", "regex": "Moodle"},
         "app": {"tipo": "moodle", "derivar": True}, "cves": [], "softwares": [], "mitigacao": [], "referencias": []},
        {"id": "antigo", "titulo": "Velho", "tecnologia": "php", "tipo": "manual", "situacao": "urgente",
         "publicado_em": "2026-01-01", "cves": [], "softwares": [], "mitigacao": [], "referencias": []},
    ]}
    src.execute("INSERT INTO curadoria VALUES('itens.json', ?, '-', '-')", (json.dumps(itens_def),))
    src.execute("INSERT INTO curadoria VALUES('criticidade.json', ?, '-', '-')",
                (json.dumps({"padrao": "media", "tecnologias": {"php": "alta"}}),))
    src.executemany("INSERT INTO deb_estado VALUES(?,?,?,?,?,?,?)", [
        (A, "deb12", "php8.2", "resolved", "high", "8.2.36-1~deb12u1", ""),
        (B, "deb12", "php8.2", "open", "high", "", ""),
        (A, "-", "php8.4", "", "", "", ""),      # par conhecido sem as versões acompanhadas: não empacotado
    ])
    src.execute("INSERT INTO deb_aviso VALUES('DSA-6700-1', '2026-12-02')")
    src.executemany("INSERT INTO deb_aviso_cve VALUES('DSA-6700-1', ?, ?)", [(A, 1), (B, 2)])
    src.execute("INSERT INTO deb_aviso_pacote VALUES('DSA-6700-1', 'bookworm', 'php8.2', '8.2.37-1~deb12u1', 3)")
    src.execute("INSERT INTO ubu_cve VALUES(?, '-', ?)", (A, json.dumps({
        "id": "CVE-2026-0001", "cvss3": 7.5, "priority": "high", "vetor": None, "packages": [
            {"name": "php8.3", "statuses": [{"release_codename": "noble", "status": "needs-triage",
                                             "description": ""}]}]})))
    src.execute(f"INSERT INTO kev({kev.COLUNAS}) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (K, "PHP", "PHP", "PHP RCE", "", "2026-11-25", "2026-12-16", "Known", "", "", "[]"))
    nvd.gravar(src, [
        _nvd("CVE-2026-0003", "2026-11-20T00:00:00.000", "PHP RCE"),
        _nvd("CVE-2026-0010", "2026-11-25T00:00:00.000", "Moodle before 4.5.1 allows XSS in mod_forum plugin.",
             ["cpe:2.3:a:moodle:moodle:*:*:*:*:*:*:*:*"], nota=6.1),
        _nvd("CVE-2026-0011", "2026-11-26T00:00:00.000", "A Moodle-like flaw in OtherApp.",
             ["cpe:2.3:a:outro:otherapp:*:*:*:*:*:*:*:*"]),               # palavra casa, CPE de outro produto
        _nvd("CVE-2026-0012", "2026-10-01T00:00:00.000", "Moodle XSS", ["cpe:2.3:a:moodle:moodle:*:*:*:*:*:*:*:*"]),
        _nvd("CVE-2026-0013", "2026-06-01T00:00:00.000", "Moodle velho", ["cpe:2.3:a:moodle:moodle:*:*:*:*:*:*:*:*"]),
    ])
    src.executemany("INSERT INTO rh_estado VALUES(?,?,?,?,?,?)", [
        (A, "9", "php", "c", "0:8.2.36-1.el9", "RHSA-2026:1"), (B, "9", "php", "a", "", ""),
        (A, "8", "php", "n", "", "")])
    src.commit()
    return src


def test_montar(fontes):
    d = itens.Dados(fontes, "2026-12-03")
    r = itens.montar(d, {"php-2026-12": {"coletado_em": "2026-12-02", "revisao": "x", "cves": []}}, [
        {"fonte": "CAIS/RNP", "data": "2026-12-02", "titulo": "PHP", "cves": ["CVE-2026-0001"], "url": "https://a",
         "assinatura": "ok"}])
    por = {i["id"]: i for i in r["itens"]}
    assert r["fora_do_marco"] == ["antigo"]
    php = por["php-2026-12"]
    assert php["cves"] == ["CVE-2026-0003", "CVE-2026-0001", "CVE-2026-0002"]
    assert php["situacao"] == "explorado" and php["kev_cves"] == ["CVE-2026-0003"] and php["ransomware"]
    deb12 = php["linhas"]["deb12"][0]
    # o aviso citado eleva o mínimo e o estado: parcial (há CVE em aberto)
    assert (deb12["estado"], deb12["versao"], deb12["aviso"]) == ("parcial", "8.2.37-1~deb12u1", "DSA-6700-1")
    assert php["linhas"]["deb13"][0]["estado"] == "nao_empacotado"
    assert php["linhas"]["u2404"][0]["estado"] == "em_triagem"
    assert [(x["pacote"], x["estado"]) for x in php["linhas"]["el9"]] == [("php", "parcial")]
    assert "el8" not in php["linhas"] or php["linhas"]["el8"][0]["estado"] == "nao_afetado"
    dz = php["decisao"]
    assert (dz["codigo"], dz["missao"], dz["referencia"], dz["vence_em"]) == (
        "agir_agora", "alta", "2026-12-02", "2026-12-03")
    assert php["coletado_em"] == "2026-12-02" and php["atualizado_em"] == "2026-12-03"
    assert [a["url"] for a in php["alertas_nacionais"]] == ["https://a"]
    assert php["referencias"] == []
    m = por["moodle-nvd"]
    # na janela de 90 dias e depois do marco; o da palavra com CPE de outro produto fica de fora
    assert m["cves"] == ["CVE-2026-0010"]
    assert r["nvd_descartados"]["moodle-nvd"] == [{"cve": "CVE-2026-0011", "produtos": ["outro:otherapp"]}]
    assert m["situacao"] == "atencao"  # nota 6,1: nenhuma alta
    assert m["app"]["minimos"] == ["4.5.1"] and m["plugins"] == [{"componente": "mod_forum",
                                                                  "cves": ["CVE-2026-0010"]}]
    assert itens.cves_curados(d) == ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"]



def test_campos_da_janela_casam_como_antes():
    """Os critérios CPE já separados (janela da NVD) casam exatamente como `_casa_cpe` sobre o texto."""
    import itertools
    from compression import zstd as z
    crit = ["cpe:2.3:a:moodle:moodle:*:*:*:*:*:*:*:*", "cpe:2.3:o:linux:linux_kernel:6.1:*:*:*:*:*:*:*",
            "cpe:2.3:h:cisco:asa", "malformado:a:b"]
    reg = {"id": "CVE-2026-0001", "descriptions": [{"lang": "en", "value": "Moodle XSS"}],
           "configurations": [{"nodes": [{"cpeMatch": [{"criteria": x, "vulnerable": i % 2 == 0}
                                                       for i, x in enumerate(crit)]}]}]}
    e = itens._campos_nvd(z.compress(json.dumps(reg).encode()))
    assert e.valido and e.desc_min == "moodle xss" and e.registro() == reg
    consultas = ["cpe:2.3:a:moodle:moodle", "cpe:2.3:*:moodle", "cpe:2.3:o:linux", "cpe:2.3:a:linux:linux_kernel",
                 "cpe:2.3:h:cisco:asa", "cpe:2.3:*:cisco:asa", "cpe:2.3:a:outro:outro"]
    for q, so_vuln in itertools.product(consultas, (False, True)):
        textos = itens._criterios(reg, so_vuln)
        assert itens._casa_cpe(q, textos) == itens._casa_cpe_campos(
            q.split(":"), e.cpe_todos if not so_vuln else tuple(t for t in e.cpe_todos if t[1:] in e.vulneraveis))
