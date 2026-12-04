import json
import os
import sqlite3
from datetime import UTC, datetime, timedelta

from radar import coletor, convivencia, cve, estado
from tests.test_coletor import fonte_nvd
from tests.test_nvd import registro
from tests.test_web import preparar_dados

AGORA = datetime(2026, 12, 9, 10, 0, tzinfo=convivencia.FUSO)


# ---------------------------------------------------------------- classificação
def test_ubuntu_nao_verificado_e_explicado():
    v1 = {"u2404": [["openssl", "nao_verificado", "", ""]]}
    v2 = {"u2404": [["openssl", "c", "3.0.13-0ubuntu3.5", "USN-7000-1"]]}
    assert convivencia._explica_ubuntu(v1, v2)
    v2 = {"u2404": [["outro", "c", "1", "USN-1"]]}  # pacote diferente: não explica
    assert convivencia._explica_ubuntu(v1, v2) is None
    assert convivencia._explica_ubuntu({"deb12": [["a", "o", "", ""]]}, {"deb12": []}) is None


def _pont(id_, v1, v2):
    return {"tipo": "pontuacao", "id": id_, "v1": v1, "v2": v2}


def test_fonte_da_v1_fora_explica_so_o_kev_da_familia():
    vulns = {"coleta": {"fontes_estado": [
        {"fonte": "Microsoft (Security Update Guide)", "estado": "desatualizada", "copia": "2026-11-27T19:12-03:00"},
        {"fonte": "Ubuntu (páginas de CVE)", "estado": "falhou nesta coleta", "copia": None},
        {"fonte": "Red Hat (dados de segurança)", "estado": "em dia", "copia": "2026-12-09T09:35-03:00"}]}}
    fora = convivencia.fontes_v1_fora(vulns)
    assert set(fora) == {"kev:windows"}  # as páginas por CVE não alimentam o KEV da v1
    ctx = {"fora": fora}
    ws = {"tipo": "kev_so_v2", "id": "CVE-2026-1", "rel": "ws2022", "v1": None, "v2": ("c", "KB1", None)}
    el = {"tipo": "kev_estado_ou_versao", "id": "CVE-2026-2", "rel": "el9", "v1": ("o", "-", None),
          "v2": ("c", "1", "x")}
    assert convivencia.explicar(ws, ctx, {}).startswith("v1 sem dado atual: Microsoft")
    assert convivencia.explicar(el, ctx, {}) is None
    # nos itens não há regra por fonte: a v1 pode ser o lado mais novo (exim4 em 03/12)
    linha = {"tipo": "linhas_deb_ubu", "id": "exim4", "v1": {"u2404": [["exim4", "corrigido", "4.97-4ubuntu4.8", ""]]},
             "v2": {"u2404": [["exim4", "corrigido", "4.97-4ubuntu4.7", ""]]}}
    assert convivencia.explicar(linha, {"fora": {"kev:ubuntu": "x"}}, {}) is None
    r = convivencia._resumir(convivencia.classificar([ws, el], ctx, {}), [], fora, {})
    assert r["nao_validado"] == ["kev:windows"] and r["por_fonte_v1"] == 1 and r["nao_explicadas"] == 1


def test_kev_fixo_pela_lista():
    d = {"tipo": "kev_pacote", "id": "CVE-2023-5217", "rel": "el8", "v1": ("c", "1", "thunderbird"),
         "v2": ("c", "1", "firefox")}
    assert "empate" in convivencia.explicar(d, {}, convivencia._explicadas())
    assert convivencia.explicar({**d, "rel": "el9"}, {}, convivencia._explicadas()) is None


def test_epss_conferido_no_arquivo_do_dia_anterior():
    v1, v2 = (9.8, "3.1", "NVD", 0.6022, "high"), (9.8, "3.1", "NVD", 0.66633, "high")
    ctx = {"epss_cve": {"x": "CVE-2026-90436"}, "epss_outro": {"2026-12-02": {"CVE-2026-90436": 0.6022}}}
    assert "2026-12-02" in convivencia.explicar(_pont("x", v1, v2), ctx, {})
    # valor que não bate com o arquivo do outro dia: fica sem explicação
    outro = {**ctx, "epss_outro": {"2026-12-02": {"CVE-2026-90436": 0.5}}}
    assert convivencia.explicar(_pont("x", v1, v2), outro, {}) is None
    # a nota também mudou: não é só o EPSS
    assert convivencia.explicar(_pont("x", v1, (9.1, *v2[1:])), ctx, {}) is None


def test_prioridade_so_na_v1_por_cache_antigo():
    v1, v2 = (7.5, "3.1", "NVD", 0.01, "medium"), (7.5, "3.1", "NVD", 0.01, None)
    ctx = {"cves_v1": {"nvd-x": ["CVE-2026-1", "CVE-2026-2"]}, "lista_ubuntu": ["CVE-2026-9"]}
    assert "cache" in convivencia.explicar(_pont("nvd-x", v1, v2), ctx, {})
    # CVE na lista (a v2 deveria ter a prioridade): fica sem explicação
    assert convivencia.explicar(_pont("nvd-x", v1, v2), {**ctx, "lista_ubuntu": ["CVE-2026-2"]}, {}) is None
    assert convivencia.explicar(_pont("nvd-x", v1, v2), {**ctx, "lista_ubuntu": None}, {}) is None


def test_epss_do_dia_le_so_os_pedidos(tmp_path, monkeypatch):
    import gzip

    from radar import rede

    def baixar(_url, destino, **_k):
        with gzip.open(destino, "wt") as f:
            f.write("#model_version:v2026.06.15,score_date:2026-12-02T12:00:00Z\ncve,epss,percentile\n"
                    "CVE-2026-1,0.5,0.9\nCVE-2026-2,0.1,0.2\n")
        return True

    monkeypatch.setattr(rede, "baixar", baixar)
    assert convivencia.epss_do_dia("2026-12-02", {"CVE-2026-1"}, tmp_path) == {"CVE-2026-1": 0.5}


# ---------------------------------------------------------------- critério
def _r(dia, comparavel=True, limpo=True):
    return {"dia": dia, "feito_em": f"{dia}T09:50:00-03:00", "comparavel": comparavel, "limpo": limpo}


def test_criterio_cinco_dias_com_patch_tuesday():
    assert convivencia._patch_tuesday(datetime(2026, 12, 1).date()).isoformat() == "2026-12-08"
    dias = [_r(f"2026-12-{d:02d}") for d in (5, 6, 7, 8)]
    c = convivencia.criterio(dias)
    assert c["dias_limpos_seguidos"] == 4 and not c["inclui_patch_tuesday"] and not c["fechado"]
    dias.append(_r("2026-12-09", comparavel=False))  # não comparável: não conta nem quebra
    dias.append(_r("2026-12-10"))  # depois do Patch Tuesday de 08/12
    c = convivencia.criterio(dias)
    assert c["dias_limpos_seguidos"] == 5 and c["inclui_patch_tuesday"] and c["fechado"]
    c = convivencia.criterio([*dias, _r("2026-12-11", limpo=False)])
    assert c["dias_limpos_seguidos"] == 0 and not c["fechado"]
    # Patch Tuesday com a Microsoft da v1 desatualizada: o Windows não foi validado, o critério não fecha
    sem_ms = [*dias[:-1], {**_r("2026-12-10"), "nao_validado": ["kev:windows"]}]
    c = convivencia.criterio(sem_ms)
    assert c["dias_limpos_seguidos"] == 5 and not c["inclui_patch_tuesday"] and not c["fechado"]
    assert c["patch_tuesday_sem_microsoft_na_v1"] and c["nao_validado"] == ["kev:windows"]


# ---------------------------------------------------------------- ponta a ponta
def _v1_igual(tmp_path):
    serve = (tmp_path / "serve" / os.readlink(tmp_path / "serve" / "atual")) / "serve.db"
    con = sqlite3.connect(serve)
    itens = [json.loads(d) for (d,) in con.execute("SELECT dados FROM item ORDER BY ordem")]
    so = {}
    for c, r, e, v, p in con.execute("SELECT * FROM cve_distro"):
        so.setdefault(cve.para_id(c), {})[r] = {"e": e, "v": v, "p": p}
    kev_ids = [cve.para_id(c) for (c,) in con.execute("SELECT cve FROM kev")]
    con.close()
    dia = AGORA.date().isoformat()
    vulns = {"coleta": {"id": f"{dia}T09:36-03:00", "data": dia, "kev_versao": "2026.12.09",
                        "fontes_estado": [{"fonte": "Ubuntu (páginas de CVE)", "estado": "falhou nesta coleta",
                                           "copia": None}]}, "itens": itens}
    exploradas = {"gerado_em": vulns["coleta"]["id"], "itens": [{"cve": c, "so": so.get(c, {})} for c in kev_ids]}
    return serve, vulns, exploradas


def test_comparar_igual_e_com_diferenca(tmp_path):
    preparar_dados(tmp_path)
    serve, vulns, exploradas = _v1_igual(tmp_path)
    (tmp_path / "downloads").mkdir(exist_ok=True)
    (tmp_path / "downloads" / "kev.json").write_text('{"catalogVersion": "2026.12.09"}')
    v2_inicio = AGORA + timedelta(minutes=30)
    r = convivencia.comparar(serve, tmp_path / "downloads", vulns, exploradas, [], AGORA, v2_inicio=v2_inicio)
    s = r["resumo"]
    assert s["comparavel"] and s["diferencas"] == 0 and s["limpo"], r
    # sem coleta alinhada, ou com defasagem grande: não comparável
    r = convivencia.comparar(serve, tmp_path / "downloads", vulns, exploradas, [], AGORA)
    assert not r["resumo"]["comparavel"]
    r = convivencia.comparar(serve, tmp_path / "downloads", vulns, exploradas, [], AGORA,
                             v2_inicio=AGORA + timedelta(hours=13))
    assert "defasagem de 13.4 h" in r["resumo"]["nao_comparavel"][0]
    assert r["bruto"]["itens"]["v1"] == r["bruto"]["itens"]["v2"] == 1
    # uma diferença sem causa conhecida: fica bruta e "não explicada"
    vulns["itens"][0]["cves"] = [*vulns["itens"][0]["cves"], "CVE-2099-0001"]
    r = convivencia.comparar(serve, tmp_path / "downloads", vulns, exploradas, [], AGORA, v2_inicio=v2_inicio)
    assert r["resumo"]["nao_explicadas"] == 1 and not r["resumo"]["limpo"] and r["resumo"]["comparavel"]
    # investigada a diferença, a causa entra na lista: o dia já gravado vira limpo
    est = estado.abrir(tmp_path / "state" / "state.db")
    convivencia.gravar(est, tmp_path / "convivencia", r)
    assert convivencia.reclassificar(est, tmp_path / "convivencia", log=lambda *_: None) == 0
    original = convivencia._explicadas
    convivencia._explicadas = lambda: {**original(), "_teste": 1}
    try:
        import radar.convivencia as m
        antes = m.explicar
        m.explicar = lambda d, ctx, exp: "conferida" if d["tipo"] == "cves" else antes(d, ctx, exp)
        assert convivencia.reclassificar(est, tmp_path / "convivencia", log=lambda *_: None) == 1
    finally:
        convivencia._explicadas = original
        m.explicar = antes
    assert convivencia.resumos(est)[-1]["limpo"]
    # catálogo KEV diferente: registrado, mas não comparável
    vulns["coleta"]["kev_versao"] = "2026.12.08"
    r = convivencia.comparar(serve, tmp_path / "downloads", vulns, exploradas, [], AGORA)
    assert not r["resumo"]["comparavel"] and "catálogo KEV" in r["resumo"]["nao_comparavel"][0]
    convivencia.gravar(est, tmp_path / "convivencia", r)
    convivencia.gravar(est, tmp_path / "convivencia", r)  # idempotente pela coleta da v1
    assert len(convivencia.resumos(est)) == 1
    assert len(list((tmp_path / "convivencia").glob("*.json"))) == 1


# ---------------------------------------------------------------- coletor
def test_coletor_roda_coleta_completa_quando_a_v1_publica(tmp_path, monkeypatch):
    chamadas = []
    fontes = {"nvd": fonte_nvd([registro("CVE-2024-0001")]),
              "debian": lambda _c, _d: chamadas.append("debian") or {},
              "usn": lambda _c, _d: chamadas.append("usn") or {}}
    c = coletor.Coletor(tmp_path, fontes, conviver=True)
    v1 = {"id": None}
    comparadas = []

    def nova(est, pasta):
        pasta.mkdir(parents=True, exist_ok=True)
        (pasta / "vulns.json").write_text(json.dumps({"coleta": {"id": v1["id"]}}))
        return v1["id"] if v1["id"] not in comparadas else None

    def executar(est, serve_db, *_a, **_k):
        assert serve_db.exists()
        comparadas.append(v1["id"])

    monkeypatch.setattr(coletor.convivencia, "nova_coleta_v1", nova)
    monkeypatch.setattr(coletor.convivencia, "executar", executar)
    assert c.motivo() == "inicial"
    c.coletar("inicial")
    chamadas.clear()
    real = coletor._agora
    desloc = [timedelta(0)]
    monkeypatch.setattr(coletor, "_agora", lambda: real() + desloc[0])
    v1["id"] = "2026-12-09T09:36-03:00"
    assert c.motivo() == "convivencia"
    assert c.motivo() is None  # checa a v1 no máximo a cada 10 min
    c.coletar("convivencia")
    assert sorted(chamadas) == ["debian", "usn"]  # diária e lenta forçadas, mesmo com a debian recente
    assert comparadas == [v1["id"]]
    desloc[0] = timedelta(minutes=11)
    assert c.motivo() is None  # já comparada
    painel = json.loads((tmp_path / "ctl" / "estado.json").read_text())
    assert "convivencia" in painel and "criterio" in painel["convivencia"]


def test_coletor_sem_convivencia_nao_consulta_a_v1(tmp_path, monkeypatch):
    c = coletor.Coletor(tmp_path, {"nvd": fonte_nvd([registro("CVE-2024-0001")])}, conviver=False)
    c.coletar("inicial")
    monkeypatch.setattr(coletor.convivencia, "nova_coleta_v1", lambda *a: (_ for _ in ()).throw(AssertionError))
    assert c.motivo() is None


def test_v1_fora_do_ar_nao_atrapalha(tmp_path, monkeypatch):
    c = coletor.Coletor(tmp_path, {"nvd": fonte_nvd([registro("CVE-2024-0001")])}, conviver=True)
    c.coletar("inicial")

    def falha(*_a):
        raise OSError("sem rede")

    monkeypatch.setattr(coletor.convivencia, "nova_coleta_v1", falha)
    assert c.motivo() is None


# ---------------------------------------------------------------- status e API
def test_avisos_de_convivencia():
    from radar.web import status
    agora = datetime(2026, 12, 9, 15, tzinfo=UTC)
    base = {"pulso": "2026-12-09T14:59:50Z", "fontes": []}
    assert status.avisos({**base, "convivencia": {"ultimos": []}}, agora) == []
    ok = {"v1_coleta": "a", "dia": "2026-12-09", "feito_em": "2026-12-09T09:50:00-03:00", "comparavel": True,
          "diferencas": 3, "nao_explicadas": 0}
    assert status.avisos({**base, "convivencia": {"ultimos": [ok]}}, agora) == []
    ruim = {**ok, "v1_coleta": "b", "nao_explicadas": 2}
    av = status.avisos({**base, "convivencia": {"ultimos": [ok, ruim]}}, agora)
    assert [a["chave"] for a in av] == ["convivencia-2026-12-09"] and "2 diferença" in av[0]["texto"]
    nc = {**ruim, "v1_coleta": "c", "comparavel": False}  # o último não comparável não esconde o anterior
    assert [a["chave"] for a in status.avisos({**base, "convivencia": {"ultimos": [ruim, nc]}}, agora)] == [
        "convivencia-2026-12-09"]
    velho = {**ok, "feito_em": "2026-12-07T09:50:00-03:00"}
    assert [a["chave"] for a in status.avisos({**base, "convivencia": {"ultimos": [velho]}}, agora)] == [
        "convivencia-parada"]


def test_rota_convivencia(tmp_path, monkeypatch):
    from radar import config
    from radar.web import app as webapp
    from tests.test_web import chamar
    preparar_dados(tmp_path)
    monkeypatch.setattr(config, "SERVE", tmp_path / "serve")
    monkeypatch.setattr(config, "CTL", tmp_path / "ctl")
    monkeypatch.setattr(config, "PEDIDOS", tmp_path / "pedidos")
    app = webapp.App()
    s, cab, corpo = chamar(app, "/api/v1/convivencia")
    assert s == 200 and "no-store" in cab["cache-control"] and json.loads(corpo) == {"ativa": False}
    p = tmp_path / "ctl" / "estado.json"
    d = json.loads(p.read_text())
    d["convivencia"] = {"ultimos": [], "criterio": {"fechado": False}}
    p.write_text(json.dumps(d))
    assert json.loads(chamar(app, "/api/v1/convivencia")[2])["ativa"] is True
    assert "convivencia" not in json.loads(chamar(app, "/api/v1/estado")[2])
