"""Relatório mensal geral e indicadores de ecossistema (PPSI, controle 7), sem nenhum dado de instituição.

Por mês (a partir de INICIO):
- entradas no KEV (total, ransomware, categoria pela `categorias-kev.json` da curadoria);
- CVEs publicados na NVD (por severidade) e a distribuição do EPSS atual das entradas no KEV;
- alertas nacionais (CTIR Gov e CAIS) e itens curados vistos pela primeira vez;
- por versão de sistema, das entradas no KEV do mês que a distro lista como afetadas: correção disponível hoje e,
  onde o aviso tem data (DSA/DLA no Debian, USN no Ubuntu), em até 7 e 30 dias da entrada no KEV.
  RHEL e Windows não trazem data do aviso nas fontes da v2: só "disponível hoje".

O mês corrente sai parcial e é recalculado a cada publicação. Um mês fechado é calculado uma vez, na primeira
publicação depois do fim do mês, e congelado no state.db (URL permanente com o mesmo conteúdo).
"""

import json
import statistics
from datetime import date, timedelta

from . import cve as cvemod
from . import distros, itens

INICIO = "2026-11"
FAIXAS_EPSS = ((0.0, 0.01), (0.01, 0.1), (0.1, 0.5), (0.5, 1.01))
DATADOS = ("debian", "ubuntu")

ESQUEMA_ESTADO = """
CREATE TABLE IF NOT EXISTS relatorio(mes TEXT PRIMARY KEY, gerado_em TEXT NOT NULL, dados TEXT NOT NULL);
"""
ESQUEMA_SERVE = "CREATE TABLE relatorio(mes TEXT PRIMARY KEY, parcial INTEGER NOT NULL, dados TEXT NOT NULL);"


def meses(hoje: date) -> list[str]:
    out, a, m = [], int(INICIO[:4]), int(INICIO[5:])
    while (a, m) <= (hoje.year, hoje.month):
        out.append(f"{a:04d}-{m:02d}")
        a, m = (a + 1, 1) if m == 12 else (a, m + 1)
    return out


def _datas_avisos(src) -> dict[str, str]:
    tem = {r[0] for r in src.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    out = {}
    if "deb_aviso" in tem:
        out.update((a, d[:10]) for a, d in src.execute("SELECT aviso, data FROM deb_aviso") if d)
    for tabela in ("ubu_usn", "ubu_usn_recente", "ubu_usn_aviso"):
        if tabela in tem:
            out.update((u, p[:10]) for u, p in src.execute(f"SELECT DISTINCT usn, publicado FROM {tabela}") if p)
    return out


def montar_mes(con, src, mes: str, hoje: date, datas_aviso: dict | None = None) -> dict:
    """`con`: serve.db já montado; `src`: sources.db (datas dos avisos e categorias do KEV)."""
    datas_aviso = datas_aviso if datas_aviso is not None else _datas_avisos(src)
    ini = f"{mes}-01"
    a, m = int(mes[:4]), int(mes[5:])
    fim = f"{a + (m == 12):04d}-{(m % 12) + 1:02d}-01"
    tem = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    cfg = {}
    try:
        from .fontes import curadoria
        cfg = curadoria.ler(src, "categorias-kev.json", {}) or {}
    except Exception:  # noqa: BLE001 - sem curadoria: tudo em "outros"
        cfg = {}
    kev = con.execute("SELECT k.cve, k.adicionado, k.ransomware, k.fornecedor, k.produto, c.epss FROM kev k "
                      "LEFT JOIN cve c USING(cve) WHERE k.adicionado >= ? AND k.adicionado < ? "
                      "ORDER BY k.adicionado, k.cve", (ini, fim)).fetchall() if "kev" in tem else []
    categorias: dict[str, int] = {}
    for _, _, _, forn, prod, _ in kev:
        c = itens.categoria_kev(cfg, {"vendorProject": forn, "product": prod})
        categorias[c] = categorias.get(c, 0) + 1
    epss = [0] * len(FAIXAS_EPSS)
    for *_, e in kev:
        if e is not None:
            epss[next(i for i, (lo, hi) in enumerate(FAIXAS_EPSS) if lo <= e < hi)] += 1
    nvd = dict(con.execute("SELECT coalesce(severidade, 'NONE'), count(*) FROM cve WHERE publicado >= ? "
                           "AND publicado < ? AND status != 'Rejected' GROUP BY 1", (ini, fim)).fetchall())
    alertas = [{"url": u, "fonte": f, "data": d, "titulo": t, "cves": json.loads(c)} for u, f, d, t, c in con.execute(
        "SELECT url, fonte, data, titulo, cves FROM alerta WHERE data >= ? AND data < ? ORDER BY data DESC",
        (ini, fim))] if "alerta" in tem else []
    novos = []
    if "item" in tem:
        for i, titulo, dados in con.execute("SELECT id, titulo, dados FROM item ORDER BY ordem"):
            visto = json.loads(dados).get("coletado_em") or ""
            if ini <= visto < fim:
                novos.append({"id": i, "titulo": titulo})
    por_rel = []
    if "cve_distro" in tem and kev:
        kev_data = {c: d for c, d, *_ in kev}
        marcas = ",".join("?" * len(kev_data))
        pior = {(c, r): e for c, r, e in con.execute(
            f"SELECT cve, rel, estado FROM cve_distro WHERE cve IN ({marcas})", list(kev_data))}
        avisos: dict[tuple, list] = {}
        for c, r, av in con.execute(f"SELECT cve, rel, aviso FROM distro WHERE estado = 'c' AND aviso != '' "
                                    f"AND cve IN ({marcas})", list(kev_data)):
            avisos.setdefault((c, r), []).append(av)
        for rel, info in distros.VERSOES.items():
            x = {"rel": rel, "familia": info["familia"], "afetados": 0, "corrigidos": 0, "so_pro": 0,
                 "sem_correcao": 0, "ate7": 0, "ate30": 0, "sem_data": 0, "datados": 0, "mediana_dias": None}
            dias = []
            for c, d_kev in kev_data.items():
                e = pior.get((c, rel))
                if e is None or e == "n":
                    continue
                x["afetados"] += 1
                if e == "p":
                    x["so_pro"] += 1
                elif e != "c":
                    x["sem_correcao"] += 1
                else:
                    x["corrigidos"] += 1
                    if info["familia"] not in DATADOS:
                        continue
                    ds = [datas_aviso[a] for a in avisos.get((c, rel), []) if a in datas_aviso]
                    if not ds:
                        x["sem_data"] += 1
                        continue
                    n = max((date.fromisoformat(max(ds)) - date.fromisoformat(d_kev[:10])).days, 0)
                    dias.append(n)
                    x["datados"] += 1
                    x["ate7"] += n <= 7
                    x["ate30"] += n <= 30
            if dias:
                x["mediana_dias"] = statistics.median(dias)
            if x["afetados"]:
                por_rel.append(x)
    return {"mes": mes, "gerado_em": hoje.isoformat(), "parcial": fim > hoje.isoformat(),
            "kev": {"total": len(kev), "ransomware": sum(r[2] == "Known" for r in kev),
                    "categorias": dict(sorted(categorias.items(), key=lambda x: -x[1])),
                    "epss_faixas": [{"de": lo, "ate": min(hi, 1.0), "n": n} for (lo, hi), n in zip(FAIXAS_EPSS, epss,
                                                                                                strict=True)],
                    "lista": [{"cve": cvemod.para_id(c), "adicionado": d, "ransomware": r == "Known", "fornecedor": f,
                               "produto": p} for c, d, r, f, p, _ in kev][-300:]},
            "nvd": {"publicados": sum(nvd.values()), "por_severidade": nvd},
            "alertas": {"total": len(alertas), "ctir": sum(a["fonte"] == "CTIR Gov" for a in alertas),
                        "cais": sum(a["fonte"] == "CAIS/RNP" for a in alertas), "lista": alertas[:100]},
            "itens_novos": novos, "distros": por_rel}


def publicar(con, src, estado_db_con, hoje: date) -> dict:
    """Grava a tabela `relatorio` no serve.db. Devolve {mes: dados} dos meses fechados ainda não congelados,
    para o coletor gravar no state.db depois da troca da geração."""
    con.executescript(ESQUEMA_SERVE)
    congelados = {}
    if estado_db_con is not None and estado_db_con.execute(
            "SELECT 1 FROM sqlite_master WHERE name='relatorio'").fetchone():
        congelados = {m: json.loads(d) for m, d in estado_db_con.execute("SELECT mes, dados FROM relatorio")}
    datas = _datas_avisos(src)
    novos = {}
    for mes in meses(hoje):
        d = congelados.get(mes)
        if d is None:
            d = montar_mes(con, src, mes, hoje, datas)
            if not d["parcial"]:
                novos[mes] = d
        con.execute("INSERT INTO relatorio VALUES(?,?,?)", (mes, int(d["parcial"]), json.dumps(d, ensure_ascii=False)))
    return novos


def mes_anterior(hoje: date) -> str:
    d = hoje.replace(day=1) - timedelta(days=1)
    return f"{d.year:04d}-{d.month:02d}"
