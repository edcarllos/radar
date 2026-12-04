"""Convivência com a v1 (fase 5): diff diário entre o que a v1 publica no Pages e a produção da v2.

Quando a v1 publica uma coleta nova (`coleta.id` do `vulns.json` mudou), o coletor compara, logo depois de uma
coleta própria:

- itens curados: `vulns.json` da v1 × itens do serve.db da v2 (`paridade_itens.comparar`, lista completa);
- KEV por versão de sistema: `exploradas.json` da v1 × `cve_distro` da v2 (`paridade.kev`, lista completa).

Cada diferença sai **bruta** e depois classificada. Só conta como explicada a que tem causa comprovada:

- Ubuntu, linhas: a v1 marcou a linha "nao_verificado" (não tinha o arquivo do Ubuntu por CVE) e a v2 traz o estado
  da Canonical para o mesmo pacote;
- pontuação: só a prioridade da Ubuntu difere e a v1 não a tem (mesma causa);
- RHEL (VEX × Hydra) e casos pontuais do KEV: lista fixa em `convivencia_explicadas.json` (item ou CVE, versão,
  motivo), conferida uma a uma nas fases 2 e 3;
- KEV: os tipos já classificados por `paridade.kev` (UCT `retired/` e fornecedor fora da Microsoft).

Todo o resto fica "não explicada" até alguém olhar. Um dia é **comparável** quando a v1 coletou na mesma data local
da v2 e as duas usam a mesma versão do catálogo KEV; senão fica registrado, mas não conta para o critério da troca
(5 dias comparáveis seguidos sem diferença não explicada, incluindo um Patch Tuesday).

Resultado completo em `state.db` (tabela `convivencia`) e em `convivencia/<v1_coleta>.json`; o resumo vai para o
painel (`estado.json`), de onde saem `/api/v1/convivencia` e o aviso de operação.
"""

import json
import sqlite3
from datetime import date, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

from . import banco, paridade, paridade_itens

V1 = "https://edcarllos.github.io/radar-vulnerabilidades/"
EXPLICADAS = Path(__file__).with_name("convivencia_explicadas.json")
FUSO = ZoneInfo("America/Bahia")
DIAS_CRITERIO = 5

ESQUEMA = """
CREATE TABLE IF NOT EXISTS convivencia(
  v1_coleta TEXT PRIMARY KEY,
  dia TEXT NOT NULL,
  feito_em TEXT NOT NULL,
  comparavel INTEGER NOT NULL,
  limpo INTEGER NOT NULL,
  resumo TEXT NOT NULL,
  dados TEXT NOT NULL
);
"""


def _explicadas() -> dict:
    return json.loads(EXPLICADAS.read_text(encoding="utf-8"))


# ---------------------------------------------------------------- classificação
# Fonte da v1 (nome em coleta.fontes_estado) -> o que ela alimenta na v1 ("itens:<família>" nas linhas dos itens,
# "kev:<família>" no exploradas.json). Se a própria v1 diz que a fonte falhou ou está desatualizada, a diferença
# nesse alvo tem causa comprovada do lado da v1. Na v1, o KEV do Ubuntu vem do OVAL, do UCT e do USN (completo.py),
# não das páginas por CVE; o do Debian, do tracker.
FONTE_V1 = {
    "Ubuntu (páginas de CVE)": {"itens:ubuntu"},
    "Ubuntu OVAL": {"itens:ubuntu", "kev:ubuntu"},
    "Ubuntu CVE Tracker": {"itens:ubuntu", "kev:ubuntu"},
    "Avisos USN": {"itens:ubuntu", "kev:ubuntu"},
    "Debian Security Tracker": {"itens:debian", "kev:debian"},
    "Avisos DSA/DLA": {"itens:debian"},
    "Red Hat (dados de segurança)": {"itens:rhel", "kev:rhel"},
    "Microsoft (Security Update Guide)": {"kev:windows"},
}


def fontes_v1_fora(vulns: dict) -> dict[str, str]:
    """família -> "fonte (estado)" para as fontes da v1 que não estavam em dia nesta coleta."""
    out = {}
    for f in (vulns.get("coleta") or {}).get("fontes_estado") or []:
        if f.get("estado") != "em dia":
            for fam in FONTE_V1.get(f.get("fonte"), ()):
                out[fam] = f"{f['fonte']} ({f.get('estado')})"
    return out


def _familias_linhas(v1: dict, v2: dict) -> set[str]:
    from . import distros
    return {"itens:" + distros.VERSOES.get(rel, {}).get("familia", rel) for rel in _rels_diferentes(v1, v2)}


def _por_fonte_v1(familias: set[str], fora: dict[str, str]) -> str | None:
    if familias and familias <= set(fora):
        return "v1 sem dado atual: " + "; ".join(sorted({fora[f] for f in familias}))
    return None


def _explica_ubuntu(v1: dict, v2: dict) -> str | None:
    """`linhas_deb_ubu`: {rel: [(pacote, estado, versão, aviso)]} dos dois lados."""
    from . import distros
    for rel in set(v1) | set(v2):
        a, b = {tuple(x) for x in v1.get(rel, [])}, {tuple(x) for x in v2.get(rel, [])}
        if a == b:
            continue
        if distros.VERSOES.get(rel, {}).get("familia") != "ubuntu":
            return None
        so_v1, so_v2 = a - b, b - a
        if not so_v1 or any(x[1] != "nao_verificado" for x in so_v1):
            return None
        if not {x[0] for x in so_v2} <= {x[0] for x in so_v1}:
            return None
    return "Ubuntu por CVE: a v1 não tinha o arquivo (linha 'nao_verificado'); a v2 traz o estado da Canonical"


def _explica_pontuacao(v1, v2) -> str | None:
    if list(v1[:4]) == list(v2[:4]) and v1[4] is None and v2[4] is not None:
        return "prioridade da Ubuntu: a v1 não tinha o arquivo do Ubuntu por CVE"
    return None


def _explica_prioridade_cache(v1, v2, cves: list[str], lista_ubuntu: set[str] | None) -> str | None:
    """Só a v1 tem a prioridade, e nenhum CVE do item está na lista da Ubuntu por CVE (a mesma regra nas duas
    versões: itens com pacote na distro ou sem `nvd`). A v1 só pode ter tirado o valor de uma cópia antiga do cache."""
    if (lista_ubuntu is None or list(v1[:4]) != list(v2[:4]) or v1[4] is None or v2[4] is not None
            or not cves or set(cves) & lista_ubuntu):
        return None
    return "prioridade da Ubuntu só na v1: CVE fora da lista da Ubuntu por CVE; a v1 usou uma cópia antiga do cache"


def _rels_diferentes(v1: dict, v2: dict) -> set[str]:
    return {rel for rel in set(v1) | set(v2)
            if sorted(map(tuple, v1.get(rel, []))) != sorted(map(tuple, v2.get(rel, [])))}


def _explica_rhel(item: str, v1: dict, v2: dict, lista: list[dict]) -> str | None:
    difs = _rels_diferentes(v1, v2)
    for x in lista:
        if x["id"] == item and difs <= set(x["rel"]):
            return x["motivo"]
    return None


def _familias_pontuacao(v1, v2) -> set[str]:
    """Campos de `pontuacao` que diferem, com os nomes usados em FONTE_V1 (epss, prioridade_ubuntu)."""
    nomes = ("valor", "versao", "fonte", "epss", "prioridade_ubuntu")
    return {n for n, a, b in zip(nomes, v1, v2, strict=True) if a != b}


def _explica_epss(v1, v2, cve: str | None, outro: dict) -> str | None:
    """Só o EPSS difere e o valor da v1 é exatamente o do arquivo de outro dia (conferido no arquivo datado)."""
    if _familias_pontuacao(v1, v2) != {"epss"} or not cve:
        return None
    for dia, notas in outro.items():
        if cve in notas and notas[cve] == v1[3]:
            return f"EPSS: a v1 leu o arquivo de {dia} ({cve} = {v1[3]}); a v2, o do dia seguinte"
    return None


EPSS_DIA = "https://epss.empiricalsecurity.com/epss_scores-{}.csv.gz"


def epss_do_dia(dia: str, cves: set[str], pasta: Path) -> dict[str, float]:
    """Notas do EPSS de um dia (arquivo datado do FIRST/Empirical), só dos CVEs pedidos."""
    import csv
    import gzip

    from . import rede
    arq = pasta / f"epss-{dia}.csv.gz"
    rede.baixar(EPSS_DIA.format(dia), arq, tentativas=2, timeout=120)
    out = {}
    with gzip.open(arq, "rt", encoding="utf-8") as f:
        linhas = (x for x in f if not x.startswith("#"))
        for r in csv.DictReader(linhas):
            if r["cve"] in cves:
                out[r["cve"]] = float(r["epss"])
    return out


def classificar_itens(r: dict, exp: dict, fora: dict | None = None, epss_cve: dict | None = None,
                      epss_outro: dict | None = None, cves_v1: dict | None = None,
                      lista_ubuntu: set[str] | None = None) -> list[dict]:
    """`epss_cve`: item -> CVE cujo EPSS a v1 mostra; `epss_outro`: {dia: {cve: nota}} de outro arquivo do EPSS;
    `cves_v1`: item -> CVEs na v1; `lista_ubuntu`: CVEs que a Ubuntu por CVE acompanha (None: não conferir)."""
    fora, epss_cve, epss_outro, cves_v1 = fora or {}, epss_cve or {}, epss_outro or {}, cves_v1 or {}
    out = []
    for i in r["so_v1"]:
        out.append({"tipo": "item_so_v1", "id": i, "explicacao": None})
    for i in r["so_v2"]:
        out.append({"tipo": "item_so_v2", "id": i, "explicacao": None})
    for campo, c in r["campos"].items():
        for d in c["exemplos"]:
            e = None
            if campo == "linhas_deb_ubu":
                e = (_explica_ubuntu(d["v1"], d["v2"])
                     or _por_fonte_v1(_familias_linhas(d["v1"], d["v2"]), fora))
            elif campo == "pontuacao":
                e = (_explica_pontuacao(d["v1"], d["v2"])
                     or _explica_epss(d["v1"], d["v2"], epss_cve.get(d["id"]), epss_outro)
                     or _explica_prioridade_cache(d["v1"], d["v2"], cves_v1.get(d["id"], []), lista_ubuntu))
            elif campo == "linhas_rhel":
                e = (_explica_rhel(d["id"], d["v1"], d["v2"], exp.get("linhas_rhel", []))
                     or _por_fonte_v1(_familias_linhas(d["v1"], d["v2"]), fora))
            out.append({"tipo": campo, "id": d["id"], "v1": d["v1"], "v2": d["v2"], "explicacao": e})
    return out


def classificar_kev(r: dict, exp: dict, fora: dict | None = None) -> list[dict]:
    from . import distros
    fora = fora or {}
    fixas = {(x["cve"], x["rel"]): x["motivo"] for x in exp.get("kev", [])}
    out = []
    for rel, c in r.items():
        for d in c["exemplos"]:
            if d["tipo"] == "explicada_uct_retired":
                e = "Ubuntu: a v1 lia só active/ do UCT; o VEX traz 'decided to not fix' (adiado)"
            elif d["tipo"] == "explicada_fornecedor":
                e = "Windows: a v1 só consultava a Microsoft com fornecedor 'Microsoft' no KEV"
            else:
                e = fixas.get((d["cve"], rel)) or _por_fonte_v1({"kev:" + distros.VERSOES[rel]["familia"]}, fora)
            out.append({"tipo": f"kev_{d['tipo']}", "id": d["cve"], "rel": rel, "v1": d["v1"], "v2": d["v2"],
                        "explicacao": e})
    return out


# ---------------------------------------------------------------- comparação
def _kev_versao(downloads: Path) -> str | None:
    try:
        return json.loads((downloads / "kev.json").read_bytes()).get("catalogVersion")
    except (OSError, ValueError):
        return None


def epss_suspeitos(vulns: dict, ri: dict) -> set[str]:
    """CVEs cujo EPSS é a única diferença de pontuação (candidatos à conferência no arquivo de outro dia)."""
    cve_de = {i["id"]: (i.get("pontuacao") or {}).get("epss_cve") for i in vulns.get("itens", [])}
    return {cve_de[d["id"]] for d in ri["campos"].get("pontuacao", {}).get("exemplos", [])
            if cve_de.get(d["id"]) and _familias_pontuacao(d["v1"], d["v2"]) == {"epss"}}


def comparar(serve_db: Path, downloads: Path, vulns: dict, exploradas: dict, fontes: list[dict],
             agora: datetime | None = None, epss_outro=None, lista_ubuntu: set[str] | None = None) -> dict:
    """`epss_outro(dias, cves)` -> {dia: {cve: nota}}: lê o EPSS de outros dias (rede); None nos testes.
    `lista_ubuntu`: CVEs que a fonte Ubuntu por CVE acompanha (`itens.cves_curados`)."""
    agora = agora or datetime.now(FUSO)
    dia = agora.astimezone(FUSO).date().isoformat()
    con = sqlite3.connect(f"file:{serve_db}?mode=ro", uri=True)
    v2_itens = [json.loads(d) for (d,) in con.execute("SELECT dados FROM item ORDER BY ordem")]
    meta = dict(con.execute("SELECT chave, valor FROM meta"))
    con.close()
    exp = _explicadas()
    ri = paridade_itens.comparar(vulns.get("itens", []), v2_itens, limite=None)
    rk = paridade.kev(exploradas, serve_db, limite=None)
    fora = fontes_v1_fora(vulns)
    v1c = vulns.get("coleta") or {}
    epss_v2 = (meta.get("epss_modelo") or "").rpartition(" ")[2][:10] or None
    epss_cve = {i["id"]: (i.get("pontuacao") or {}).get("epss_cve") for i in vulns.get("itens", [])}
    outro = {}
    suspeitos = epss_suspeitos(vulns, ri)
    if suspeitos and epss_v2 and epss_outro:
        anterior = (date.fromisoformat(epss_v2) - timedelta(days=1)).isoformat()
        try:
            outro = epss_outro([anterior], suspeitos)
        except Exception:  # noqa: BLE001 - sem o arquivo, as diferenças ficam "não explicadas"
            outro = {}
    cves_v1 = {i["id"]: i.get("cves") or [] for i in vulns.get("itens", [])}
    difs = classificar_itens(ri, exp, fora, epss_cve, outro, cves_v1, lista_ubuntu) + classificar_kev(rk, exp, fora)
    entrada = {
        "v1": {"coleta": v1c.get("id"), "data": v1c.get("data"), "kev_versao": v1c.get("kev_versao"),
               "itens": len(vulns.get("itens", [])), "kev": len(exploradas.get("itens", [])),
               "fontes": {f.get("fonte"): [f.get("estado"), f.get("copia")] for f in v1c.get("fontes_estado") or []}},
        "v2": {"coleta": meta.get("coleta"), "gerado_em": meta.get("gerado_em"), "data": dia,
               "kev_versao": _kev_versao(downloads), "epss_modelo": meta.get("epss_modelo"),
               "fontes": {f["nome"]: f.get("ultimo_ok") for f in fontes}},
    }
    motivos = []
    if v1c.get("data") != dia:
        motivos.append(f"v1 coletou em {v1c.get('data')}, a v2 compara em {dia}")
    if entrada["v1"]["kev_versao"] != entrada["v2"]["kev_versao"]:
        motivos.append(f"catálogo KEV {entrada['v1']['kev_versao']} na v1 e {entrada['v2']['kev_versao']} na v2")
    nao_exp = [d for d in difs if not d["explicacao"]]
    bruto = {
        "itens": {"v1": ri["itens_v1"], "v2": ri["itens_v2"], "so_v1": len(ri["so_v1"]), "so_v2": len(ri["so_v2"]),
                  "campos": {k: {"iguais": c["iguais"], "diferentes": c["diferentes"]}
                             for k, c in ri["campos"].items()}},
        "epss": {"v2_dia": epss_v2, "conferidos_em": sorted(outro)},
        "kev": {rel: {"total": c["total"], "pct": c["pct"], "pct_com_explicadas": c["pct_com_explicadas"]}
                for rel, c in rk.items() if c["total"]},
    }
    resumo = {"v1_coleta": v1c.get("id"), "dia": dia, "feito_em": agora.isoformat(timespec="seconds"),
              "comparavel": not motivos, "nao_comparavel": motivos, "diferencas": len(difs),
              "explicadas": len(difs) - len(nao_exp), "nao_explicadas": len(nao_exp),
              "por_fonte_v1": sum(1 for d in difs if (d["explicacao"] or "").startswith("v1 sem dado atual")),
              "v1_fontes_fora": sorted(set(fora.values())),
              "limpo": not motivos and not nao_exp}
    return {"resumo": resumo, "entrada": entrada, "bruto": bruto, "diferencas": difs}


def gravar(est, pasta: Path, r: dict) -> None:
    est.executescript(ESQUEMA)
    s = r["resumo"]
    with banco.transacao(est):
        est.execute("INSERT OR REPLACE INTO convivencia VALUES(?,?,?,?,?,?,?)",
                    (s["v1_coleta"], s["dia"], s["feito_em"], int(s["comparavel"]), int(s["limpo"]),
                     json.dumps(s, ensure_ascii=False), json.dumps(r, ensure_ascii=False, default=list)))
    pasta.mkdir(parents=True, exist_ok=True)
    nome = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in s["v1_coleta"] or "sem-id")
    tmp = pasta / f".{nome}.tmp"
    tmp.write_text(json.dumps(r, ensure_ascii=False, indent=1, default=list), encoding="utf-8")
    tmp.replace(pasta / f"{nome}.json")


def _patch_tuesday(d: date) -> date:
    primeiro = d.replace(day=1)
    terca = primeiro + timedelta(days=(1 - primeiro.weekday()) % 7)
    return terca + timedelta(days=7)


def criterio(resumos: list[dict]) -> dict:
    """Dias comparáveis e limpos seguidos (do mais recente para trás) e se a sequência pega um Patch Tuesday:
    a v1 só vê o Patch Tuesday na coleta do dia seguinte (a Microsoft publica no fim do dia, horário de Brasília)."""
    seguidos = []
    for s in sorted(resumos, key=lambda x: x["feito_em"], reverse=True):
        if not s["comparavel"]:
            continue  # dia não comparável não conta, mas também não quebra a sequência
        if not s["limpo"]:
            break
        seguidos.append(s["dia"])
    pt = any(0 < (date.fromisoformat(d) - _patch_tuesday(date.fromisoformat(d))).days <= 7 for d in seguidos)
    dias = sorted(set(seguidos))
    return {"dias_limpos_seguidos": len(dias), "dias": dias, "inclui_patch_tuesday": pt,
            "fechado": len(dias) >= DIAS_CRITERIO and pt}


def resumos(est) -> list[dict]:
    est.executescript(ESQUEMA)
    return [json.loads(r) for (r,) in est.execute("SELECT resumo FROM convivencia ORDER BY feito_em")]


def nova_coleta_v1(est, pasta_v1: Path) -> str | None:
    """GET condicional do vulns.json da v1. Devolve o id da coleta se ela ainda não foi comparada."""
    from . import rede
    est.executescript(ESQUEMA)
    rede.baixar(V1 + "vulns.json", pasta_v1 / "vulns.json", tentativas=1, timeout=60)
    v1_id = (json.loads((pasta_v1 / "vulns.json").read_bytes()).get("coleta") or {}).get("id")
    if not v1_id or est.execute("SELECT 1 FROM convivencia WHERE v1_coleta=?", (v1_id,)).fetchone():
        return None
    return v1_id


def executar(est, serve_db: Path, downloads: Path, pasta: Path, pasta_v1: Path, fontes: list[dict], log=print,
             lista_ubuntu: set[str] | None = None):
    """Depois da coleta "convivencia" da v2: compara com a coleta da v1 já baixada e grava o resultado."""
    from . import rede
    vulns = json.loads((pasta_v1 / "vulns.json").read_bytes())
    v1_id = (vulns.get("coleta") or {}).get("id")
    rede.baixar(V1 + "exploradas.json", pasta_v1 / "exploradas.json", tentativas=3, timeout=120)
    exploradas = json.loads((pasta_v1 / "exploradas.json").read_bytes())
    if exploradas.get("gerado_em") != v1_id:
        log(f"convivência: exploradas.json ({exploradas.get('gerado_em')}) ainda não é da coleta {v1_id}")
        return None
    r = comparar(serve_db, downloads, vulns, exploradas, fontes,
                 epss_outro=lambda dias, cves: {d: epss_do_dia(d, cves, pasta_v1) for d in dias},
                 lista_ubuntu=lista_ubuntu)
    gravar(est, pasta, r)
    s = r["resumo"]
    log(f"convivência: v1 {v1_id}, comparável={s['comparavel']}, diferenças {s['diferencas']} "
        f"({s['nao_explicadas']} não explicadas)")
    return r


def painel(est) -> dict:
    """O que vai para o estado.json: os últimos resumos e a situação do critério da troca."""
    rs = resumos(est)
    return {"ultimos": rs[-30:], "criterio": criterio(rs)}
