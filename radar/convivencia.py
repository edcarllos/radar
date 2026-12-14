"""Convivência com a v1 (fase 5): diff diário entre o que a v1 publica no Pages e a produção da v2.

Quando a v1 publica uma coleta nova (`coleta.id` do `vulns.json` mudou), o coletor compara, logo depois de uma
coleta própria:

- itens curados: `vulns.json` da v1 × itens do serve.db da v2 (`paridade_itens.comparar`, lista completa);
- KEV por versão de sistema: `exploradas.json` da v1 × `cve_distro` da v2 (`paridade.kev`, lista completa).

Cada diferença sai **bruta** e depois classificada. Só conta como explicada a que tem causa comprovada:

- Ubuntu, linhas: a v1 marcou a linha "nao_verificado" (não tinha o arquivo do Ubuntu por CVE) e a v2 traz o estado
  da Canonical para o mesmo pacote;
- pontuação: só a prioridade da Ubuntu difere e a v1 não a tem (mesma causa);
- prazo: nos dois lados a referência é o `coletado_em` do próprio lado (o prazo conta da primeira vez que cada versão
  viu o item), as duas primeiras vistas distam no máximo 2 dias (`PRIMEIRA_VISTA_MAX`), o `prazo_dias` é igual e o
  vencimento é referência + prazo. O `coletado_em` e o `prazo_dias` de cada lado ficam no contexto do dia; dia
  gravado sem eles continua não explicado;
- RHEL (VEX × Hydra) e casos pontuais do KEV: lista fixa em `convivencia_explicadas.json` (item ou CVE, versão,
  motivo), conferida uma a uma nas fases 2 e 3;
- RHEL, kpatch: em cada versão de sistema que difere, as linhas da v1 estão todas na v2 e as que só a v2 tem são
  `kpatch-patch-*` (o VEX lista os kpatch, o Hydra não);
- alertas nacionais: as URLs da v1 estão todas na v2 e as que só a v2 tem estão na lista fixa de
  `convivencia_explicadas.json` para o item (ex.: alerta do CAIS publicado só com a assinatura: a v2 tira o CVE do
  título da lista do CAIS, a v1 só procura CVE no corpo);
- KEV: os tipos já classificados por `paridade.kev` (UCT `retired/` e fornecedor fora da Microsoft).

Todo o resto fica "não explicada" até alguém olhar. Um dia é **comparável** quando a v1 coletou na mesma data local
da v2 e as duas usam a mesma versão do catálogo KEV; senão fica registrado, mas não conta para o critério da troca
(5 dias comparáveis seguidos sem diferença não explicada, incluindo um Patch Tuesday).

Resultado completo em `state.db` (tabela `convivencia`) e em `convivencia/<v1_coleta>.json`; o resumo vai para o
painel (`estado.json`), de onde saem `/api/v1/convivencia` e o aviso de operação.
"""

import json
import sqlite3
from collections import Counter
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
# Fonte da v1 (nome em coleta.fontes_estado) -> alvo no exploradas.json da v1 ("kev:<família>"). Se a própria v1
# diz que a fonte falhou ou está desatualizada, a diferença no KEV dessa família conta como explicada, mas o dia fica
# marcado como "não validado" nela (o critério não aceita o Patch Tuesday sem a Microsoft da v1 em dia). Nos itens
# não há regra assim: na 1ª comparação ela escondia casos em que a v1 era o lado mais novo (exim4, ruby).
# Na v1 o KEV do Ubuntu vem do OVAL, do UCT e do USN (completo.py), não das páginas por CVE.
FONTE_V1 = {
    "Ubuntu OVAL": {"kev:ubuntu"},
    "Ubuntu CVE Tracker": {"kev:ubuntu"},
    "Avisos USN": {"kev:ubuntu"},
    "Debian Security Tracker": {"kev:debian"},
    "Red Hat (dados de segurança)": {"kev:rhel"},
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


def _explica_kpatch(v1: dict, v2: dict) -> str | None:
    """`linhas_rhel`: em cada versão que difere, as linhas da v1 estão todas na v2 e as que só a v2 tem são
    `kpatch-patch-*`. O VEX lista os kpatch e o Hydra não (a mesma causa do `kernel-fragnesia` da lista fixa)."""
    difs = _rels_diferentes(v1, v2)
    if not difs:
        return None
    extras = []
    for rel in difs:
        a, b = Counter(map(tuple, v1.get(rel, []))), Counter(map(tuple, v2.get(rel, [])))
        so_v2 = b - a
        if a - b or not so_v2 or any(not x[0].startswith("kpatch-patch-") for x in so_v2):
            return None
        extras += list(so_v2)
    corrigidos = " corrigidos" if all(x[1] == "corrigido" for x in extras) else ""
    avisos = ", ".join(sorted({x[3] for x in extras if x[3]}))
    return f"RHEL VEX × Hydra: o VEX lista também os kpatch-patch-*{corrigidos}" + (f" ({avisos})" if avisos else "")


def _explica_alertas(item: str, v1: list, v2: list, lista: list[dict]) -> str | None:
    """`alertas`: URLs dos alertas nacionais. As da v1 estão todas na v2 e as que só a v2 tem estão todas na lista fixa
    para o item (alerta conferido um a um)."""
    motivos = {x["url"]: x["motivo"] for x in lista if x["id"] == item}
    a, b = Counter(v1), Counter(v2)
    so_v2 = b - a
    if a - b or not so_v2 or any(u not in motivos for u in so_v2):
        return None
    return "; ".join(sorted({motivos[u] for u in so_v2}))


def _vence(referencia: str, dias: int | None) -> str | None:
    return (date.fromisoformat(referencia) + timedelta(days=dias)).isoformat() if dias else None


# Distância máxima entre as primeiras vistas da v1 e da v2 para a diferença de prazo contar como explicada. Hoje todas
# são de 1 dia (a v2 coleta de 2 em 2 h, a v1 uma vez por dia); 2 dias cobrem um dia sem coleta da v1. Sem limite, um
# defeito que reiniciasse o `coletado_em` de um lado ficaria escondido como explicado.
PRIMEIRA_VISTA_MAX = timedelta(days=2)


def _explica_prazo(v1, v2, lados: dict | None) -> str | None:
    """`prazo`: (referencia, vence_em) dos dois lados; `lados`: {"v1": [coletado_em, prazo_dias], "v2": [...]},
    gravado pela comparação. Explica quando a referência de cada lado é o próprio `coletado_em` (o prazo conta da
    primeira vez que cada versão viu o item), as duas primeiras vistas distam no máximo `PRIMEIRA_VISTA_MAX`, o
    `prazo_dias` é igual e o vencimento é referência + prazo."""
    if not lados or v1[0] == v2[0]:
        return None
    try:
        for (ref, vence), (coletado, dias) in ((v1, lados["v1"]), (v2, lados["v2"])):
            if not coletado or ref != coletado or vence != _vence(ref, dias):
                return None
        if abs(date.fromisoformat(v1[0]) - date.fromisoformat(v2[0])) > PRIMEIRA_VISTA_MAX:
            return None
    except (KeyError, TypeError, ValueError):
        return None
    if lados["v1"][1] != lados["v2"][1]:
        return None
    return f"prazo conta da primeira vez que cada versão viu o item (v1 em {v1[0]}, v2 em {v2[0]})"


def _lado_prazo(item: dict) -> list:
    """O que `_explica_prazo` precisa de um lado, guardado no contexto (a diferença só tem referência e vencimento)."""
    return [item.get("coletado_em"), (item.get("decisao") or {}).get("prazo_dias")]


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


def brutas(ri: dict, rk: dict) -> list[dict]:
    """Diferenças brutas (sem explicação) de `paridade_itens.comparar` e `paridade.kev`."""
    out = [{"tipo": "item_so_v1", "id": i} for i in ri["so_v1"]]
    out += [{"tipo": "item_so_v2", "id": i} for i in ri["so_v2"]]
    for campo, c in ri["campos"].items():
        out += [{"tipo": campo, "id": d["id"], "v1": d["v1"], "v2": d["v2"]} for d in c["exemplos"]]
    for rel, c in rk.items():
        out += [{"tipo": f"kev_{d['tipo']}", "id": d["cve"], "rel": rel, "v1": d["v1"], "v2": d["v2"]}
                for d in c["exemplos"]]
    return out


def explicar(d: dict, ctx: dict, exp: dict) -> str | None:
    """Causa comprovada da diferença `d` ou None. `ctx`: o que a comparação guardou (ver `comparar`)."""
    from . import distros
    t = d["tipo"]
    if t == "linhas_deb_ubu":
        return _explica_ubuntu(d["v1"], d["v2"])
    if t == "pontuacao":
        lista = ctx.get("lista_ubuntu")
        return (_explica_pontuacao(d["v1"], d["v2"])
                or _explica_epss(d["v1"], d["v2"], (ctx.get("epss_cve") or {}).get(d["id"]),
                                 ctx.get("epss_outro") or {})
                or _explica_prioridade_cache(d["v1"], d["v2"], (ctx.get("cves_v1") or {}).get(d["id"], []),
                                             set(lista) if lista is not None else None))
    if t == "prazo":
        return _explica_prazo(d["v1"], d["v2"], (ctx.get("prazo") or {}).get(d["id"]))
    if t == "linhas_rhel":
        return (_explica_rhel(d["id"], d["v1"], d["v2"], exp.get("linhas_rhel", []))
                or _explica_kpatch(d["v1"], d["v2"]))
    if t == "alertas":
        return _explica_alertas(d["id"], d["v1"], d["v2"], exp.get("alertas", []))
    if t == "kev_explicada_uct_retired":
        return "Ubuntu: a v1 lia só active/ do UCT; o VEX traz 'decided to not fix' (adiado)"
    if t == "kev_explicada_fornecedor":
        return "Windows: a v1 só consultava a Microsoft com fornecedor 'Microsoft' no KEV"
    if t.startswith("kev_"):
        fixas = {(x["cve"], x["rel"]): x["motivo"] for x in exp.get("kev", [])}
        return (fixas.get((d["id"], d["rel"]))
                or _por_fonte_v1({"kev:" + distros.VERSOES[d["rel"]]["familia"]}, ctx.get("fora") or {}))
    return None


def classificar(difs: list[dict], ctx: dict, exp: dict) -> list[dict]:
    return [{**d, "explicacao": explicar(d, ctx, exp)} for d in difs]


def _resumir(difs: list[dict], motivos: list[str], fora: dict, base: dict) -> dict:
    nao_exp = sum(1 for d in difs if not d["explicacao"])
    por_fonte = sum(1 for d in difs if (d["explicacao"] or "").startswith("v1 sem dado atual"))
    return {**base, "comparavel": not motivos, "nao_comparavel": motivos, "diferencas": len(difs),
            "explicadas": len(difs) - nao_exp, "nao_explicadas": nao_exp, "por_fonte_v1": por_fonte,
            # alvos que a v1 não tinha atuais nesse dia: o que o dia não valida (ex.: kev:windows)
            "nao_validado": sorted(fora), "v1_fontes_fora": sorted(set(fora.values())),
            "limpo": not motivos and not nao_exp}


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


DEFASAGEM_MAX = timedelta(hours=3)


def comparar(serve_db: Path, downloads: Path, vulns: dict, exploradas: dict, fontes: list[dict],
             agora: datetime | None = None, epss_outro=None, lista_ubuntu: set[str] | None = None,
             v2_inicio: datetime | None = None) -> dict:
    """`epss_outro(dias, cves)` -> {dia: {cve: nota}}: lê o EPSS de outros dias (rede); None nos testes.
    `lista_ubuntu`: CVEs que a fonte Ubuntu por CVE acompanha (`itens.cves_curados`).
    `v2_inicio`: início da coleta "convivencia" da v2 (alinhada com a v1)."""
    agora = agora or datetime.now(FUSO)
    dia = agora.astimezone(FUSO).date().isoformat()
    con = sqlite3.connect(f"file:{serve_db}?mode=ro", uri=True)
    v2_itens = [json.loads(d) for (d,) in con.execute("SELECT dados FROM item ORDER BY ordem")]
    meta = dict(con.execute("SELECT chave, valor FROM meta"))
    con.close()
    ri = paridade_itens.comparar(vulns.get("itens", []), v2_itens, limite=None)
    rk = paridade.kev(exploradas, serve_db, limite=None)
    v1c = vulns.get("coleta") or {}
    epss_v2 = (meta.get("epss_modelo") or "").rpartition(" ")[2][:10] or None
    outro = {}
    suspeitos = epss_suspeitos(vulns, ri)
    if suspeitos and epss_v2 and epss_outro:
        anterior = (date.fromisoformat(epss_v2) - timedelta(days=1)).isoformat()
        try:
            outro = epss_outro([anterior], suspeitos)
        except Exception:  # noqa: BLE001 - sem o arquivo, as diferenças ficam "não explicadas"
            outro = {}
    fora = fontes_v1_fora(vulns)
    ctx = {"fora": fora, "epss_outro": outro,
           "epss_cve": {i["id"]: (i.get("pontuacao") or {}).get("epss_cve") for i in vulns.get("itens", [])},
           "cves_v1": {i["id"]: i.get("cves") or [] for i in vulns.get("itens", [])},
           "lista_ubuntu": sorted(lista_ubuntu) if lista_ubuntu is not None else None}
    v1_por_id, v2_por_id = {i["id"]: i for i in vulns.get("itens", [])}, {i["id"]: i for i in v2_itens}
    ctx["prazo"] = {d["id"]: {"v1": _lado_prazo(v1_por_id[d["id"]]), "v2": _lado_prazo(v2_por_id[d["id"]])}
                    for d in ri["campos"]["prazo"]["exemplos"]}
    difs = classificar(brutas(ri, rk), ctx, _explicadas())
    entrada = {
        "v1": {"coleta": v1c.get("id"), "data": v1c.get("data"), "kev_versao": v1c.get("kev_versao"),
               "itens": len(vulns.get("itens", [])), "kev": len(exploradas.get("itens", [])),
               "fontes": {f.get("fonte"): [f.get("estado"), f.get("copia")] for f in v1c.get("fontes_estado") or []}},
        "v2": {"coleta": meta.get("coleta"), "gerado_em": meta.get("gerado_em"), "data": dia,
               "inicio_coleta": v2_inicio.isoformat(timespec="seconds") if v2_inicio else None,
               "kev_versao": _kev_versao(downloads), "epss_modelo": meta.get("epss_modelo"),
               "fontes": {f["nome"]: f.get("ultimo_ok") for f in fontes}},
    }
    motivos = []
    if v1c.get("data") != dia:
        motivos.append(f"v1 coletou em {v1c.get('data')}, a v2 compara em {dia}")
    if entrada["v1"]["kev_versao"] != entrada["v2"]["kev_versao"]:
        motivos.append(f"catálogo KEV {entrada['v1']['kev_versao']} na v1 e {entrada['v2']['kev_versao']} na v2")
    try:
        v1_hora = datetime.fromisoformat(v1c.get("id") or "")
    except ValueError:
        v1_hora = None
    if v2_inicio is None or v1_hora is None:
        motivos.append("sem coleta da v2 alinhada com a da v1")
    elif abs(v2_inicio - v1_hora) > DEFASAGEM_MAX:
        motivos.append(f"defasagem de {abs(v2_inicio - v1_hora).total_seconds() / 3600:.1f} h entre as coletas")
    bruto = {
        "itens": {"v1": ri["itens_v1"], "v2": ri["itens_v2"], "so_v1": len(ri["so_v1"]), "so_v2": len(ri["so_v2"]),
                  "campos": {k: {"iguais": c["iguais"], "diferentes": c["diferentes"]}
                             for k, c in ri["campos"].items()}},
        "epss": {"v2_dia": epss_v2, "conferidos_em": sorted(outro)},
        "kev": {rel: {"total": c["total"], "pct": c["pct"], "pct_com_explicadas": c["pct_com_explicadas"]}
                for rel, c in rk.items() if c["total"]},
    }
    base = {"v1_coleta": v1c.get("id"), "dia": dia, "feito_em": agora.isoformat(timespec="seconds")}
    return {"resumo": _resumir(difs, motivos, fora, base), "entrada": entrada, "bruto": bruto, "contexto": ctx,
            "diferencas": difs}


def reclassificar(est, pasta: Path, log=print) -> int:
    """Aplica as explicações atuais (código e `convivencia_explicadas.json`) aos dias já gravados: um dia "sujo"
    vira limpo quando a diferença é investigada e a causa entra na lista. Devolve quantos dias mudaram."""
    est.executescript(ESQUEMA)
    exp, mudou = _explicadas(), 0
    for (dados,) in est.execute("SELECT dados FROM convivencia").fetchall():
        r = json.loads(dados)
        if "contexto" not in r:
            continue
        difs = classificar([{k: v for k, v in d.items() if k != "explicacao"} for d in r["diferencas"]],
                           r["contexto"], exp)
        s = r["resumo"]
        novo = _resumir(difs, s["nao_comparavel"], r["contexto"].get("fora") or {},
                        {k: s[k] for k in ("v1_coleta", "dia", "feito_em")})
        if novo != s or difs != r["diferencas"]:
            r["resumo"], r["diferencas"] = novo, difs
            gravar(est, pasta, r)
            mudou += 1
            log(f"convivência: {s['v1_coleta']} reclassificada ({s['nao_explicadas']} -> {novo['nao_explicadas']} "
                "não explicadas)")
    return mudou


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
        seguidos.append(s)
    pt_dias = [s["dia"] for s in seguidos
               if 0 < (date.fromisoformat(s["dia"]) - _patch_tuesday(date.fromisoformat(s["dia"]))).days <= 7]
    # o Patch Tuesday só vale com a Microsoft da v1 em dia nesse dia (senão o Windows não foi validado)
    pt = any("kev:windows" not in s.get("nao_validado", []) for s in seguidos if s["dia"] in pt_dias)
    dias = sorted({s["dia"] for s in seguidos})
    nao_validado = sorted({a for s in seguidos for a in s.get("nao_validado", [])})
    return {"dias_limpos_seguidos": len(dias), "dias": dias, "inclui_patch_tuesday": pt,
            "patch_tuesday_sem_microsoft_na_v1": bool(pt_dias) and not pt, "nao_validado": nao_validado,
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
    r = est.execute("SELECT max(inicio) FROM coleta WHERE motivo='convivencia' AND fim IS NOT NULL").fetchone()
    v2_inicio = datetime.fromisoformat(r[0]) if r and r[0] else None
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
                 lista_ubuntu=lista_ubuntu, v2_inicio=v2_inicio)
    gravar(est, pasta, r)
    s = r["resumo"]
    log(f"convivência: v1 {v1_id}, comparável={s['comparavel']}, diferenças {s['diferencas']} "
        f"({s['nao_explicadas']} não explicadas)")
    return r


def painel(est) -> dict:
    """O que vai para o estado.json: os últimos resumos e a situação do critério da troca."""
    rs = resumos(est)
    return {"ultimos": rs[-30:], "criterio": criterio(rs)}
