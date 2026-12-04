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
import urllib.request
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


def _baixar(url: str) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "radar-v2-convivencia"})
    with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310 - URL fixa do Pages da v1
        return json.loads(r.read())


def _explicadas() -> dict:
    return json.loads(EXPLICADAS.read_text(encoding="utf-8"))


# ---------------------------------------------------------------- classificação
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


def _explica_rhel(item: str, v1: dict, v2: dict, lista: list[dict]) -> str | None:
    difs = {rel for rel in set(v1) | set(v2) if sorted(map(tuple, v1.get(rel, []))) != sorted(map(tuple, v2.get(rel, [])))}
    for x in lista:
        if x["id"] == item and difs <= set(x["rel"]):
            return x["motivo"]
    return None


def classificar_itens(r: dict, exp: dict) -> list[dict]:
    out = []
    for i in r["so_v1"]:
        out.append({"tipo": "item_so_v1", "id": i, "explicacao": None})
    for i in r["so_v2"]:
        out.append({"tipo": "item_so_v2", "id": i, "explicacao": None})
    for campo, c in r["campos"].items():
        for d in c["exemplos"]:
            e = None
            if campo == "linhas_deb_ubu":
                e = _explica_ubuntu(d["v1"], d["v2"])
            elif campo == "pontuacao":
                e = _explica_pontuacao(d["v1"], d["v2"])
            elif campo == "linhas_rhel":
                e = _explica_rhel(d["id"], d["v1"], d["v2"], exp.get("linhas_rhel", []))
            out.append({"tipo": campo, "id": d["id"], "v1": d["v1"], "v2": d["v2"], "explicacao": e})
    return out


def classificar_kev(r: dict, exp: dict) -> list[dict]:
    fixas = {(x["cve"], x["rel"]): x["motivo"] for x in exp.get("kev", [])}
    out = []
    for rel, c in r.items():
        for d in c["exemplos"]:
            if d["tipo"] == "explicada_uct_retired":
                e = "Ubuntu: a v1 lia só active/ do UCT; o VEX traz 'decided to not fix' (adiado)"
            elif d["tipo"] == "explicada_fornecedor":
                e = "Windows: a v1 só consultava a Microsoft com fornecedor 'Microsoft' no KEV"
            else:
                e = fixas.get((d["cve"], rel))
            out.append({"tipo": f"kev_{d['tipo']}", "id": d["cve"], "rel": rel, "v1": d["v1"], "v2": d["v2"],
                        "explicacao": e})
    return out


# ---------------------------------------------------------------- comparação
def _kev_versao(downloads: Path) -> str | None:
    try:
        return json.loads((downloads / "kev.json").read_bytes()).get("catalogVersion")
    except (OSError, ValueError):
        return None


def comparar(serve_db: Path, downloads: Path, vulns: dict, exploradas: dict, fontes: list[dict],
             agora: datetime | None = None) -> dict:
    agora = agora or datetime.now(FUSO)
    dia = agora.astimezone(FUSO).date().isoformat()
    con = sqlite3.connect(f"file:{serve_db}?mode=ro", uri=True)
    v2_itens = [json.loads(d) for (d,) in con.execute("SELECT dados FROM item ORDER BY ordem")]
    meta = dict(con.execute("SELECT chave, valor FROM meta"))
    con.close()
    exp = _explicadas()
    ri = paridade_itens.comparar(vulns.get("itens", []), v2_itens, limite=None)
    rk = paridade.kev(exploradas, serve_db, limite=None)
    difs = classificar_itens(ri, exp) + classificar_kev(rk, exp)
    v1c = vulns.get("coleta") or {}
    entrada = {
        "v1": {"coleta": v1c.get("id"), "data": v1c.get("data"), "kev_versao": v1c.get("kev_versao"),
               "itens": len(vulns.get("itens", [])), "kev": len(exploradas.get("itens", []))},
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
                  "campos": {k: {"iguais": c["iguais"], "diferentes": c["diferentes"]} for k, c in ri["campos"].items()}},
        "kev": {rel: {"total": c["total"], "pct": c["pct"], "pct_com_explicadas": c["pct_com_explicadas"]}
                for rel, c in rk.items() if c["total"]},
    }
    resumo = {"v1_coleta": v1c.get("id"), "dia": dia, "feito_em": agora.isoformat(timespec="seconds"),
              "comparavel": not motivos, "nao_comparavel": motivos, "diferencas": len(difs),
              "explicadas": len(difs) - len(nao_exp), "nao_explicadas": len(nao_exp),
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


def talvez_rodar(est, serve_db: Path, downloads: Path, pasta: Path, fontes: list[dict], log=print) -> dict | None:
    """Roda se a v1 publicou uma coleta ainda não comparada. Devolve o resultado ou None."""
    est.executescript(ESQUEMA)
    vulns = _baixar(V1 + "vulns.json")
    v1_id = (vulns.get("coleta") or {}).get("id")
    if not v1_id or est.execute("SELECT 1 FROM convivencia WHERE v1_coleta=?", (v1_id,)).fetchone():
        return None
    exploradas = _baixar(V1 + "exploradas.json")
    if exploradas.get("gerado_em") != v1_id:
        log(f"convivência: exploradas.json ({exploradas.get('gerado_em')}) ainda não é da coleta {v1_id}")
        return None
    r = comparar(serve_db, downloads, vulns, exploradas, fontes)
    gravar(est, pasta, r)
    s = r["resumo"]
    log(f"convivência: v1 {v1_id}, comparável={s['comparavel']}, diferenças {s['diferencas']} "
        f"({s['nao_explicadas']} não explicadas)")
    return r
