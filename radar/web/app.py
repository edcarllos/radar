"""Site e API do Radar: WSGI puro, banco publicado aberto como imutável e só leitura.

Rotas
  /                      -> /pt/
  /pt/                   início
  /pt/cves               lista com filtros (GET; a URL é o estado)
  /pt/cve/CVE-AAAA-NNNN  página do CVE
  /pt/itens              itens curados (situação, decisão e prazo)
  /pt/item/<id>          página do item curado
  /pt/alertas            alertas nacionais (CTIR Gov e CAIS): título, data, CVEs e link, sem derivar conteúdo
  /pt/fontes             idade e estado de cada fonte, com atribuição e licença
  /pt/sobre              sobre, fontes e privacidade
  /api/v1/cves           mesma lista em JSON (limite até 200)
  /api/v1/cve/<id>       CVE em JSON
  /api/v1/itens          itens curados (resumo); /api/v1/item/<id> item completo
  /api/v1/alertas        alertas nacionais
  /api/v1/estado         estado do coletor (não vai para o cache)
  /api/v1/status         avisos de operação para o vigia do servidor (fonte atrasada, coleta presa)
  /api/v1/convivencia    fase 5: diff diário com a v1 (últimos resumos e critério da troca)
  /healthz               a API responde e há banco publicado
  /static/<hash>/<arq>   arquivos estáticos, cache de um ano
"""

import contextlib
import hashlib
import json
import re
import sqlite3
import threading
import time
from compression import zstd
from datetime import UTC, datetime
from email.utils import formatdate
from pathlib import Path
from urllib.parse import parse_qsl, quote, urlencode

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .. import config, cve, distros
from . import atualizar, consultas, feeds, textos
from . import status as operacao

AQUI = Path(__file__).parent
ESTATICOS = AQUI / "static"
LIMITE_CONSULTA_S = 0.8
RE_CVE_ROTA = re.compile(r"^/(pt|en)/cve/(CVE-\d{4}-\d{4,7})$")
RE_API_CVE = re.compile(r"^/api/v1/cve/(CVE-\d{4}-\d{4,7})$")
RE_MES = re.compile(r"^\d{4}-(0[1-9]|1[0-2])$")
POR_PAGINA_KEV = 50
FAMILIAS = ("debian", "ubuntu", "rhel", "windows")
RE_ITEM = re.compile(r"^[a-z0-9][a-z0-9-]{1,80}$")
SITUACOES_ITEM = ("explorado", "urgente", "atencao", "nao_afetado")
FONTES_ALERTA = {"ctir": "CTIR Gov", "cais": "CAIS/RNP"}
TIPOS = {".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml",
         ".woff2": "font/woff2", ".ico": "image/x-icon", ".png": "image/png"}
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "
       "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
SEGURANCA = [
    ("Content-Security-Policy", CSP),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=(), interest-cohort=()"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
]
CACHE_PUBLICO = "public, max-age=60, s-maxage=900"
PRAZOS = {"agir_agora": 1, "agir_em_breve": 7, "acompanhar_de_perto": 30, "acompanhar": 90}


class ConsultaLenta(Exception):
    pass


def _hash_estaticos() -> str:
    h = hashlib.sha256()
    for p in sorted(ESTATICOS.rglob("*")):
        if p.is_file():
            h.update(p.name.encode())
            h.update(p.read_bytes())
    return h.hexdigest()[:12]


class Banco:
    """Uma conexão por thread com a geração publicada; reabre quando o link "atual" muda."""

    def __init__(self):
        self._local = threading.local()

    def conexao(self) -> sqlite3.Connection | None:
        caminho = config.serve_atual()
        if caminho is None or not caminho.exists():
            return None
        atual = getattr(self._local, "caminho", None)
        if atual != caminho:
            velho = getattr(self._local, "con", None)
            if velho is not None:
                velho.close()
            con = sqlite3.connect(f"file:{caminho}?mode=ro&immutable=1", uri=True, check_same_thread=False)
            con.row_factory = sqlite3.Row
            con.execute("PRAGMA query_only=1")
            con.execute("PRAGMA cache_size=-16000")
            con.execute("PRAGMA mmap_size=268435456")
            self._local.con, self._local.caminho = con, caminho
            self._local.meta = dict(con.execute("SELECT chave, valor FROM meta").fetchall())
            self._local.contagem = dict(con.execute("SELECT chave, n FROM contagem").fetchall())
            self._local.tabelas = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            self._local.indices = frozenset(
                r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='index'"))
        return self._local.con

    @property
    def meta(self) -> dict:
        return getattr(self._local, "meta", {})

    @property
    def tabelas(self) -> set:
        return getattr(self._local, "tabelas", set())

    @property
    def indices(self) -> frozenset:
        return getattr(self._local, "indices", frozenset())

    @property
    def contagem(self) -> dict:
        return getattr(self._local, "contagem", {})

    def consultar(self, sql: str, args=()) -> list[sqlite3.Row]:
        con = self.conexao()
        prazo = time.monotonic() + LIMITE_CONSULTA_S
        con.set_progress_handler(lambda: 1 if time.monotonic() > prazo else 0, 20_000)
        try:
            return con.execute(sql, args).fetchall()
        except sqlite3.OperationalError as e:
            if "interrupted" in str(e):
                raise ConsultaLenta from e
            raise
        finally:
            con.set_progress_handler(None, 0)


class Resposta:
    def __init__(self, status: str, corpo: bytes = b"", tipo: str = "text/html; charset=utf-8",
                 cabecalhos: list | None = None, cache: str | None = None, arquivo: Path | None = None):
        self.status, self.corpo, self.tipo, self.arquivo = status, corpo, tipo, arquivo
        self.cabecalhos = list(cabecalhos or [])
        self.cache = cache


def _json(dados, status="200 OK", cache=CACHE_PUBLICO) -> Resposta:
    return Resposta(status, json.dumps(dados, ensure_ascii=False, separators=(",", ":"), default=str).encode(),
                    "application/json; charset=utf-8", cache=cache)


def _redirecionar(destino: str, permanente: bool = True) -> Resposta:
    return Resposta("301 Moved Permanently" if permanente else "302 Found", b"",
                    cabecalhos=[("Location", destino)], cache=CACHE_PUBLICO if permanente else "no-store")


# ---------- dados de um CVE ----------
def _metricas(r: dict) -> list[dict]:
    out = []
    for chave, versao in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"),
                          ("cvssMetricV2", "2.0")):
        for m in (r.get("metrics") or {}).get(chave) or []:
            d = m.get("cvssData") or {}
            out.append({"versao": versao, "nota": d.get("baseScore"), "vetor": d.get("vectorString"),
                        "severidade": d.get("baseSeverity") or m.get("baseSeverity"), "fonte": m.get("source"),
                        "tipo": m.get("type")})
    return out


def _ssvc_cisa(r: dict) -> dict | None:
    for item in (r.get("metrics") or {}).get("ssvcV203") or []:
        op = {}
        for o in (item.get("ssvcData") or {}).get("options", []):
            op.update(o)
        return {"fonte": item.get("source"), "data": (item.get("ssvcData") or {}).get("timestamp"), **op}
    return None


def _produtos(r: dict) -> list[dict]:
    """Faixas de versão afetadas por fornecedor/produto, como a NVD descreve (só critérios vulneráveis)."""
    vistos: dict[tuple, dict] = {}
    for cfg in r.get("configurations") or []:
        for no in cfg.get("nodes") or []:
            for cm in no.get("cpeMatch") or []:
                if not cm.get("vulnerable"):
                    continue
                p = (cm.get("criteria") or "").split(":")
                if len(p) < 6:
                    continue
                chave = (p[3], p[4])
                d = vistos.setdefault(chave, {"fornecedor": p[3], "produto": p[4], "faixas": []})
                faixa = {k: cm[k] for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding",
                                            "versionEndExcluding") if cm.get(k)}
                if not faixa and p[5] not in ("*", "-", ""):
                    faixa = {"versao": p[5].replace("\\", "")}
                if faixa and faixa not in d["faixas"] and len(d["faixas"]) < 30:
                    d["faixas"].append(faixa)
    return sorted(vistos.values(), key=lambda x: (x["fornecedor"], x["produto"]))[:100]


GRUPOS_REF = (("correcao", {"Patch", "Mitigation"}), ("aviso", {"Vendor Advisory", "Third Party Advisory",
                                                                   "US Government Resource"}),
              ("exploit", {"Exploit"}))


def _referencias(r: dict) -> dict[str, list]:
    grupos = {"correcao": [], "aviso": [], "exploit": [], "outras": []}
    por_url: dict[str, set] = {}
    for ref in r.get("references") or []:  # a mesma URL vem de várias fontes (NVD, CNA, CISA): junta as tags
        url = ref.get("url", "")
        if url.startswith(("https://", "http://")):
            por_url.setdefault(url, set()).update(ref.get("tags") or [])
    for url, tags in por_url.items():
        destino = next((g for g, ts in GRUPOS_REF if tags & ts), "outras")
        if len(grupos[destino]) < 60:
            grupos[destino].append({"url": url, "tags": sorted(tags)})
    return grupos


def detalhe(db: Banco, cve_id: str) -> dict | None:
    n = cve.para_int(cve_id)
    linhas = db.consultar("SELECT c.*, b.dados FROM cve c JOIN nvd_blob b USING(cve) WHERE c.cve = ?", (n,))
    if not linhas:
        return None
    c = dict(linhas[0])
    r = json.loads(zstd.decompress(c.pop("dados")))
    kev = db.consultar("SELECT * FROM kev WHERE cve = ?", (n,))
    eventos = db.consultar("SELECT quando, fonte, tipo, detalhe FROM evento WHERE cve = ? ORDER BY quando DESC", (n,))
    cwes = [w for w in ((d.get("value"), x.get("source"), x.get("type"))
                        for x in r.get("weaknesses") or [] for d in x.get("description") or [])
            if (w[0] or "").startswith("CWE-")]
    return {
        "id": cve_id,
        "descricao": next((d.get("value", "") for d in r.get("descriptions") or [] if d.get("lang") == "en"), ""),
        "publicado": c["publicado"], "modificado": c["modificado"], "status": c["status"],
        "fonte_cna": r.get("sourceIdentifier"),
        "cvss": {"nota": c["cvss"], "versao": c["cvss_versao"], "fonte": c["cvss_fonte"],
                 "severidade": c["severidade"]},
        "metricas": _metricas(r),
        "epss": {"nota": c["epss"], "percentil": c["epss_pct"], "modelo": db.meta.get("epss_modelo")},
        "kev": dict(kev[0]) | {"cve": cve_id} if kev else None,
        "ssvc": {"exploracao": c["ssvc_expl"], "automatizavel": bool(c["ssvc_auto"]),
                 "impacto_total": bool(c["ssvc_total"]), "fonte": c["ssvc_fonte"], "cisa": _ssvc_cisa(r)},
        "decisao": {"codigo": c["decisao"], "prazo_dias": PRAZOS[c["decisao"]],
                    "missao": db.meta.get("missao_padrao") or "media", "rotulo": "sugestão do Radar"},
        "cwes": [{"id": w[0], "fonte": w[1], "tipo": w[2]} for w in cwes],
        "produtos": _produtos(r),
        "referencias": _referencias(r),
        "distros": correcao(db, n, cve_id),
        "comentarios": [x.get("comment") for x in r.get("vendorComments") or [] if x.get("comment")][:5],
        "eventos": [dict(e) for e in eventos],
        "itens": itens_do_cve(db, n),
        "alertas": alertas_do_cve(db, n),
        "fonte": "NVD", "aviso_nvd": "This product uses the NVD API but is not endorsed or certified by the NVD.",
    }


FONTE_DISTRO = {
    "debian": ("Debian Security Tracker", "https://security-tracker.debian.org/tracker/{id}"),
    "ubuntu": ("Ubuntu CVE Tracker (Canonical)", "https://ubuntu.com/security/{id}"),
    "rhel": ("Red Hat (CC BY 4.0)", "https://access.redhat.com/security/cve/{id}"),
    "windows": ("Microsoft Security Update Guide", "https://msrc.microsoft.com/update-guide/vulnerability/{id}"),
}


def link_aviso(aviso: str) -> str | None:
    if aviso.startswith("USN-"):
        return f"https://ubuntu.com/security/notices/{aviso}"
    if aviso.startswith("RHSA-"):
        return f"https://access.redhat.com/errata/{aviso}"
    if aviso.startswith("KB") and aviso[2:].isdigit():
        return f"https://support.microsoft.com/help/{aviso[2:]}"
    if aviso.startswith(("DSA-", "DLA-")):
        return f"https://security-tracker.debian.org/tracker/{aviso}"
    return None


def correcao(db: Banco, n: int, cve_id: str) -> list[dict]:
    """Por versão de sistema: o pior caso (como na v1) e as linhas por pacote."""
    pior = {r["rel"]: dict(r) for r in db.consultar("SELECT rel, estado, versao, pacote FROM cve_distro WHERE cve = ?",
                                                    (n,))}
    linhas: dict[str, list] = {}
    for r in db.consultar("SELECT rel, tipo, pacote, estado, versao, aviso FROM distro WHERE cve = ? "
                          "ORDER BY rel, estado, pacote", (n,)):
        linhas.setdefault(r["rel"], []).append(dict(r))
    out = []
    for rel, info in distros.VERSOES.items():
        ls = linhas.get(rel, [])
        if not ls and rel not in pior:
            continue
        ordem = {e: i for i, e in enumerate(distros.ESTADOS)}
        ls.sort(key=lambda x: (ordem.get(x["estado"], 9), x["pacote"]))
        for x in ls:
            x["link_aviso"] = link_aviso(x["aviso"]) if x["aviso"] else None
        nome, url = FONTE_DISTRO[info["familia"]]
        out.append({"rel": rel, "rotulo": info["rotulo"], "familia": info["familia"], "pior": pior.get(rel),
                    "pacotes": ls[:40], "mais": max(len(ls) - 40, 0), "fonte": nome, "url": url.format(id=cve_id)})
    return out


def lista(db: Banco, f: consultas.Filtro, limite: int) -> dict:
    if f.p.keys() - {"depois", "limite"}:
        est = consultas.sql_estimativa(f, db.contagem.get("rejeitados", 0))
        if est and db.consultar(est[0], est[1])[0][0] >= est[2]:
            total = consultas.LIMITE_CONTAGEM + 1
        else:
            sql_c, args_c = consultas.sql_contagem(f, db.indices)
            total = db.consultar(sql_c, args_c)[0][0]
        exato = total <= consultas.LIMITE_CONTAGEM
    else:  # sem filtro: o total exato vem pronto da publicação
        total = db.contagem.get("cves", 0) - db.contagem.get("rejeitados", 0)
        exato = True
    # a contagem vem antes: com muitos resultados, percorrer o índice da ordem é mais rápido (ver consultas)
    varrer = consultas.so_conjuntos(f) and total >= consultas.VARRER_MIN
    sql, args = consultas.sql_lista(f, limite, varrer, db.indices)
    linhas = [dict(x) for x in db.consultar(sql, args)]
    proxima = consultas.cursor_de(linhas[limite - 1]) if len(linhas) > limite else None
    linhas = linhas[:limite]
    for x in linhas:
        x.pop("chave", None)
        x["id"] = cve.para_id(x.pop("cve"))
        x["kev"] = bool(x["kev"])
        x["ransomware"] = bool(x["ransomware"])
    return {"total": total if exato else consultas.LIMITE_CONTAGEM, "total_mais": not exato,
            "itens": linhas, "proxima": proxima}


# ---------- itens curados, alertas nacionais e fontes ----------
def itens_do_cve(db: Banco, n: int) -> list[dict]:
    if "item_cve" not in db.tabelas:
        return []
    return [dict(r) for r in db.consultar(
        "SELECT i.id, i.titulo, i.situacao, i.decisao, i.vence_em FROM item_cve x JOIN item i ON i.id = x.item "
        "WHERE x.cve = ? ORDER BY i.ordem", (n,))]


def alertas_do_cve(db: Banco, n: int) -> list[dict]:
    if "alerta_cve" not in db.tabelas:
        return []
    return [dict(r) for r in db.consultar(
        "SELECT a.url, a.fonte, a.data, a.titulo, a.assinatura FROM alerta_cve x JOIN alerta a ON a.url = x.url "
        "WHERE x.cve = ? ORDER BY a.data DESC", (n,))]


def _params(qs: str, permitidos: dict) -> dict:
    """Parâmetros de uma lista fechada: desconhecido, repetido ou fora dos valores aceitos dá 400."""
    out = {}
    for k, v in parse_qsl(qs, keep_blank_values=True):
        if k not in permitidos or k in out:
            raise consultas.ParametroInvalido(k)
        if v == "":
            continue
        if v not in permitidos[k]:
            raise consultas.ParametroInvalido(f"{k}={v}")
        out[k] = v
    return out


def _canonica(p: dict, ordem: tuple) -> str:
    return urlencode([(k, p[k]) for k in ordem if k in p])


def lista_itens(db: Banco, p: dict | None = None) -> list[dict]:
    if "item" not in db.tabelas:
        return []
    p = p or {}
    sql, args = "SELECT id, situacao, decisao, vence_em, kev, publicado, tecnologia, titulo, dados FROM item", []
    cond = []
    if p.get("situacao"):
        cond.append("situacao = ?")
        args.append(p["situacao"])
    if p.get("tecnologia"):
        cond.append("tecnologia = ?")
        args.append(p["tecnologia"])
    if cond:
        sql += " WHERE " + " AND ".join(cond)
    out = []
    for r in db.consultar(sql + " ORDER BY ordem", args):
        d = json.loads(r["dados"])
        out.append({"id": r["id"], "titulo": r["titulo"], "tecnologia": r["tecnologia"], "situacao": r["situacao"],
                    "decisao": d["decisao"], "kev": r["kev"], "ransomware": d.get("ransomware"),
                    "publicado_em": r["publicado"], "cves": len(d.get("cves") or []), "pontuacao": d.get("pontuacao"),
                    "atualizado_em": d.get("atualizado_em"), "coletado_em": d.get("coletado_em")})
    return out


def item(db: Banco, item_id: str) -> dict | None:
    if "item" not in db.tabelas:
        return None
    r = db.consultar("SELECT dados FROM item WHERE id = ?", (item_id,))
    if not r:
        return None
    d = json.loads(r[0]["dados"])
    d["decisao"]["rotulo"] = "sugestão do Radar"
    d.pop("revisao", None)
    return d


def linhas_item(d: dict) -> list[dict]:
    """Linhas por versão de sistema na ordem de `distros.VERSOES`, com o link do aviso."""
    out = []
    for rel, info in distros.VERSOES.items():
        ls = (d.get("linhas") or {}).get(rel)
        if not ls:
            continue
        for x in ls:
            x["link_aviso"] = link_aviso(x.get("aviso") or "") if x.get("aviso") else None
        out.append({"rel": rel, "rotulo": info["rotulo"], "familia": info["familia"], "linhas": ls})
    return out


def lista_alertas(db: Banco, fonte: str | None = None, limite: int = 500) -> list[dict]:
    if "alerta" not in db.tabelas:
        return []
    sql, args = "SELECT url, fonte, data, titulo, cves, assinatura FROM alerta", []
    if fonte:
        sql += " WHERE fonte = ?"
        args.append(FONTES_ALERTA[fonte])
    out = []
    for r in db.consultar(sql + " ORDER BY data DESC, url LIMIT ?", (*args, limite)):
        out.append(dict(r) | {"cves": json.loads(r["cves"])})
    return out


# nome -> (rótulo, endereço, licença ou termos, horas até contar como atrasada)
FONTES = {
    "nvd": ("NVD API 2.0 (NIST)", "https://nvd.nist.gov/developers/vulnerabilities",
            "Domínio público (EUA); aviso da NVD", 6),
    "kev": ("CISA KEV", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "CC0 1.0", 6),
    "epss": ("EPSS (FIRST)", "https://www.first.org/epss/", "Uso livre com atribuição ao FIRST", 30),
    "curadoria": ("Curadoria do Radar (v1)", "https://github.com/edcarllos/radar-vulnerabilidades",
                  "CC BY 4.0", 6),
    "debian": ("Debian Security Tracker", "https://security-tracker.debian.org/tracker/", "Dados públicos do Debian",
               30),
    "dsa": ("Debian DSA/DLA (salsa)", "https://salsa.debian.org/security-tracker-team/security-tracker",
            "Dados públicos do Debian", 6),
    "ubuntu": ("Ubuntu OVAL e VEX (Canonical)", "https://security-metadata.canonical.com/",
               "Dados públicos da Canonical", 30),
    "usn": ("Ubuntu Security Notices", "https://ubuntu.com/security/notices", "Dados públicos da Canonical", 6),
    "ubuntu_cve": ("Ubuntu por CVE (itens curados)", "https://ubuntu.com/security/cves",
                   "Dados públicos da Canonical", 30),
    "redhat": ("Red Hat CSAF/VEX", "https://security.access.redhat.com/data/csaf/v2/vex/", "CC BY 4.0", 30),
    "msrc": ("Microsoft Security Update Guide (CVRF)", "https://msrc.microsoft.com/update-guide/",
             "Termos de uso da Microsoft", 30),
    "nacionais": ("CTIR Gov (GSI) e CAIS/RNP", "https://www.gov.br/gsi/pt-br/assuntos/ctir",
                  "Só título, data, CVEs e link; conteúdo na fonte", 6),
}


def saude_fontes(estado: dict) -> list[dict]:
    agora = datetime.now(UTC)
    por_nome = {f.get("nome"): f for f in estado.get("fontes") or []}
    out = []
    for nome, (rotulo, url, licenca, horas) in FONTES.items():
        f = por_nome.get(nome) or {}
        ok = f.get("ultimo_ok")
        idade = None
        if ok:
            with contextlib.suppress(ValueError):
                idade = (agora - datetime.fromisoformat(ok.replace("Z", "+00:00"))).total_seconds() / 3600
        if not ok:
            situacao = "sem_dados"
        elif idade is not None and idade > horas:
            situacao = "atrasada"
        elif f.get("erro") and f.get("ultima_tentativa", "") > ok:
            situacao = "falhou"
        else:
            situacao = "ok"
        out.append({"nome": nome, "rotulo": rotulo, "url": url, "licenca": licenca, "limite_horas": horas,
                    "situacao": situacao, "ultimo_ok": ok, "ultima_tentativa": f.get("ultima_tentativa"),
                    "idade_horas": round(idade, 1) if idade is not None else None,
                    "erro": (f.get("erro") or "")[:200] or None})
    return out


def _pedacos(arq: Path, tamanho: int = 256 * 1024):
    with open(arq, "rb") as f:
        while bloco := f.read(tamanho):
            yield bloco


TIPOS_DOWNLOAD = {"cves.csv.gz": "application/gzip", "kev-distros.csv": "text/csv; charset=utf-8",
                  "itens.json": "application/json; charset=utf-8", "alertas.json": "application/json; charset=utf-8",
                  "NOTICE.txt": "text/plain; charset=utf-8"}


# ---------- relatório mensal e exploradas ----------
def relatorios(db: Banco) -> list[dict]:
    if "relatorio" not in db.tabelas:
        return []
    return [{"mes": m, "parcial": bool(p)} for m, p in db.consultar("SELECT mes, parcial FROM relatorio "
                                                                    "ORDER BY mes DESC")]


def relatorio_mes(db: Banco, mes: str) -> dict | None:
    if "relatorio" not in db.tabelas:
        return None
    r = db.consultar("SELECT dados FROM relatorio WHERE mes = ?", (mes,))
    return json.loads(r[0]["dados"]) if r else None


def exploradas(db: Banco, pagina: int, familia: str | None, todos: bool = False) -> dict:
    """KEV × versões acompanhadas. Por padrão só os CVEs que alguma versão (da família, se escolhida) lista: os
    outros são linhas só de "–" (77% do catálogo em 12/2026). todos=True mostra o catálogo inteiro, como a v1."""
    total = db.contagem.get("kev", 0)
    rels = [r for r, i in distros.VERSOES.items() if not familia or i["familia"] == familia]
    filtro, args = "", []
    if not todos and "cve_distro" in db.tabelas:
        marcas = ",".join("?" * len(rels))
        filtro = f" AND EXISTS (SELECT 1 FROM cve_distro d WHERE d.cve = c.cve AND d.rel IN ({marcas}))"
        args = rels
    n = db.consultar(f"SELECT count(*) AS n FROM cve c WHERE c.kev = 1{filtro}", args)[0]["n"] if filtro else total
    linhas = [dict(r) for r in db.consultar(
        "SELECT c.cve, c.kev_data, c.ransomware, c.cvss, c.severidade, k.fornecedor, k.produto FROM cve c "
        f"JOIN kev k USING(cve) WHERE c.kev = 1{filtro} ORDER BY c.kev_data DESC, c.cve DESC LIMIT ? OFFSET ?",
        (*args, POR_PAGINA_KEV, (pagina - 1) * POR_PAGINA_KEV))]
    estados: dict[tuple, dict] = {}
    if linhas and "cve_distro" in db.tabelas:
        ids = [x["cve"] for x in linhas]
        marcas = ",".join("?" * len(ids))
        for r in db.consultar(f"SELECT cve, rel, estado, versao FROM cve_distro WHERE cve IN ({marcas})", ids):
            estados[(r["cve"], r["rel"])] = {"estado": r["estado"], "versao": r["versao"]}
    for x in linhas:
        x["id"] = cve.para_id(x["cve"])
        x["rels"] = [estados.get((x["cve"], r)) for r in rels]
    colunas = []
    for r in rels:
        info = distros.VERSOES[r]
        colunas.append({"rel": r, "rotulo": info["rotulo"], "nome": info["rotulo"].split(" (")[0],
                        "sub": info.get("codinome")})
    return {"linhas": linhas, "colunas": colunas, "total": total, "n": n, "todos": todos,
            "paginas": max((n + POR_PAGINA_KEV - 1) // POR_PAGINA_KEV, 1)}


def por_mes(alertas: list[dict]) -> list[tuple[str, list[dict]]]:
    """Alertas (já do mais novo para o mais antigo) agrupados por mês AAAA-MM, na mesma ordem."""
    grupos: list[tuple[str, list[dict]]] = []
    for a in alertas:
        mes = (a.get("data") or "")[:7] or "—"
        if not grupos or grupos[-1][0] != mes:
            grupos.append((mes, []))
        grupos[-1][1].append(a)
    return grupos


# ---------- aplicação ----------
class App:
    def __init__(self):
        self.db = Banco()
        self.versao_estaticos = _hash_estaticos()
        self.jinja = Environment(loader=FileSystemLoader(AQUI / "templates"), autoescape=select_autoescape(),
                                 trim_blocks=True, lstrip_blocks=True)
        self.jinja.globals.update(estatico=lambda nome: f"/static/{self.versao_estaticos}/{nome}",
                                  para_id=cve.para_id, quote=quote, prazos=PRAZOS,
                                  link_aviso=link_aviso)
        self.jinja.filters.update(textos.FILTROS)

    def __call__(self, environ, start_response):
        try:
            r = self.rotear(environ)
        except consultas.ParametroInvalido as e:
            r = self.erro(environ, "400 Bad Request", "erro.parametro", str(e))
        except ConsultaLenta:
            r = self.erro(environ, "503 Service Unavailable", "erro.lenta")
            r.cabecalhos.append(("Retry-After", "30"))
        except sqlite3.DatabaseError:
            r = self.erro(environ, "503 Service Unavailable", "erro.banco")
            r.cabecalhos.append(("Retry-After", "60"))
        cab = [("Content-Type", r.tipo), *SEGURANCA, *r.cabecalhos]
        cab.append(("Cache-Control", r.cache or "no-store"))
        etag = None
        if r.cache == CACHE_PUBLICO and r.status.startswith("200") and self.db.meta:
            etag = f'"{self.db.meta.get("coleta", "0")}-{config.BUILD}-{self.versao_estaticos}"'
            cab.append(("ETag", etag))
            if environ.get("HTTP_IF_NONE_MATCH") == etag:
                start_response("304 Not Modified", [c for c in cab if c[0] != "Content-Type"])
                return [b""]
        if r.arquivo is not None:  # download grande: em pedaços, sem carregar na memória
            cab.append(("Content-Length", str(r.arquivo.stat().st_size)))
            start_response(r.status, cab)
            return [] if environ.get("REQUEST_METHOD") == "HEAD" else _pedacos(r.arquivo)
        corpo = b"" if environ.get("REQUEST_METHOD") == "HEAD" else r.corpo
        cab.append(("Content-Length", str(len(corpo))))
        start_response(r.status, cab)
        return [corpo]

    def pagina(self, modelo: str, lingua: str, caminho: str, status="200 OK", cache=CACHE_PUBLICO, **ctx) -> Resposta:
        t = textos.Textos(lingua)
        meta = self.db.meta or {}
        hoje = textos.hoje_brasilia(meta.get("gerado_em"))  # data dos dados, coerente com o ETag
        html = self.jinja.get_template(modelo).render(
            t=t, lingua=lingua, caminho=caminho, meta=self.db.meta, contagem=self.db.contagem, hoje=hoje, **ctx)
        return Resposta(status, html.encode(), cache=cache)

    def erro(self, environ, status: str, chave: str, detalhe: str = "") -> Resposta:
        caminho = environ.get("PATH_INFO", "/")
        if caminho.startswith("/api/") or caminho == "/healthz":
            return _json({"erro": chave, "detalhe": detalhe}, status, cache="no-store")
        lingua = "en" if caminho.startswith("/en/") else "pt"
        return self.pagina("erro.html", lingua, caminho, status=status, cache="no-store", chave=chave,
                           detalhe=detalhe, codigo=status.split()[0])

    def rotear(self, environ) -> Resposta:
        metodo = environ.get("REQUEST_METHOD", "GET")
        caminho = environ.get("PATH_INFO", "/") or "/"
        qs = environ.get("QUERY_STRING", "")
        if caminho == "/api/v1/refresh":
            if metodo != "POST":
                return Resposta("405 Method Not Allowed", b"", cabecalhos=[("Allow", "POST")])
            if not atualizar.mesma_origem(environ, config.SITE):
                return _json({"erro": "origem"}, "403 Forbidden", cache="no-store")
            status, corpo, cab = atualizar.pedir(config.PEDIDOS, self.estado_coletor)
            r = _json(corpo, status, cache="no-store")
            r.cabecalhos += cab
            return r
        if metodo not in ("GET", "HEAD"):
            return Resposta("405 Method Not Allowed", b"", cabecalhos=[("Allow", "GET, HEAD")])
        if caminho.startswith("/static/"):
            return self.estatico(caminho)
        if caminho == "/healthz":
            # só "a API responde": a carga inicial ou uma fonte atrasada não derrubam o healthcheck
            dados = self.db.conexao() is not None
            return _json({"ok": True, "dados": dados, "coleta": self.db.meta.get("coleta"),
                          "gerado_em": self.db.meta.get("gerado_em")}, cache="no-store")
        if caminho == "/.well-known/security.txt":
            return Resposta("200 OK", SECURITY_TXT.encode(), "text/plain; charset=utf-8", cache=CACHE_PUBLICO)
        if caminho == "/api/v1/estado":
            return _json(self.estado(), cache="no-store")
        if caminho == "/api/v1/status":
            av = operacao.avisos(self.estado_coletor())
            return _json({"ok": not av, "avisos": av}, cache="no-store")
        if caminho == "/api/v1/convivencia":
            c = self.estado_coletor().get("convivencia")
            return _json({"ativa": c is not None, **(c or {})}, cache="no-store")
        if caminho in ("/", "/pt", "/en"):
            return _redirecionar("/en/" if caminho == "/en" else "/pt/")
        if self.db.conexao() is None:
            return self.erro(environ, "503 Service Unavailable", "erro.sem_dados")
        if caminho.startswith("/downloads/"):
            return self.download(caminho[11:])
        if caminho == "/api/v1/cves":
            f = consultas.ler(qs, api=True)
            if f.canonica != qs:
                return _redirecionar("/api/v1/cves" + (f"?{f.canonica}" if f.canonica else ""))
            if f.get("q") and consultas.id_cve(f.get("q")):
                return _redirecionar(f"/api/v1/cve/{consultas.id_cve(f.get('q'))}", permanente=False)
            d = lista(self.db, f, int(f.get("limite", str(consultas.MAX_API // 4))))
            return _json(d | {"coleta": self.db.meta.get("coleta"), "aviso_nvd": AVISO_NVD})
        if m := RE_API_CVE.match(caminho):
            d = detalhe(self.db, m[1]) if cve.valido(m[1]) else None
            return _json(d) if d else _json({"erro": "nao_encontrado"}, "404 Not Found")
        if caminho == "/api/v1/itens":
            p = self.params_itens(qs)
            return _json({"itens": lista_itens(self.db, p), "coleta": self.db.meta.get("coleta"),
                          "aviso": "Decisão e prazo: sugestão do Radar."})
        if caminho.startswith("/api/v1/item/"):
            i = caminho.rsplit("/", 1)[1]
            d = item(self.db, i) if RE_ITEM.match(i) else None
            return _json(d) if d else _json({"erro": "nao_encontrado"}, "404 Not Found")
        if caminho.startswith("/api/v1/relatorio/") and RE_MES.match(caminho[18:]):
            d = relatorio_mes(self.db, caminho[18:])
            return _json(d) if d else _json({"erro": "nao_encontrado"}, "404 Not Found")
        if caminho == "/api/v1/alertas":
            p = _params(qs, {"fonte": tuple(FONTES_ALERTA)})
            return _json({"alertas": lista_alertas(self.db, p.get("fonte")), "coleta": self.db.meta.get("coleta"),
                          "aviso": "Só título, data, CVEs e link; o conteúdo está na fonte."})
        lingua = caminho[1:3]
        if lingua not in ("pt", "en") or caminho[3:4] != "/":
            return self.erro(environ, "404 Not Found", "erro.nao_encontrado")
        resto = caminho[3:]
        if resto == "/":
            return self.inicio(lingua, caminho)
        if resto == "/cves":
            f = consultas.ler(qs)
            if f.canonica != qs:
                return _redirecionar(caminho + (f"?{f.canonica}" if f.canonica else ""))
            if f.get("q") and consultas.id_cve(f.get("q")):
                return _redirecionar(f"/{lingua}/cve/{consultas.id_cve(f.get('q'))}", permanente=False)
            return self.pagina("cves.html", lingua, caminho, f=f, r=lista(self.db, f, consultas.POR_PAGINA),
                               ordens=list(consultas.ORDENS), decisoes=list(reversed(DECISOES_LISTA)),
                               versoes=distros.VERSOES, situacoes=list(consultas.SITUACOES))
        if m := RE_CVE_ROTA.match(caminho):
            d = detalhe(self.db, m[2]) if cve.valido(m[2]) else None
            if d is None:
                return self.erro(environ, "404 Not Found", "erro.cve_nao_encontrado", m[2])
            return self.pagina("cve.html", lingua, caminho, c=d)
        if resto == "/itens":
            p = self.params_itens(qs)
            can = _canonica(p, ("situacao", "tecnologia"))
            if can != qs:
                return _redirecionar(caminho + (f"?{can}" if can else ""))
            return self.pagina("itens.html", lingua, caminho, itens=lista_itens(self.db, p), p=p,
                               situacoes=SITUACOES_ITEM, tecnologias=self.tecnologias())
        if resto.startswith("/item/"):
            i = resto[6:]
            d = item(self.db, i) if RE_ITEM.match(i) else None
            if d is None:
                return self.erro(environ, "404 Not Found", "erro.item_nao_encontrado", i)
            return self.pagina("item.html", lingua, caminho, i=d, distros_item=linhas_item(d),
                               tecnologias=self.tecnologias())
        if resto == "/alertas":
            p = _params(qs, {"fonte": tuple(FONTES_ALERTA)})
            if _canonica(p, ("fonte",)) != qs:
                return _redirecionar(caminho + (f"?{_canonica(p, ('fonte',))}" if p else ""))
            alertas = lista_alertas(self.db, p.get("fonte"))
            return self.pagina("alertas.html", lingua, caminho, alertas=alertas, meses=por_mes(alertas),
                               p=p, fontes_alerta=FONTES_ALERTA)
        if resto == "/fontes":
            return self.pagina("fontes.html", lingua, caminho, cache="public, max-age=60, s-maxage=60",
                               fontes=saude_fontes(est := self.estado()), coletor=est)
        if resto.startswith("/feeds/") and resto.endswith(".atom") and resto[7:-5] in feeds.FEEDS:
            corpo = feeds.gerar(resto[7:-5], self.db, textos.Textos(lingua), lingua, config.SITE)
            return Resposta("200 OK", corpo, "application/atom+xml; charset=utf-8", cache=CACHE_PUBLICO)
        if resto == "/relatorio":
            return self.pagina("relatorios.html", lingua, caminho, meses=relatorios(self.db))
        if resto.startswith("/relatorio/") and RE_MES.match(resto[11:]):
            d = relatorio_mes(self.db, resto[11:])
            if d is None:
                return self.erro(environ, "404 Not Found", "erro.nao_encontrado")
            return self.pagina("relatorio.html", lingua, caminho, r=d, versoes=distros.VERSOES)
        if resto == "/exploradas":
            p = _params(qs, {"pagina": tuple(str(i) for i in range(2, 200)), "familia": FAMILIAS, "todos": ("1",)})
            can = _canonica(p, ("familia", "todos", "pagina"))
            if can != qs:
                return _redirecionar(caminho + (f"?{can}" if can else ""))
            pg = int(p.get("pagina", "1"))
            d = exploradas(self.db, pg, p.get("familia"), todos="todos" in p)
            if pg > d["paginas"]:
                return self.erro(environ, "404 Not Found", "erro.nao_encontrado")
            return self.pagina("exploradas.html", lingua, caminho, d=d, p=p, pg=pg, familias=FAMILIAS)
        if resto in ("/sobre", "/privacidade", "/api", "/conformidade"):
            return self.pagina("texto.html", lingua, caminho, pagina=resto[1:])
        return self.erro(environ, "404 Not Found", "erro.nao_encontrado")

    def inicio(self, lingua: str, caminho: str) -> Resposta:
        kev = self.db.consultar(
            "SELECT c.cve, c.descricao, c.cvss, c.severidade, c.epss, c.kev_data, c.ransomware, k.fornecedor, "
            "k.produto, k.nome FROM cve c JOIN kev k USING(cve) WHERE c.kev = 1 "
            "ORDER BY c.kev_data DESC, c.cve DESC LIMIT 15")
        eventos = self.db.consultar(
            "SELECT e.quando, e.tipo, e.cve, e.detalhe, c.descricao FROM evento e JOIN cve c USING(cve) "
            "ORDER BY e.quando DESC, e.id DESC LIMIT 30")
        epss = self.db.consultar(
            "SELECT cve, descricao, epss, epss_pct, cvss, kev FROM cve WHERE epss IS NOT NULL AND kev = 0 "
            "AND status != 'Rejected' ORDER BY epss DESC, cve DESC LIMIT 10")
        curados = [x for x in lista_itens(self.db) if x["situacao"] in ("explorado", "urgente")]
        alertas = lista_alertas(self.db, limite=8)
        saude = saude_fontes(self.estado())
        return self.pagina("inicio.html", lingua, caminho, cache="public, max-age=60, s-maxage=300", kev=kev,
                           eventos=eventos, epss=epss, curados=curados[:12], curados_total=len(curados),
                           alertas=alertas, saude=[f for f in saude if f["situacao"] != "ok"],
                           saude_ok=sum(f["situacao"] == "ok" for f in saude), saude_total=len(saude))

    def params_itens(self, qs: str) -> dict:
        return _params(qs, {"situacao": SITUACOES_ITEM, "tecnologia": tuple(self.tecnologias())})

    def tecnologias(self) -> dict:
        try:
            return json.loads(self.db.meta.get("tecnologias") or "{}")
        except ValueError:
            return {}

    @staticmethod
    def estado_coletor() -> dict:
        try:
            return json.loads((config.CTL / "estado.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def estado(self) -> dict:
        self.db.conexao()  # reabre se uma geração nova foi publicada
        d = self.estado_coletor()
        d.pop("convivencia", None)  # tem rota própria; o estado fica leve para o botão
        d["atualizar"] = atualizar.situacao(config.PEDIDOS, d)
        d["publicado"] = {"coleta": self.db.meta.get("coleta"), "gerado_em": self.db.meta.get("gerado_em")}
        d["agora"] = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        return d

    def download(self, nome: str) -> Resposta:
        atual = config.serve_atual()
        arq = atual.parent / "downloads" / nome if atual and nome in TIPOS_DOWNLOAD else None
        if arq is None or not arq.is_file():
            return Resposta("404 Not Found", b"", "text/plain", cache="no-store")
        cab = [("Content-Disposition", f'attachment; filename="{nome}"')] if nome != "NOTICE.txt" else []
        return Resposta("200 OK", tipo=TIPOS_DOWNLOAD[nome], cabecalhos=cab, cache=CACHE_PUBLICO, arquivo=arq)

    def estatico(self, caminho: str) -> Resposta:
        partes = caminho.split("/")
        if len(partes) != 4 or partes[2] != self.versao_estaticos or not re.fullmatch(r"[a-z0-9_.-]+", partes[3]):
            return Resposta("404 Not Found", b"", "text/plain", cache="no-store")
        arq = ESTATICOS / partes[3]
        if not arq.is_file() or arq.suffix not in TIPOS:
            return Resposta("404 Not Found", b"", "text/plain", cache="no-store")
        return Resposta("200 OK", arq.read_bytes(), TIPOS[arq.suffix],
                        cabecalhos=[("Last-Modified", formatdate(arq.stat().st_mtime, usegmt=True))],
                        cache="public, max-age=31536000, immutable")


SECURITY_TXT = f"""Contact: https://github.com/edcarllos/radar/security/advisories/new
Expires: 2027-12-31T23:59:59Z
Preferred-Languages: pt, en
Canonical: {config.SITE}/.well-known/security.txt
Policy: https://github.com/edcarllos/radar/security/policy
"""
AVISO_NVD = "This product uses the NVD API but is not endorsed or certified by the NVD."
DECISOES_LISTA = ("acompanhar", "acompanhar_de_perto", "agir_em_breve", "agir_agora")

app = App()
