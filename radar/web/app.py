"""Site e API do Radar: WSGI puro, banco publicado aberto como imutável e só leitura.

Rotas
  /                      -> /pt/
  /pt/                   início
  /pt/cves               lista com filtros (GET; a URL é o estado)
  /pt/cve/CVE-AAAA-NNNN  página do CVE
  /pt/sobre              sobre, fontes e privacidade
  /api/v1/cves           mesma lista em JSON (limite até 200)
  /api/v1/cve/<id>       CVE em JSON
  /api/v1/estado         estado do coletor (não vai para o cache)
  /healthz               a API responde e há banco publicado
  /static/<hash>/<arq>   arquivos estáticos, cache de um ano
"""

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
from urllib.parse import quote

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .. import config, cve, distros
from . import consultas, textos

AQUI = Path(__file__).parent
ESTATICOS = AQUI / "static"
LIMITE_CONSULTA_S = 0.8
RE_CVE_ROTA = re.compile(r"^/(pt|en)/cve/(CVE-\d{4}-\d{4,7})$")
RE_API_CVE = re.compile(r"^/api/v1/cve/(CVE-\d{4}-\d{4,7})$")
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
        return self._local.con

    @property
    def meta(self) -> dict:
        return getattr(self._local, "meta", {})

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
                 cabecalhos: list | None = None, cache: str | None = None):
        self.status, self.corpo, self.tipo = status, corpo, tipo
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
        "decisao": {"codigo": c["decisao"], "prazo_dias": PRAZOS[c["decisao"]], "missao": "media",
                    "rotulo": "sugestão do Radar"},
        "cwes": [{"id": w[0], "fonte": w[1], "tipo": w[2]} for w in cwes],
        "produtos": _produtos(r),
        "referencias": _referencias(r),
        "distros": correcao(db, n, cve_id),
        "comentarios": [x.get("comment") for x in r.get("vendorComments") or [] if x.get("comment")][:5],
        "eventos": [dict(e) for e in eventos],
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
    sql, args = consultas.sql_lista(f, limite)
    linhas = [dict(x) for x in db.consultar(sql, args)]
    proxima = consultas.cursor_de(linhas[limite - 1]) if len(linhas) > limite else None
    linhas = linhas[:limite]
    if f.p.keys() - {"depois", "limite"}:
        sql_c, args_c = consultas.sql_contagem(f)
        total = db.consultar(sql_c, args_c)[0][0]
        exato = total <= consultas.LIMITE_CONTAGEM
    else:  # sem filtro: o total exato vem pronto da publicação
        total = db.contagem.get("cves", 0) - db.contagem.get("rejeitados", 0)
        exato = True
    for x in linhas:
        x.pop("chave", None)
        x["id"] = cve.para_id(x.pop("cve"))
        x["kev"] = bool(x["kev"])
        x["ransomware"] = bool(x["ransomware"])
    return {"total": total if exato else consultas.LIMITE_CONTAGEM, "total_mais": not exato,
            "itens": linhas, "proxima": proxima}


# ---------- aplicação ----------
class App:
    def __init__(self):
        self.db = Banco()
        self.versao_estaticos = _hash_estaticos()
        self.jinja = Environment(loader=FileSystemLoader(AQUI / "templates"), autoescape=select_autoescape(),
                                 trim_blocks=True, lstrip_blocks=True)
        self.jinja.globals.update(estatico=lambda nome: f"/static/{self.versao_estaticos}/{nome}",
                                  para_id=cve.para_id, quote=quote, prazos=PRAZOS)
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
        corpo = b"" if environ.get("REQUEST_METHOD") == "HEAD" else r.corpo
        cab.append(("Content-Length", str(len(corpo))))
        start_response(r.status, cab)
        return [corpo]

    def pagina(self, modelo: str, lingua: str, caminho: str, status="200 OK", cache=CACHE_PUBLICO, **ctx) -> Resposta:
        t = textos.Textos(lingua)
        html = self.jinja.get_template(modelo).render(
            t=t, lingua=lingua, caminho=caminho, meta=self.db.meta, contagem=self.db.contagem, **ctx)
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
        if metodo not in ("GET", "HEAD"):
            return Resposta("405 Method Not Allowed", b"", cabecalhos=[("Allow", "GET, HEAD")])
        if caminho.startswith("/static/"):
            return self.estatico(caminho)
        if caminho == "/healthz":
            # só "a API responde": a carga inicial ou uma fonte atrasada não derrubam o healthcheck
            dados = self.db.conexao() is not None
            return _json({"ok": True, "dados": dados, "coleta": self.db.meta.get("coleta"),
                          "gerado_em": self.db.meta.get("gerado_em")}, cache="no-store")
        if caminho == "/api/v1/estado":
            return _json(self.estado(), cache="no-store")
        if caminho in ("/", "/pt", "/en"):
            return _redirecionar("/en/" if caminho == "/en" else "/pt/")
        if self.db.conexao() is None:
            return self.erro(environ, "503 Service Unavailable", "erro.sem_dados")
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
        if resto == "/sobre":
            return self.pagina("sobre.html", lingua, caminho)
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
        return self.pagina("inicio.html", lingua, caminho, kev=kev, eventos=eventos, epss=epss)

    def estado(self) -> dict:
        self.db.conexao()  # reabre se uma geração nova foi publicada
        try:
            d = json.loads((config.CTL / "estado.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            d = {}
        d["publicado"] = {"coleta": self.db.meta.get("coleta"), "gerado_em": self.db.meta.get("gerado_em")}
        d["agora"] = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        return d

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


AVISO_NVD = "This product uses the NVD API but is not endorsed or certified by the NVD."
DECISOES_LISTA = ("acompanhar", "acompanhar_de_perto", "agir_em_breve", "agir_agora")

app = App()
