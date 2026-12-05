"""Itens curados: a mesma montagem da v1 (`construir_dados.py`, main), sobre os dados que a v2 coleta.

Entrada (`Dados`): curadoria, NVD inteira, KEV, EPSS, Debian (estado e avisos DSA/DLA), Ubuntu (por CVE, para os
CVEs curados, e a janela de 320 avisos USN), Red Hat (VEX) e alertas nacionais. Saída: um dicionário por item,
no formato do `vulns.json` da v1, sem o que ficou fora desta etapa por decisão do usuário (inventário, scripts de
correção e rollback).

Diferenças de fonte, não de regra:
- Itens `nvd` (produto acompanhado pela NVD): a v1 consultava a API por CPE e palavra-chave (até 500 por consulta);
  a v2 procura na NVD inteira que já guarda, com os mesmos filtros. Resultado: v2 ⊇ v1.
- RHEL: a v1 lia a API Hydra por CVE; a v2 lê o VEX (fase 2).

Tudo que depende de data recebe `data` (AAAA-MM-DD) e nunca lê o relógio.
"""

import functools
import hashlib
import json
import re
import sys
from compression import zstd
from datetime import date, timedelta
from typing import NamedTuple

from . import cve as cvemod
from . import distros, versoes
from .fontes import curadoria

RE_ID = re.compile(r"^[a-z0-9][a-z0-9-]{2,60}$")
RE_PKG = re.compile(r"^[a-z0-9][a-z0-9+.-]{0,62}$")
RE_VER = re.compile(r"^[0-9][0-9A-Za-z.+~:-]{0,80}$")
RE_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
RE_AVISO = re.compile(r"^((DSA|DLA|USN)-\d{3,5}-\d{1,2}|SA-CORE-\d{4}-\d{3}|RHSA-\d{4}:\d{3,6})$")
RE_PKG_RPM = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,99}$")
RE_VER_RPM = re.compile(r"^[0-9]{1,6}:[0-9A-Za-z._+~^]{1,80}-[0-9A-Za-z._+~^]{1,100}$")
RE_APPVER = re.compile(r"^\d+(\.\d+){1,3}$")
RE_DATA = re.compile(r"^\d{4}-\d{2}-\d{2}$")
ESTADOS = {"corrigido", "parcial", "pro", "sem_correcao", "em_triagem", "nao_afetado", "nao_empacotado",
           "nao_verificado"}
PRIORIDADES = ["negligible", "low", "medium", "high", "critical"]
ORDEM_EXPL = {"none": 0, "poc": 1, "active": 2}
PRAZOS = {"agir_agora": 1, "agir_em_breve": 7, "acompanhar_de_perto": 30, "acompanhar": 90}
JANELA_NVD_DIAS = 90
MARCO = "2026-11-01"  # v1, Fase 5: antes do marco só entra item curado com exploração
RE_VERS_DESC = re.compile(r"(?:before|prior to|fixed in|patched in|upgrade to|until)\s+(?:the\s+)?(?:versions?\s+)?"
                          r"((?:v?\d+(?:\.\d+){1,3}(?:-\d+)?(?:\s*,\s*|\s*,?\s*(?:and|or)\s+)?)+)", re.I)
RE_NUM = re.compile(r"\d+(?:\.\d+){1,3}")
_PREF = (r"(?:block|mod|local|auth|tool|report|filter|theme|format|qtype|enrol|qbank|availability|atto|tiny|"
         r"repository|plagiarism|logstore|gradeexport|quizaccess)")
RE_PLUGIN = re.compile(r"\bmoodle-(" + _PREF + r"_[a-z][a-z0-9]{1,40})\b|\b(" + _PREF +
                       r"_[a-z][a-z0-9]{1,40})\s+(?:plugin|block|module)\b")
# versões (rel da v2) -> codinome da v1, para Debian e Ubuntu
CODINOME = {r: v["codinome"] for r, v in distros.VERSOES.items() if "codinome" in v}


def limpar_texto(s, limite=600):
    return re.sub(r"\s+", " ", re.sub(r"[\x00-\x1f\x7f]", " ", str(s or ""))).strip()[:limite]


def _tem(src, tabela: str) -> bool:
    return src.execute("SELECT 1 FROM sqlite_master WHERE name=?", (tabela,)).fetchone() is not None


# ---------- comparação de versões (v1: cmp_versao, dpkg) ----------
def cmp_versao(a: str, b: str) -> int:
    return versoes.cmp_dpkg(a, b)


def maior_versao(vs):
    return max(vs, key=functools.cmp_to_key(cmp_versao)) if vs else None


# ---------- dados de entrada ----------
class Dados:
    """Acesso às fontes no formato que a montagem da v1 espera (chaves por id de CVE em texto)."""

    def __init__(self, src, data: str, marco: str = MARCO):
        self.src, self.data, self.marco = src, data, marco
        self._nvd: dict[str, dict | None] = {}
        self._ubu: dict[str, dict | None] = {}
        self.itens_def = curadoria.ler(src, "itens.json", {"itens": [], "tecnologias": {}})
        self.crit = curadoria.ler(src, "criticidade.json", {}) or {}
        self.cfg_kev = curadoria.ler(src, "categorias-kev.json", {}) or {}
        self.kev = {}
        if _tem(src, "kev"):
            for n, adic, prazo, rans, forn, prod, nome in src.execute(
                    "SELECT cve, adicionado, prazo, ransomware, fornecedor, produto, nome FROM kev"):
                self.kev[cvemod.para_id(n)] = {"dateAdded": adic, "dueDate": prazo, "knownRansomwareCampaignUse": rans,
                                               "vendorProject": forn, "product": prod, "vulnerabilityName": nome}
        self.epss = {}
        if _tem(src, "epss"):
            self.epss = {cvemod.para_id(n): (nota, pct) for n, nota, pct in
                         src.execute("SELECT cve, nota, percentil FROM epss")}
        self._avisos()

    def _avisos(self):
        """cves_avisos (aviso -> CVEs), POR_AVISO, avisos_deb e avisos_usn, como `ler_avisos_debian` e `ler_usns`."""
        self.cves_avisos: dict[str, list[str]] = {}
        self.por_aviso: dict[tuple, str] = {}
        self.avisos_deb: dict[tuple, str] = {}
        self.avisos_usn: dict[tuple, str] = {}
        if _tem(self.src, "deb_aviso_cve"):
            for a, n in self.src.execute("SELECT aviso, cve FROM deb_aviso_cve ORDER BY ordem"):
                self.cves_avisos.setdefault(a, []).append(cvemod.para_id(n))
            for a, cod, pkg, ver in self.src.execute(
                    "SELECT aviso, codinome, pacote, versao FROM deb_aviso_pacote ORDER BY ordem"):
                self.avisos_deb[(cod, pkg, ver)] = a
                self.por_aviso[(a, cod, pkg)] = ver
            # avisos sem nenhum CVE ainda: a v1 guardava a lista vazia (o aviso "existe")
            for (a,) in self.src.execute("SELECT aviso FROM deb_aviso"):
                self.cves_avisos.setdefault(a, [])
        if _tem(self.src, "ubu_usn_aviso"):
            for a, n in self.src.execute("SELECT usn, cve FROM ubu_usn_aviso ORDER BY publicado, usn, ordem"):
                self.cves_avisos.setdefault(a, []).append(cvemod.para_id(n))
        if _tem(self.src, "ubu_usn_recente"):
            for a, rel, pkg, ver in self.src.execute(
                    "SELECT usn, release, pacote, versao FROM ubu_usn_recente ORDER BY publicado, usn"):
                cod = CODINOME.get(rel)
                if cod:
                    self.avisos_usn[(cod, pkg, ver)] = a
                    self.por_aviso[(a, cod, pkg)] = ver

    # NVD (objeto "cve" da API 2.0)
    def nvd(self, c: str) -> dict | None:
        if c not in self._nvd:
            r = None
            try:
                r = self.src.execute("SELECT dados FROM nvd_cve WHERE cve=?", (cvemod.para_int(c),)).fetchone()
            except Exception:  # noqa: BLE001 - sem NVD ou id fora do formato
                r = None
            self._nvd[c] = json.loads(zstd.decompress(r[0])) if r else None
        return self._nvd[c]

    def ubuntu(self, c: str) -> dict | None:
        if c not in self._ubu:
            r = None
            if _tem(self.src, "ubu_cve"):
                r = self.src.execute("SELECT dados FROM ubu_cve WHERE cve=?", (cvemod.para_int(c),)).fetchone()
            self._ubu[c] = json.loads(r[0]) if r and r[0] else None
        return self._ubu[c]

    def deb(self, pkg: str, c: str) -> dict | None:
        """{release: {status, urgency, fixed_version, nodsa}} do par (pacote, CVE); None se o par não existe."""
        rows = self.src.execute("SELECT release, status, urgencia, versao, nodsa FROM deb_estado WHERE cve=? AND "
                                "pacote=?", (cvemod.para_int(c), pkg)).fetchall()
        if not rows:
            return None
        return {"releases": {CODINOME[r]: {"status": st, "urgency": urg, "fixed_version": fv, "nodsa": nd}
                             for r, st, urg, fv, nd in rows if r in CODINOME}}

    def rh(self, c: str, major: str) -> dict:
        out = {"fix": [], "est": {}}
        if not _tem(self.src, "rh_estado"):
            return out
        for pkg, est, ver, av in self.src.execute(
                "SELECT pacote, estado, versao, aviso FROM rh_estado WHERE cve=? AND major=? ORDER BY pacote",
                (cvemod.para_int(c), major)):
            if est == "c":
                out["fix"].append((pkg, ver, av))
            else:
                out["est"][pkg] = {"a": "afetado", "d": "nao_corrige", "n": "nao_afetado"}[est]
        return out

    def nvd_janela(self) -> list[_CamposNvd]:
        """CVEs da NVD publicados na janela de 90 dias até `data` (itens por produto), com os campos que
        `resultados_nvd` compara calculados uma vez só. Antes, cada item e cada consulta recalculavam descrição e
        CPEs de todos os CVEs da janela; e a janela guardava os ~54 mil registros decodificados (~660 MB).
        Agora guarda o blob comprimido e decodifica de novo só os que casam (ver docs/desempenho.md)."""
        if not hasattr(self, "_janela"):
            fim = date.fromisoformat(self.data)
            ini = (fim - timedelta(days=JANELA_NVD_DIAS)).isoformat()
            self._janela = []
            if _tem(self.src, "nvd_cve"):
                for (blob,) in self.src.execute("SELECT dados FROM nvd_cve WHERE publicado >= ? AND publicado < ? "
                                                "ORDER BY publicado, cve", (ini, fim.isoformat() + "T99")):
                    self._janela.append(_campos_nvd(blob))
        return self._janela


# ---------- NVD ----------
def _desc(c: dict) -> str:
    return next((x["value"] for x in c.get("descriptions", []) if x.get("lang") == "en"), "")


def nota_metricas(m: dict) -> dict | None:
    for chave, versao in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0")):
        if m.get(chave):
            return {"valor": float(m[chave][0]["cvssData"]["baseScore"]), "versao": versao, "fonte": "NVD"}
    return None


def nota_nvd(d: Dados, c: str) -> dict | None:
    obj = d.nvd(c)
    if obj is None:
        return None
    n = nota_metricas(obj.get("metrics") or {})
    if n:
        n["cve"] = c
    return n


def _criterios(c: dict, so_vulneraveis: bool) -> list[str]:
    return [m.get("criteria", "") for cfg in c.get("configurations", []) or [] for no in cfg.get("nodes", []) or []
            for m in no.get("cpeMatch", []) or [] if m.get("vulnerable") or not so_vulneraveis]


def _casa_cpe(consulta: str, criterios: list[str]) -> bool:
    """virtualMatchString da API: casa parte, fornecedor e produto (sem versão na consulta)."""
    q = consulta.split(":")
    for x in criterios:
        p = x.split(":")
        if len(p) < 5:
            continue
        if q[2] not in ("*", p[2]) or q[3] != p[3]:
            continue
        if len(q) > 4 and q[4] != p[4]:
            continue
        return True
    return False


class _CamposNvd(NamedTuple):
    blob: bytes                       # o registro da NVD comprimido (decodificado de novo só se casar)
    cid: str
    valido: bool
    desc: str
    desc_min: str
    cpe_todos: tuple[tuple[str, str, str], ...]   # (parte, fornecedor, produto) dos critérios CPE com 5+ campos
    vulneraveis: tuple[tuple[str, str], ...]      # (fornecedor, produto) dos critérios vulneráveis com 5+ campos
    tem_vulneravel: bool                          # algum critério vulnerável, mesmo malformado

    def registro(self) -> dict:
        return json.loads(zstd.decompress(self.blob))


def _campos_nvd(blob: bytes) -> _CamposNvd:
    c = json.loads(zstd.decompress(blob))
    cid = c.get("id", "")
    desc = _desc(c)
    vi = sys.intern
    todos = tuple((vi(p[2]), vi(p[3]), vi(p[4])) for p in (x.split(":") for x in _criterios(c, False)) if len(p) >= 5)
    vuln = _criterios(c, True)
    vps = tuple((vi(p[3]), vi(p[4])) for p in (x.split(":") for x in vuln) if len(p) > 4)
    return _CamposNvd(blob, cid, bool(RE_CVE.match(cid)), desc, desc.lower(), todos, vps, bool(vuln))


def _casa_cpe_campos(q: list[str], cpe_todos: tuple[tuple[str, str, str], ...]) -> bool:
    """O mesmo que `_casa_cpe`, sobre os critérios já separados."""
    for parte, forn, prod in cpe_todos:
        if q[2] not in ("*", parte) or q[3] != forn:
            continue
        if len(q) > 4 and q[4] != prod:
            continue
        return True
    return False


def resultados_nvd(d: Dados, it: dict, descartes_out: dict) -> list[str]:
    """`resultados_nvd` da v1 sobre a NVD local: CPE sempre; palavra-chave só com a descrição no filtro do item."""
    n = it.get("nvd") or {}
    rx = re.compile(n["regex"]) if n.get("regex") else (
        re.compile(r"\b" + re.escape(n["palavra"]) + r"\b") if n.get("palavra") else None)
    minimo = float(n.get("nota_minima", 0))
    cpes = [x for x in n.get("cpe", []) if re.match(r"^cpe:2\.3:[aoh*]:[a-z0-9_\\&.-]+(:[a-z0-9_\\&.-]+)?$", x)]
    palavra = n.get("palavra") if n.get("palavra") and re.match(r"^[\w .\-À-ÿ]{2,60}$", n["palavra"]) else None
    produtos = {":".join(x.split(":")[3:5]) for x in n.get("cpe", []) if x.count(":") >= 4}
    vend = {p.split(":")[0] for p in produtos}
    prod = {p.split(":")[1] for p in produtos if ":" in p}
    excluir = re.compile(n["excluir"]) if n.get("excluir") else None
    achados, descartes = {}, {}
    janela = d.nvd_janela()
    consultas = [("cpe", q) for q in cpes] + ([("palavra", palavra)] if palavra else [])
    for tipo, q in consultas:
        q_partes, q_min = q.split(":"), q.lower()
        for e in janela:
            if not e.valido:
                continue
            cid = e.cid
            if tipo == "cpe":
                if not _casa_cpe_campos(q_partes, e.cpe_todos):
                    continue
            else:
                if q_min not in e.desc_min:
                    continue
                if rx and not rx.search(e.desc):
                    continue
                if excluir and excluir.search(e.desc):
                    continue
                if produtos and cid not in achados and e.tem_vulneravel and not any(
                        f in vend or p in prod for f, p in e.vulneraveis):
                    if cid not in descartes:  # caminho raro: os critérios vêm do registro inteiro
                        crit = _criterios(e.registro(), True)
                        descartes[cid] = sorted({":".join(x.split(":")[3:5]) for x in crit})[:3]
                    continue
            descartes.pop(cid, None)
            achados[cid] = e
    out = []
    for cid, e in achados.items():
        c = e.registro()
        nota = nota_metricas(c.get("metrics") or {})
        if minimo and (nota is None or nota["valor"] < minimo):
            continue
        d._nvd[cid] = c
        out.append(cid)
    descartes_out[it["id"]] = [{"cve": cid, "produtos": p} for cid, p in sorted(descartes.items())
                               if cid not in achados]
    return out


def _chave_versao(x: str) -> list:
    return [int(p) if p.isdigit() else p for p in re.split(r"[.-]", x)]


def detalhe_nvd(d: Dados, cid: str) -> dict:
    c = d.nvd(cid) or {}
    nota = nota_metricas(c.get("metrics") or {})
    corr = set()
    for cfg in c.get("configurations", []) or []:
        for no in cfg.get("nodes", []) or []:
            for cm in no.get("cpeMatch", []) or []:
                v = cm.get("versionEndExcluding")
                if cm.get("vulnerable") and v and RE_VER.match(v):
                    corr.add(v)
    return {"cve": cid, "nota": nota["valor"] if nota else None, "cvss": nota["versao"] if nota else None,
            "publicado": (c.get("published") or "")[:10], "kev": (d.kev.get(cid) or {}).get("dateAdded"),
            "corrigido_em": sorted(corr, key=_chave_versao)[:6],
            "resumo": limpar_texto(_desc(c), 260)}


# ---------- linhas por pacote (Debian e Ubuntu) ----------
def estado_debian(d: Dados, pkg: str, codinome: str, cves: list[str]):
    fixos, abertos, sem_impacto, na, dne, sem_dado = [], [], [], [], [], []
    for c in cves:
        info = d.deb(pkg, c)
        if info is None:
            sem_dado.append(c)
            continue
        rel = (info.get("releases") or {}).get(codinome)
        if rel is None:
            dne.append(c)
            continue
        st, fv = rel.get("status"), rel.get("fixed_version") or ""
        if st == "resolved":
            if fv == "0":
                na.append(c)
            else:
                fixos.append((c, fv))
        elif rel.get("urgency") == "unimportant":
            sem_impacto.append(c)
        else:
            abertos.append(c)
    return fixos, abertos, sem_impacto, na, dne, sem_dado


def estado_ubuntu(d: Dados, pkg: str, codinome: str, cves: list[str], triagem: list):
    fixos, abertos, sem_impacto, na, dne, sem_dado = [], [], [], [], [], []
    for c in cves:
        u = d.ubuntu(c)
        if not u or not u.get("id"):
            sem_dado.append(c)
            continue
        pacote = next((p for p in u.get("packages", []) if p.get("name") == pkg), None)
        if pacote is None:
            sem_dado.append(c)
            continue
        st = next((s for s in pacote.get("statuses", []) if s.get("release_codename") == codinome), None)
        if st is None:
            dne.append(c)
            continue
        s = st.get("status")
        if s == "released":
            fixos.append((c, (st.get("description") or "").strip()))
        elif s == "not-affected":
            na.append(c)
        elif s == "DNE":
            dne.append(c)
        else:
            abertos.append(c)
            if s == "needs-triage":
                triagem.append(c)
    return fixos, abertos, sem_impacto, na, dne, sem_dado


def linha_pacote(d: Dados, rel: str, pkg: str, cves: list[str]) -> dict | None:
    fam, cod = distros.VERSOES[rel]["familia"], CODINOME[rel]
    triagem: list = []
    if fam == "debian":
        fixos, abertos, sem_impacto, na, dne, sem_dado = estado_debian(d, pkg, cod, cves)
    else:
        fixos, abertos, sem_impacto, na, dne, sem_dado = estado_ubuntu(d, pkg, cod, cves, triagem)
    avaliados = len(cves) - len(sem_dado)
    if avaliados == 0:
        return None
    fixos = [(c, v) for c, v in fixos if RE_VER.match(v or "")]
    linha = {"pacote": pkg, "cves_avaliados": avaliados, "abertos": abertos, "sem_impacto": sem_impacto,
             "em_triagem": len(triagem)}
    if fixos:
        versao = maior_versao([v for _, v in fixos])
        linha["versao"] = versao
        linha["ubuntu_pro"] = "esm" in versao
        if abertos:
            linha["estado"] = "parcial"
        elif "esm" in versao:
            linha["estado"] = "pro"
        else:
            linha["estado"] = "corrigido"
        linha["aviso"] = (d.avisos_deb if fam == "debian" else d.avisos_usn).get((cod, pkg, versao), "")
    elif abertos:
        linha["estado"] = "em_triagem" if len(triagem) == len(abertos) else "sem_correcao"
    elif dne and not na and not sem_impacto:
        linha["estado"] = "nao_empacotado"
    else:
        linha["estado"] = "nao_afetado"
    return linha


def aplicar_piso_avisos(d: Dados, linha: dict, avisos: list[str], codinome: str) -> None:
    """A versão mínima nunca fica abaixo do que um aviso citado pelo item publicou para esta versão/pacote."""
    for a in avisos:
        v = d.por_aviso.get((a, codinome, linha["pacote"]))
        if not v or not RE_VER.match(v):
            continue
        atual = linha.get("versao")
        if not atual or cmp_versao(v, atual) > 0:
            linha["versao"] = v
            linha["aviso"] = a
            if linha.get("estado") in ("sem_correcao", "em_triagem", "nao_verificado", "nao_afetado", "nao_empacotado"):
                linha["estado"] = "parcial" if linha.get("abertos") else "corrigido"
            if "esm" in v:
                linha["ubuntu_pro"] = True


def validar_linha(linha: dict, rpm: bool = False) -> bool:
    ok = (RE_PKG_RPM if rpm else RE_PKG).match(linha.get("pacote", "")) and linha.get("estado") in ESTADOS
    if linha.get("versao") and not (RE_VER_RPM if rpm else RE_VER).match(linha["versao"]):
        ok = False
    if linha.get("aviso") and not RE_AVISO.match(linha["aviso"]):
        linha["aviso"] = ""
    if linha.get("estado") in ("corrigido", "parcial", "pro") and not linha.get("versao"):
        ok = False
    return bool(ok)


def _rh_ignorar(nome: str) -> bool:
    return nome.startswith("mingw") or nome.endswith("-doc")


def linhas_rhel(d: Dados, cves: list[str], major: str) -> list[dict]:
    pk: dict = {}
    for c in cves[:300]:
        e = d.rh(c, major)
        for nome, evr, adv in e["fix"]:
            if _rh_ignorar(nome) or not RE_VER_RPM.match(evr or ""):
                continue
            p = pk.setdefault(nome, {"fix": [], "abertos": set(), "nao_corrige": set(), "na": set(), "cves": set()})
            p["fix"].append((evr, adv, c))
            p["cves"].add(c)
        for nome, st in e["est"].items():
            if _rh_ignorar(nome):
                continue
            p = pk.setdefault(nome, {"fix": [], "abertos": set(), "nao_corrige": set(), "na": set(), "cves": set()})
            p["cves"].add(c)
            {"afetado": p["abertos"], "nao_corrige": p["nao_corrige"], "nao_afetado": p["na"]}[st].add(c)
    linhas = []
    for nome, p in sorted(pk.items()):
        corrigidos = {c for _, _, c in p["fix"]}
        abertos = (p["abertos"] | p["nao_corrige"]) - corrigidos
        base = {"pacote": nome, "cves_avaliados": len(p["cves"]), "abertos": sorted(abertos)[:50],
                "sem_impacto": sorted(p["na"] - corrigidos)[:50], "em_triagem": 0, "ubuntu_pro": False}
        if p["fix"]:
            melhor = max(p["fix"], key=functools.cmp_to_key(lambda a, b: versoes.cmp_evr(a[0], b[0])))
            base.update({"estado": "parcial" if abertos else "corrigido", "versao": melhor[0], "aviso": melhor[1]})
        elif abertos:
            base.update({"estado": "sem_correcao",
                         "nota": "a Red Hat não vai corrigir nesta versão (fora do escopo de suporte)"
                         if not (p["abertos"] - corrigidos) else ""})
        elif p["na"]:
            base["estado"] = "nao_afetado"
        else:
            continue
        linhas.append(base)
    if any(x["estado"] != "nao_afetado" for x in linhas):
        linhas = [x for x in linhas if x["estado"] != "nao_afetado"]
    return linhas


# ---------- decisão ----------
def _vetor(d: Dados, c: str) -> str | None:
    m = (d.nvd(c) or {}).get("metrics") or {}
    for chave in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
        if m.get(chave):
            v = m[chave][0].get("cvssData", {}).get("vectorString")
            if v:
                return v
    return (d.ubuntu(c) or {}).get("vetor")


def ssvc_cve(d: Dados, c: str) -> dict:
    m = (d.nvd(c) or {}).get("metrics") or {}
    for item in m.get("ssvcV203") or []:
        op = {}
        for o in (item.get("ssvcData") or {}).get("options", []):
            op.update(o)
        if op.get("exploitation") in ORDEM_EXPL:
            expl = "active" if c in d.kev else op["exploitation"]
            return {"exploracao": expl, "automatizavel": op.get("automatable") == "yes",
                    "impacto_total": op.get("technicalImpact") == "total", "fonte": "CISA (SSVC na NVD)"}
    vet = _vetor(d, c) or ""
    p = dict(x.split(":", 1) for x in vet.split("/") if ":" in x)
    auto = p.get("AV") == "N" and p.get("PR") == "N" and p.get("UI") in ("N",) and p.get("AC", "L") == "L"
    total = (p.get("C") == "H" and p.get("I") == "H") or (p.get("VC") == "H" and p.get("VI") == "H")
    expl = "active" if c in d.kev else ("poc" if (d.epss.get(c, (0, 0))[0] >= 0.1) else "none")
    return {"exploracao": expl, "automatizavel": bool(auto), "impacto_total": bool(total),
            "fonte": "derivado do CVSS, KEV e EPSS" if vet else "derivado do KEV e EPSS (sem vetor CVSS)"}


def decidir(expl: str, auto: bool, total: bool, missao: str) -> str:
    if expl == "active":
        return "agir_agora" if (missao == "alta" or (auto and total)) else "agir_em_breve"
    if expl == "poc":
        if auto and total and missao == "alta":
            return "agir_agora"
        if (auto or total) and missao != "baixa":
            return "agir_em_breve"
        return "acompanhar_de_perto"
    if auto and total and missao == "alta":
        return "acompanhar_de_perto"
    return "acompanhar"


def missao_padrao(crit: dict) -> str:
    p = (crit or {}).get("padrao", "media")
    return p if p in ("alta", "media", "baixa") else "media"


# ---------- app (versões mínimas e plugins a partir da NVD) ----------
def derivar_app(d: Dados, cves: list[str], excluir: str | None):
    rx_excl = re.compile(excluir) if excluir else None
    por_ramo, plugins = {}, {}
    for c in cves:
        obj = d.nvd(c) or {}
        desc = _desc(obj)
        for m1, m2 in RE_PLUGIN.findall(desc):
            comp = m1 or m2
            plugins.setdefault(comp, {"componente": comp, "cves": []})["cves"].append(c)
        if rx_excl and rx_excl.search(desc):
            continue
        vs = list(detalhe_nvd(d, c)["corrigido_em"]) if obj else []
        for grupo in RE_VERS_DESC.findall(desc):
            vs += RE_NUM.findall(grupo)
        for v in vs:
            v = v.lstrip("v")
            if not RE_APPVER.match(v):
                continue
            r = ".".join(v.split(".")[:2])
            if r not in por_ramo or cmp_versao(v, por_ramo[r]) > 0:
                por_ramo[r] = v
    minimos = sorted(por_ramo.values(), key=lambda v: [int(x) for x in v.split(".")])
    return minimos[-8:], sorted(plugins.values(), key=lambda p: p["componente"])[:40]


# ---------- CVEs de um item ----------
def cves_do_item(d: Dados, it: dict, descartes: dict) -> list[str]:
    lista = list(it.get("cves", []))
    if it.get("nvd"):
        lista += resultados_nvd(d, it, descartes)
    for a in it.get("cves_de", []):
        lista += d.cves_avisos.get(a, [])
    excl = set(it.get("cves_excluir", []))
    vistos, out = set(), []
    for c in lista:
        if RE_CVE.match(c) and c not in excl and c not in vistos:
            vistos.add(c)
            out.append(c)
    return out


def cves_curados(d: Dados) -> list[str]:
    """Os CVEs que a v1 baixava da Ubuntu por CVE (`--listar-cves`): itens com pacote na distro ou sem `nvd`."""
    todos: set[str] = set()
    for it in d.itens_def.get("itens", []):
        if it.get("fontes") or not it.get("nvd"):
            todos.update(cves_do_item(d, it, {}))
    return sorted(todos)


# ---------- montagem ----------
def montar(d: Dados, anterior: dict, alertas: list[dict]) -> dict:
    """Itens no formato da v1. `anterior`: id -> {coletado_em, atualizado_em, revisao, cves} (state.db).
    `alertas`: alertas nacionais na janela da v1 (CAIS 120 dias, CTIR 120 dias), mais novos primeiro."""
    alertas_por_cve: dict[str, list] = {}
    for a in alertas:
        for c in a["cves"]:
            alertas_por_cve.setdefault(c, []).append(a)
    itens, novos, alterados, sem_cve, fora_marco = [], [], [], [], []
    fora_marco_cves, cobertos_fora, descartes = {}, set(), {}
    cves_novos = []
    crit = d.crit
    for it in d.itens_def.get("itens", []):
        if not RE_ID.match(it.get("id", "")):
            continue
        cves = cves_do_item(d, it, descartes)
        detalhes = []
        if it.get("nvd") and d.marco:
            antes = {c for c in cves if d.nvd(c) and (d.nvd(c).get("published") or "")[:10] < d.marco
                     and c not in d.kev}
            if antes:
                fora_marco_cves[it["id"]] = len(antes)
                cves = [c for c in cves if c not in antes]
        if it.get("nvd"):
            if not cves:
                sem_cve.append(it["id"])
                continue
            detalhes = [detalhe_nvd(d, c) for c in cves if d.nvd(c)]
            detalhes.sort(key=lambda x: (x["kev"] is None, -(x["nota"] or 0), x["publicado"]))
            cves = [x["cve"] for x in detalhes] + [c for c in cves if not d.nvd(c)]
        linhas = {}
        for rel, info in distros.VERSOES.items():
            fam = info["familia"]
            if fam == "windows":
                continue
            if fam == "rhel":
                if it["tipo"] in ("pacote", "kernel"):
                    rl = [x for x in linhas_rhel(d, cves, info["major"]) if validar_linha(x, rpm=True)]
                    if rl:
                        linhas[rel] = rl
                continue
            cod = CODINOME[rel]
            rel_linhas = []
            manual = (it.get("linhas_manuais") or {}).get(rel)
            for pkg in (it.get("fontes") or {}).get(rel, []):
                x = linha_pacote(d, rel, pkg, cves)
                if x is None and any((a, cod, pkg) in d.por_aviso for a in it.get("cves_de", [])):
                    x = {"pacote": pkg, "estado": "nao_verificado", "cves_avaliados": 0, "abertos": [],
                         "sem_impacto": []}
                if x:
                    aplicar_piso_avisos(d, x, it.get("cves_de", []), cod)
                if x and validar_linha(x):
                    rel_linhas.append(x)
            if manual:
                x = {"pacote": manual.get("pacote") or ((it.get("fontes") or {}).get(rel) or [it["tecnologia"]])[0],
                     "estado": manual["estado"], "versao": manual.get("versao", ""), "aviso": manual.get("aviso", ""),
                     "nota": limpar_texto(manual.get("nota", ""), 200), "cves_avaliados": 0, "abertos": [],
                     "sem_impacto": []}
                if validar_linha(x):
                    rel_linhas = [x]
            if it["tipo"] in ("pacote", "kernel") and not rel_linhas:
                fontes = (it.get("fontes") or {}).get(rel)
                if fontes:
                    rel_linhas = [{"pacote": fontes[0], "estado": "nao_verificado", "cves_avaliados": 0, "abertos": [],
                                   "sem_impacto": []}]
            if len(rel_linhas) > 1 and any(x["estado"] != "nao_empacotado" for x in rel_linhas):
                rel_linhas = [x for x in rel_linhas if x["estado"] != "nao_empacotado"]
            if rel_linhas:
                linhas[rel] = rel_linhas

        # pontuação: NVD primeiro, depois Ubuntu (CVSS 3.x)
        notas, prioridade = [], None
        for c in cves:
            n = nota_nvd(d, c)
            u = d.ubuntu(c) or {}
            if n is None and isinstance(u.get("cvss3"), (int, float)):
                n = {"valor": float(u["cvss3"]), "versao": "3.x", "fonte": "Ubuntu", "cve": c}
            if n:
                notas.append(n)
            p = u.get("priority")
            if p in PRIORIDADES and (prioridade is None or PRIORIDADES.index(p) > PRIORIDADES.index(prioridade)):
                prioridade = p
        melhor = max(notas, key=lambda n: n["valor"]) if notas else None
        pont = {"valor": melhor["valor"] if melhor else None, "versao": melhor["versao"] if melhor else None,
                "fonte": melhor["fonte"] if melhor else None, "cve": melhor["cve"] if melhor else None,
                "com_nota": len(notas), "total_cves": len(cves), "prioridade_ubuntu": prioridade, "rotulo": None}
        eps = [(d.epss[c][0], d.epss[c][1], c) for c in cves if c in d.epss]
        if eps:
            m = max(eps)
            pont.update({"epss": round(m[0], 5), "epss_percentil": round(m[1], 5), "epss_cve": m[2]})
        else:
            pont.update({"epss": None, "epss_percentil": None, "epss_cve": None})
        for x in detalhes:
            x["epss"] = round(d.epss[x["cve"]][0], 5) if x["cve"] in d.epss else None
        if it.get("pontuacao_manual") and pont["valor"] is None:
            pm = it["pontuacao_manual"]
            pont.update({"valor": pm.get("valor"), "rotulo": limpar_texto(pm.get("rotulo"), 60),
                         "fonte": limpar_texto(pm.get("fonte"), 120)})

        kev_datas = sorted(d.kev[c]["dateAdded"] for c in cves if c in d.kev)
        ransomware = any(d.kev[c].get("knownRansomwareCampaignUse") == "Known" for c in cves if c in d.kev)
        prazo = sorted(d.kev[c]["dueDate"] for c in cves if c in d.kev)
        kev_cves = [c for c in cves if c in d.kev]
        situacao = it["situacao"]
        exploracao = it.get("exploracao", "")
        resumo_auto = afetadas_auto = publicado_auto = None
        if detalhes:
            altas = [x for x in detalhes if (x["nota"] or 0) >= 7]
            top = max(detalhes, key=lambda x: x["nota"] or 0)
            nota_top = ("%.1f" % top["nota"]) if top["nota"] is not None else "sem nota"  # noqa: UP031 - texto da v1
            resumo_auto = (f"{len(detalhes)} CVE(s) publicados na NVD nos últimos {JANELA_NVD_DIAS} dias; "
                           f"{len(altas)} com nota 7,0 ou mais. Maior nota: {nota_top} ({top['cve']}).")
            corr = sorted({v for x in detalhes for v in x["corrigido_em"]})
            afetadas_auto = ("Versões corrigidas citadas na NVD: " + ", ".join(corr[:12])) if corr else (
                "A NVD ainda não detalhou versões para estes CVEs; veja cada CVE e o aviso do fornecedor.")
            pubs = [x["publicado"] for x in detalhes if x["publicado"]]
            publicado_auto = max(pubs) if pubs else None
            if not kev_cves and situacao != "nao_afetado":
                situacao = "urgente" if altas else "atencao"
        if kev_cves and situacao in ("urgente", "atencao"):
            situacao = "explorado"
            exploracao = "Inclui CVE no catálogo KEV da CISA: " + ", ".join(
                f"{c} (desde {d.kev[c]['dateAdded']})" for c in kev_cves[:4])
        if (d.marco and not it.get("nvd") and situacao in ("urgente", "atencao")
                and RE_DATA.match(it.get("publicado_em") or "") and it["publicado_em"] < d.marco):
            fora_marco.append(it["id"])
            cobertos_fora.update(cves)
            continue

        # decisão SSVC (sem o ajuste por inventário: fora desta etapa)
        missao = ((crit.get("itens") or {}).get(it["id"]) or (crit.get("tecnologias") or {}).get(it["tecnologia"])
                  or crit.get("padrao", "media"))
        if missao not in ("alta", "media", "baixa"):
            missao = "media"
        pontos = [ssvc_cve(d, c) for c in cves[:200]]
        if situacao == "explorado" and not any(p["exploracao"] == "active" for p in pontos):
            pontos.append({"exploracao": "active", "automatizavel": False, "impacto_total": False,
                           "fonte": "fornecedor declara exploração"})
        if pontos:
            expl = max((p["exploracao"] for p in pontos), key=lambda e: ORDEM_EXPL[e])
            auto = any(p["automatizavel"] for p in pontos)
            total = any(p["impacto_total"] for p in pontos)
            fonte_ssvc = sorted({p["fonte"] for p in pontos})
        else:
            expl, auto, total, fonte_ssvc = "none", False, False, ["sem CVE associado"]
            if situacao == "explorado":
                expl = "active"
        dec = "nao_se_aplica" if situacao == "nao_afetado" else decidir(expl, auto, total, missao)
        prev = anterior.get(it["id"])
        visto = (prev or {}).get("coletado_em") or d.data
        ref = max(x for x in (kev_datas[-1] if kev_datas else None, it.get("kev"),
                              it.get("publicado_em") if RE_DATA.match(it.get("publicado_em") or "") else None, visto)
                  if x)
        prazo_dec = PRAZOS.get(dec)
        vence = (date.fromisoformat(ref) + timedelta(days=prazo_dec)).isoformat() if prazo_dec else None
        decisao = {"codigo": dec, "prazo_dias": prazo_dec, "referencia": ref, "vence_em": vence,
                   "exploracao": expl, "automatizavel": auto, "impacto_total": total, "missao": missao,
                   "fontes": fonte_ssvc}

        nacs, vistos_a = [], set()
        for c in cves:
            for a in alertas_por_cve.get(c, []):
                if a["url"] not in vistos_a:
                    vistos_a.add(a["url"])
                    nacs.append({"fonte": a["fonte"], "data": a["data"], "titulo": a["titulo"], "url": a["url"],
                                 "assinatura": a.get("assinatura", "n/a")})

        app = it.get("app")
        plugins = []
        if app:
            minimos = [v for v in app.get("minimos", []) if RE_APPVER.match(v)]
            derivado = False
            if app.get("derivar"):
                minimos, plugins = derivar_app(d, cves, app.get("excluir"))
                derivado = True
            app = {"tipo": app["tipo"], "estrito": bool(app.get("estrito")), "minimos": minimos, "derivado": derivado,
                   "info": derivado and not minimos}
        ups = [v for v in it.get("upstream_minimos", []) if RE_APPVER.match(v)]
        refs = [{"t": limpar_texto(r.get("t"), 80), "u": r["u"]} for r in it.get("referencias", [])
                if isinstance(r.get("u"), str) and r["u"].startswith("https://")]
        corpo = {
            "id": it["id"], "titulo": limpar_texto(it["titulo"], 140).replace("|", "/"),
            "tecnologia": it["tecnologia"], "tipo": it["tipo"], "situacao": situacao,
            "exploracao": limpar_texto(exploracao, 300), "kev_cves": kev_cves,
            "kev": (kev_datas[0] if kev_datas else None) or it.get("kev"), "kev_prazo": prazo[0] if prazo else None,
            "ransomware": ransomware,
            "publicado_em": it.get("publicado_em") if RE_DATA.match(it.get("publicado_em") or "") else publicado_auto,
            "cves": cves, "pontuacao": pont, "resumo": limpar_texto(it.get("resumo") or resumo_auto),
            "afetadas": limpar_texto(it.get("afetadas") or afetadas_auto), "cves_detalhe": detalhes[:40],
            "decisao": decisao, "alertas_nacionais": nacs, "fonte_nvd": bool(it.get("nvd")),
            "softwares": [limpar_texto(s, 120) for s in it.get("softwares", [])],
            "mitigacao": [limpar_texto(s, 240) for s in it.get("mitigacao", [])],
            "como_verificar": limpar_texto(it.get("como_verificar", ""), 240),
            "app": app, "upstream_minimos": ups, "plugins": plugins if (app and app["tipo"] == "moodle") else [],
            "bibliotecas": [b for b in it.get("bibliotecas", []) if RE_PKG.match(b)],
            "linhas": linhas, "referencias": refs,
        }
        revisao = hashlib.sha256(json.dumps({"l": linhas, "a": app, "u": ups, "c": sorted(cves)},
                                            sort_keys=True).encode()).hexdigest()[:12]
        corpo["revisao"] = revisao
        if prev is not None:
            antes = set(prev.get("cves") or [])
            notas_d = {x["cve"]: x["nota"] for x in detalhes}
            for c in cves:
                if c not in antes:
                    cves_novos.append({"item": it["id"], "cve": c, "nota": notas_d.get(c),
                                       "kev": (d.kev.get(c) or {}).get("dateAdded")})
            corpo["coletado_em"] = prev.get("coletado_em") or d.data
            if prev.get("revisao") != revisao:
                corpo["atualizado_em"] = d.data
                alterados.append(it["id"])
            else:
                corpo["atualizado_em"] = prev.get("atualizado_em") or d.data
        else:
            corpo["coletado_em"] = corpo["atualizado_em"] = d.data
            novos.append(it["id"])
        itens.append(corpo)
    return {"itens": itens, "novos": novos, "alterados": alterados, "produtos_sem_cve": sem_cve,
            "fora_do_marco": fora_marco, "cves_fora_do_marco": fora_marco_cves, "cves_novos": cves_novos[:300],
            "nvd_descartados": {k: v[:50] for k, v in sorted(descartes.items()) if v},
            "cobertos": sorted({c for i in itens for c in i["cves"]} | cobertos_fora)}


def estado_novo(resultado: dict) -> dict:
    """O que guardar no state.db para a próxima montagem (data de primeira vista, revisão e CVEs de cada item)."""
    return {i["id"]: {"coletado_em": i["coletado_em"], "atualizado_em": i["atualizado_em"], "revisao": i["revisao"],
                      "cves": i["cves"]} for i in resultado["itens"]}


def categoria_kev(cfg: dict, v: dict) -> str:
    for r in cfg.get("produtos", []):
        if r.get("fornecedor") == v.get("vendorProject") and re.search(r.get("regex", "^$"), v.get("product", ""),
                                                                        re.I):
            return r.get("categoria", "outros")
    return (cfg.get("fornecedores") or {}).get(v.get("vendorProject", ""), "outros")


# ---------- publicação (serve.db) ----------
ESQUEMA_SERVE = """
CREATE TABLE item(id TEXT PRIMARY KEY, ordem INTEGER NOT NULL, situacao TEXT NOT NULL, decisao TEXT NOT NULL,
  vence_em TEXT, kev TEXT, publicado TEXT, tecnologia TEXT NOT NULL, titulo TEXT NOT NULL, dados TEXT NOT NULL);
CREATE TABLE item_cve(cve INTEGER NOT NULL, item TEXT NOT NULL, PRIMARY KEY(cve, item)) WITHOUT ROWID;
CREATE TABLE alerta(url TEXT PRIMARY KEY, fonte TEXT NOT NULL, data TEXT NOT NULL, titulo TEXT NOT NULL,
  cves TEXT NOT NULL, assinatura TEXT NOT NULL);
CREATE TABLE alerta_cve(cve INTEGER NOT NULL, url TEXT NOT NULL, PRIMARY KEY(cve, url)) WITHOUT ROWID;
CREATE INDEX alerta_data ON alerta(data DESC);
"""
PESO_SITUACAO = {"explorado": 0, "urgente": 1, "atencao": 2, "nao_afetado": 3}
PESO_DECISAO = {"agir_agora": 0, "agir_em_breve": 1, "acompanhar_de_perto": 2, "acompanhar": 3, "nao_se_aplica": 4}


def publicar(src, con, anterior: dict, data: str) -> dict:
    """Monta os itens e grava `item`, `item_cve`, `alerta` e `alerta_cve` no serve.db (`con`).
    Devolve o resumo e o estado novo dos itens (o coletor grava no state.db depois da troca da geração)."""
    from .fontes import nacionais

    con.executescript(ESQUEMA_SERVE)
    d = Dados(src, data)
    alertas, ctir = nacionais.alertas(src, data)
    r = montar(d, anterior, alertas)
    ordenados = sorted(r["itens"], key=lambda i: (PESO_SITUACAO.get(i["situacao"], 9),
                                                   PESO_DECISAO.get(i["decisao"]["codigo"], 9),
                                                   i["decisao"]["vence_em"] or "9999", i["id"]))
    for n, i in enumerate(ordenados):
        con.execute("INSERT INTO item VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (i["id"], n, i["situacao"], i["decisao"]["codigo"], i["decisao"]["vence_em"], i["kev"],
                     i["publicado_em"], i["tecnologia"], i["titulo"], json.dumps(i, ensure_ascii=False)))
        con.executemany("INSERT OR IGNORE INTO item_cve VALUES(?,?)",
                        [(cvemod.para_int(c), i["id"]) for c in i["cves"]])
    todos = {a["url"]: a for a in alertas + ctir}
    for a in todos.values():
        con.execute("INSERT INTO alerta VALUES(?,?,?,?,?,?)",
                    (a["url"], a["fonte"], a["data"], a["titulo"], json.dumps(a["cves"]), a.get("assinatura", "n/a")))
        con.executemany("INSERT OR IGNORE INTO alerta_cve VALUES(?,?)",
                        [(cvemod.para_int(c), a["url"]) for c in a["cves"] if RE_CVE.match(c)])
    con.execute("INSERT INTO meta VALUES('tecnologias', ?)",
                (json.dumps(d.itens_def.get("tecnologias") or {}, ensure_ascii=False),))
    resumo = {k: r[k] for k in ("novos", "alterados", "produtos_sem_cve", "fora_do_marco", "cves_fora_do_marco",
                                "cves_novos", "nvd_descartados")}
    con.execute("INSERT INTO meta VALUES('itens_coleta', ?)", (json.dumps(resumo, ensure_ascii=False),))
    return {"itens": len(r["itens"]), "alertas": len(todos), "estado": estado_novo(r),
            "missao_padrao": missao_padrao(d.crit)}
