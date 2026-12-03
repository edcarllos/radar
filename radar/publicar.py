"""Monta o serve.db (o banco que o site lê) a partir dos dados das fontes.

Fase 0: reconstrução completa, para medir tamanho e tempo e rodar as consultas típicas.
A fase 1 acrescenta a publicação incremental (só os CVEs em `alterado`, numa transação).
"""

import contextlib
import json
import sqlite3
import time
from compression import zstd
from pathlib import Path

from . import banco

ORDEM_EXPL = {"none": 0, "poc": 1, "active": 2}
DECISOES = ("acompanhar", "acompanhar_de_perto", "agir_em_breve", "agir_agora")  # índice = peso na ordem

ESQUEMA = """
CREATE TABLE cve(
  cve INTEGER PRIMARY KEY,
  publicado TEXT NOT NULL,
  modificado TEXT NOT NULL,
  status TEXT NOT NULL,
  descricao TEXT NOT NULL,
  cvss REAL,
  cvss_versao TEXT,
  cvss_fonte TEXT,
  severidade TEXT,
  vetor TEXT,
  epss REAL,
  epss_pct REAL,
  kev INTEGER NOT NULL DEFAULT 0,
  kev_data TEXT,
  ransomware INTEGER NOT NULL DEFAULT 0,
  ssvc_expl TEXT NOT NULL,
  ssvc_auto INTEGER NOT NULL,
  ssvc_total INTEGER NOT NULL,
  ssvc_fonte TEXT NOT NULL,
  decisao TEXT NOT NULL,
  prio INTEGER NOT NULL,
  cwe TEXT
);
CREATE TABLE produto(id INTEGER PRIMARY KEY, fornecedor TEXT NOT NULL, nome TEXT NOT NULL, UNIQUE(fornecedor, nome));
CREATE TABLE cve_produto(produto INTEGER NOT NULL, cve INTEGER NOT NULL, PRIMARY KEY(produto, cve)) WITHOUT ROWID;
CREATE TABLE cve_cwe(cwe TEXT NOT NULL, cve INTEGER NOT NULL, PRIMARY KEY(cwe, cve)) WITHOUT ROWID;
CREATE TABLE correcao(
  cve INTEGER NOT NULL,
  release TEXT NOT NULL,
  pacote TEXT NOT NULL,
  codigo TEXT NOT NULL,   -- c corrigido, p só Ubuntu Pro, a sem correção, d adiado, t em triagem, n não afetado
  versao TEXT NOT NULL,
  PRIMARY KEY(cve, release, pacote)
) WITHOUT ROWID;
CREATE TABLE nvd_blob(cve INTEGER PRIMARY KEY, dados BLOB NOT NULL);
CREATE VIRTUAL TABLE cve_fts USING fts5(
  texto, content='', contentless_delete=1, tokenize='unicode61 remove_diacritics 2', prefix='3'
);
CREATE TABLE meta(chave TEXT PRIMARY KEY, valor TEXT NOT NULL);
"""

INDICES = """
CREATE INDEX cve_prio ON cve(prio DESC, cve DESC);
CREATE INDEX cve_pub ON cve(publicado DESC, cve DESC);
CREATE INDEX cve_epss ON cve(epss DESC, cve DESC);
CREATE INDEX cve_cvss ON cve(cvss DESC, cve DESC);
CREATE INDEX cve_kev ON cve(kev_data DESC, cve DESC) WHERE kev = 1;
CREATE INDEX cve_produto_cve ON cve_produto(cve);
CREATE INDEX correcao_rel ON correcao(release, codigo, cve);
"""


def melhor_cvss(m: dict) -> tuple | None:
    """(nota, versão, fonte, severidade, vetor): v4.0, depois v3.1, v3.0 e v2; a nota primária (NVD) primeiro."""
    for chave, versao in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"),
                          ("cvssMetricV2", "2.0")):
        lista = m.get(chave) or []
        if lista:
            x = next((y for y in lista if y.get("type") == "Primary"), lista[0])
            d = x.get("cvssData") or {}
            try:
                nota = float(d.get("baseScore"))
            except (TypeError, ValueError):
                continue
            sev = d.get("baseSeverity") or x.get("baseSeverity")
            return nota, versao, x.get("source", ""), sev, d.get("vectorString")
    return None


def _vetor_ssvc(m: dict) -> str:
    for chave in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
        for x in m.get(chave) or []:
            v = (x.get("cvssData") or {}).get("vectorString")
            if v:
                return v
    return ""


def ssvc(m: dict, em_kev: bool, epss: float | None) -> tuple[str, bool, bool, str]:
    """Pontos de decisão (mesma regra da v1): da CISA quando a NVD traz SSVC; senão derivados do CVSS, KEV e EPSS."""
    for item in m.get("ssvcV203") or []:
        op = {}
        for o in (item.get("ssvcData") or {}).get("options", []):
            op.update(o)
        if op.get("exploitation") in ORDEM_EXPL:
            expl = "active" if em_kev else op["exploitation"]
            return expl, op.get("automatable") == "yes", op.get("technicalImpact") == "total", "cisa"
    vet = _vetor_ssvc(m)
    p = dict(x.split(":", 1) for x in vet.split("/") if ":" in x)
    auto = p.get("AV") == "N" and p.get("PR") == "N" and p.get("UI") == "N" and p.get("AC", "L") == "L"
    total = (p.get("C") == "H" and p.get("I") == "H") or (p.get("VC") == "H" and p.get("VI") == "H")
    expl = "active" if em_kev else ("poc" if (epss or 0) >= 0.1 else "none")
    return expl, bool(auto), bool(total), "derivado" if vet else "derivado_sem_cvss"


def decidir(expl: str, auto: bool, total: bool, missao: str) -> str:
    """Árvore de decisão SSVC do Radar (igual à v1)."""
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


def prioridade(decisao: str, kev: bool, epss: float | None, cvss: float | None) -> int:
    """Inteiro para ordenar: decisão, depois KEV, depois EPSS, depois CVSS."""
    return (DECISOES.index(decisao) * 10_000_000 + int(kev) * 1_000_000 + int((epss or 0) * 9_999) * 100
            + int((cvss or 0) * 9.9))


def produtos(r: dict) -> set[tuple[str, str]]:
    out = set()
    for cfg in r.get("configurations") or []:
        for no in cfg.get("nodes") or []:
            for cm in no.get("cpeMatch") or []:
                if cm.get("vulnerable"):
                    p = (cm.get("criteria") or "").split(":")
                    if len(p) > 4 and p[3] and p[4]:
                        out.add((p[3], p[4]))
    return out


def cwes(r: dict) -> list[str]:
    out = []
    for w in sorted(r.get("weaknesses") or [], key=lambda x: x.get("type") != "Primary"):
        for d in w.get("description") or []:
            v = d.get("value", "")
            if v.startswith("CWE-") and v not in out:
                out.append(v)
    return out


CODIGO_DEB = {"resolved": "c", "undetermined": "t"}


def codigo_debian(status: str, urgencia: str, versao: str, nodsa: str) -> str:
    if status == "resolved":
        return "n" if versao in ("", "0") else "c"
    if urgencia == "unimportant":
        return "n"
    if status == "undetermined":
        return "t"
    if nodsa or urgencia == "end-of-life":
        return "d"
    return "a"


def reconstruir(serve: Path, nvd_db: Path, fontes_db: Path, log=print) -> dict:
    t0 = time.monotonic()
    novo = serve.with_name(serve.name + ".novo")
    for p in novo.parent.glob(novo.name + "*"):
        p.unlink()
    con = sqlite3.connect(novo, autocommit=True)
    con.execute("PRAGMA journal_mode=OFF")
    con.execute("PRAGMA synchronous=OFF")
    con.execute("PRAGMA cache_size=-64000")
    con.executescript(ESQUEMA)
    nvd = banco.abrir(nvd_db, leitura=True)
    src = banco.abrir(fontes_db, leitura=True)
    kev = {n: (d, r) for n, d, r in src.execute("SELECT cve, adicionado, ransomware FROM kev")}
    epss = {n: (e, p) for n, e, p in src.execute("SELECT cve, nota, percentil FROM epss")}
    ids_produto: dict[tuple[str, str], int] = {}
    con.execute("BEGIN")
    n = 0
    lote_cve, lote_prod, lote_cwe, lote_fts, lote_blob = [], [], [], [], []

    def descarregar():
        con.executemany(f"INSERT INTO cve VALUES({','.join('?' * 22)})", lote_cve)
        con.executemany("INSERT OR IGNORE INTO cve_produto VALUES(?,?)", lote_prod)
        con.executemany("INSERT OR IGNORE INTO cve_cwe VALUES(?,?)", lote_cwe)
        con.executemany("INSERT INTO cve_fts(rowid, texto) VALUES(?,?)", lote_fts)
        con.executemany("INSERT INTO nvd_blob VALUES(?,?)", lote_blob)
        for x in (lote_cve, lote_prod, lote_cwe, lote_fts, lote_blob):
            x.clear()

    for num, pub, mod, status, blob in nvd.execute("SELECT cve, publicado, modificado, status, dados FROM nvd_cve"):
        r = json.loads(zstd.decompress(blob))
        m = r.get("metrics") or {}
        desc = next((d.get("value", "") for d in r.get("descriptions") or [] if d.get("lang") == "en"), "")
        nota = melhor_cvss(m)
        e = epss.get(num)
        k = kev.get(num)
        expl, auto, total, fonte = ssvc(m, k is not None, e[0] if e else None)
        dec = decidir(expl, auto, total, "media")
        prods = produtos(r)
        ws = cwes(r)
        lote_cve.append((
            num, pub[:10], mod[:10], status, desc,
            nota[0] if nota else None, nota[1] if nota else None, nota[2] if nota else None,
            nota[3] if nota else None, nota[4] if nota else None,
            e[0] if e else None, e[1] if e else None,
            int(k is not None), k[0] if k else None, int(bool(k) and k[1] == "Known"),
            expl, int(auto), int(total), fonte, dec,
            prioridade(dec, k is not None, e[0] if e else None, nota[0] if nota else None),
            ws[0] if ws else None,
        ))
        for p in prods:
            if p not in ids_produto:
                ids_produto[p] = len(ids_produto) + 1
            lote_prod.append((ids_produto[p], num))
        lote_cwe.extend((w, num) for w in ws)
        lote_fts.append((num, desc + " " + " ".join(f"{a} {b}".replace("_", " ") for a, b in prods)))
        lote_blob.append((num, blob))
        n += 1
        if len(lote_cve) >= 5000:
            descarregar()
            if n % 100_000 == 0:
                log(f"publicar: {n} CVEs")
    descarregar()
    con.executemany("INSERT INTO produto VALUES(?,?,?)", ((i, a, b) for (a, b), i in ids_produto.items()))
    linhas_deb = (
        (cve_, rel, pkg, codigo_debian(st, urg, ver, nodsa), ver)
        for cve_, rel, pkg, st, urg, ver, nodsa in src.execute("SELECT * FROM deb_estado")
    )
    con.executemany("INSERT OR IGNORE INTO correcao VALUES(?,?,?,?,?)", linhas_deb)
    with contextlib.suppress(sqlite3.OperationalError):  # Ubuntu ainda não coletado
        con.executemany(
            "INSERT OR IGNORE INTO correcao VALUES(?,?,?,?,?)",
            ((c, rel, pkg, {"k": "c"}.get(est, est), ver)
             for c, rel, pkg, est, ver, _ in src.execute("SELECT * FROM ubu_oval")),
        )
    con.execute("COMMIT")
    t_carga = time.monotonic() - t0
    con.executescript(INDICES)
    con.execute("INSERT INTO cve_fts(cve_fts) VALUES('optimize')")
    con.execute("ANALYZE")
    con.execute("INSERT INTO meta VALUES('coleta', '1'), ('esquema', '0')")
    livres = con.execute("PRAGMA freelist_count").fetchone()[0]
    con.close()
    novo.replace(serve)
    return {"cves": n, "produtos": len(ids_produto), "segundos_carga": round(t_carga, 1),
            "segundos_total": round(time.monotonic() - t0, 1), "serve_mb": round(serve.stat().st_size / 2**20, 1),
            "paginas_livres": livres}
