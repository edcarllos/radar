"""Monta o serve.db (o banco que o site lê) a partir dos dados das fontes.

Cada publicação monta uma geração nova e completa (`serve/gen-N/serve.db`) e troca o link `serve/atual`
de forma atômica. A geração publicada nunca é alterada: o site abre o banco como imutável, só leitura,
e quem está lendo nunca vê uma mistura de coletas. Na medição da fase 0, a montagem completa levou 85 s.
"""

import json
import os
import shutil
import sqlite3
import time
from compression import zstd
from datetime import date
from pathlib import Path

from . import banco, correcoes, downloads, estado, itens, relatorio
from .fontes import curadoria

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
CREATE TABLE produto(id INTEGER PRIMARY KEY, fornecedor TEXT NOT NULL, nome TEXT NOT NULL, n INTEGER NOT NULL DEFAULT 0,
  UNIQUE(fornecedor, nome));
CREATE TABLE cve_produto(produto INTEGER NOT NULL, cve INTEGER NOT NULL, PRIMARY KEY(produto, cve)) WITHOUT ROWID;
CREATE TABLE cve_cwe(cwe TEXT NOT NULL, publicado TEXT NOT NULL, cve INTEGER NOT NULL,
  PRIMARY KEY(cwe, publicado, cve)) WITHOUT ROWID;
CREATE TABLE kev(
  cve INTEGER PRIMARY KEY, fornecedor TEXT NOT NULL, produto TEXT NOT NULL, nome TEXT NOT NULL,
  descricao TEXT NOT NULL, adicionado TEXT NOT NULL, prazo TEXT NOT NULL, ransomware TEXT NOT NULL,
  acao TEXT NOT NULL, notas TEXT NOT NULL, cwes TEXT NOT NULL
);
CREATE TABLE nvd_blob(cve INTEGER PRIMARY KEY, dados BLOB NOT NULL);
CREATE VIRTUAL TABLE cve_fts USING fts5(
  texto, content='', contentless_delete=1, tokenize='unicode61 remove_diacritics 2', prefix='3'
);
CREATE TABLE evento(id INTEGER PRIMARY KEY, quando TEXT NOT NULL, fonte TEXT NOT NULL, tipo TEXT NOT NULL,
  cve INTEGER NOT NULL, detalhe TEXT NOT NULL);
CREATE TABLE fonte(nome TEXT PRIMARY KEY, ultima_tentativa TEXT, ultimo_ok TEXT, erro TEXT, info TEXT NOT NULL);
CREATE TABLE contagem(chave TEXT PRIMARY KEY, n INTEGER NOT NULL);
CREATE TABLE meta(chave TEXT PRIMARY KEY, valor TEXT NOT NULL);
"""

INDICES = """
CREATE INDEX cve_prio ON cve(prio DESC, cve DESC);
-- status e a outra coluna de faixa no fim: a contagem de "nota ≥ X desde Y" não busca a linha (59 → 7 ms)
CREATE INDEX cve_pub ON cve(publicado DESC, cve DESC, status, cvss);
CREATE INDEX cve_epss ON cve(epss DESC, cve DESC) WHERE epss IS NOT NULL;
CREATE INDEX cve_cvss ON cve(cvss DESC, cve DESC, status, publicado) WHERE cvss IS NOT NULL;
CREATE INDEX cve_kev ON cve(kev_data DESC, cve DESC) WHERE kev = 1;
-- filtros sem índice faziam a contagem varrer a tabela inteira (decisão rara: 148 ms; ransomware: 136 ms)
CREATE INDEX cve_decisao ON cve(decisao, prio DESC, cve DESC);
CREATE INDEX cve_ransomware ON cve(prio DESC, cve DESC) WHERE ransomware = 1;
CREATE INDEX cve_produto_cve ON cve_produto(cve);
CREATE INDEX evento_quando ON evento(quando DESC);
CREATE INDEX evento_cve ON evento(cve);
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


DIAS_EVENTOS = 90


def _atual(serve_dir: Path) -> str | None:
    try:
        return os.readlink(serve_dir / "atual")
    except OSError:
        return None


def _nova_geracao(serve_dir: Path) -> tuple[int, Path]:
    """Cria gen-N vazia. Antes, apaga tudo o que não é a geração no ar: a anterior e as sobras de uma
    publicação morta no meio (kill -9 durante a montagem deixa uma gen-N incompleta de ~1,4 GB)."""
    serve_dir.mkdir(parents=True, exist_ok=True)
    no_ar = _atual(serve_dir)
    for p in serve_dir.glob("gen-*"):
        if p.name != no_ar:
            shutil.rmtree(p, ignore_errors=True)
    for p in serve_dir.glob(".atual-*"):
        p.unlink(missing_ok=True)
    nums = [int(p.name[4:]) for p in serve_dir.glob("gen-*") if p.name[4:].isdigit()]
    n = max(nums, default=0) + 1
    pasta = serve_dir / f"gen-{n}"
    pasta.mkdir()
    return n, pasta


def _trocar_atual(serve_dir: Path, n: int) -> None:
    """Troca atômica do link "atual" para gen-N; ficam só ela e a que estava no ar antes."""
    anterior = _atual(serve_dir)
    tmp = serve_dir / f".atual-{n}"
    tmp.unlink(missing_ok=True)
    os.symlink(f"gen-{n}", tmp)
    os.replace(tmp, serve_dir / "atual")
    for p in serve_dir.glob("gen-*"):
        if p.name not in (f"gen-{n}", anterior):
            shutil.rmtree(p, ignore_errors=True)


def montar(destino: Path, fontes_db: Path, estado_db: Path | None, coleta: int, log=print,
           data: str | None = None) -> dict:
    """Monta um serve.db completo em `destino` a partir das fontes. Não mexe no que está publicado."""
    t0 = time.monotonic()
    con = sqlite3.connect(destino, autocommit=True)
    con.execute("PRAGMA journal_mode=OFF")
    con.execute("PRAGMA synchronous=OFF")
    con.execute("PRAGMA cache_size=-64000")
    con.executescript(ESQUEMA)
    src = banco.abrir(fontes_db, leitura=True)
    tem = {r[0] for r in src.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    kev = {n: (d, r) for n, d, r in src.execute("SELECT cve, adicionado, ransomware FROM kev")} if "kev" in tem else {}
    epss = {n: (e, p) for n, e, p in src.execute("SELECT cve, nota, percentil FROM epss")} if "epss" in tem else {}
    # missão dos CVEs sem item curado: o padrão de criticidade.json (a v1 não decidia CVE fora dos itens)
    missao = itens.missao_padrao(curadoria.ler(src, "criticidade.json", {}) if "curadoria" in tem else {})
    ids_produto: dict[tuple[str, str], int] = {}
    uso_produto: dict[int, int] = {}
    con.execute("BEGIN")
    n = 0
    lote_cve, lote_prod, lote_cwe, lote_fts, lote_blob = [], [], [], [], []

    def descarregar():
        con.executemany(f"INSERT INTO cve VALUES({','.join('?' * 22)})", lote_cve)
        con.executemany("INSERT OR IGNORE INTO cve_produto VALUES(?,?)", lote_prod)
        con.executemany("INSERT OR IGNORE INTO cve_cwe VALUES(?,?,?)", lote_cwe)
        con.executemany("INSERT INTO cve_fts(rowid, texto) VALUES(?,?)", lote_fts)
        con.executemany("INSERT INTO nvd_blob VALUES(?,?)", lote_blob)
        for x in (lote_cve, lote_prod, lote_cwe, lote_fts, lote_blob):
            x.clear()

    linhas = src.execute("SELECT cve, publicado, modificado, status, dados FROM nvd_cve") if "nvd_cve" in tem else []
    for num, pub, mod, status, blob in linhas:
        r = json.loads(zstd.decompress(blob))
        m = r.get("metrics") or {}
        desc = next((d.get("value", "") for d in r.get("descriptions") or [] if d.get("lang") == "en"), "")
        nota = melhor_cvss(m)
        e = epss.get(num)
        k = kev.get(num)
        expl, auto, total, fonte = ssvc(m, k is not None, e[0] if e else None)
        dec = decidir(expl, auto, total, missao)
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
            pid = ids_produto[p]
            uso_produto[pid] = uso_produto.get(pid, 0) + 1
            lote_prod.append((pid, num))
        lote_cwe.extend((w, pub[:10], num) for w in ws)
        lote_fts.append((num, desc + " " + " ".join(f"{a} {b}".replace("_", " ") for a, b in prods)))
        lote_blob.append((num, blob))
        n += 1
        if len(lote_cve) >= 5000:
            descarregar()
            if n % 100_000 == 0:
                log(f"publicar: {n} CVEs")
    descarregar()
    con.executemany("INSERT INTO produto VALUES(?,?,?,?)",
                    ((i, a, b, uso_produto.get(i, 0)) for (a, b), i in ids_produto.items()))
    if "kev" in tem:
        con.executemany(f"INSERT INTO kev VALUES({','.join('?' * 11)})", src.execute("SELECT * FROM kev"))
    por_distro = correcoes.montar(src, con)
    log(f"publicar: correção por distro em {len(por_distro)} versões")
    anterior = {}
    if estado_db and estado_db.exists():
        est = banco.abrir(estado_db, leitura=True)
        tem_est = est.execute("SELECT 1 FROM sqlite_master WHERE name='item_estado'").fetchone()
        anterior = estado.itens_anteriores(est) if tem_est else {}
        est.close()
    curados = itens.publicar(src, con, anterior, data or date.today().isoformat())
    log(f"publicar: {curados['itens']} itens curados, {curados['alertas']} alertas nacionais")
    if estado_db and estado_db.exists():
        est = banco.abrir(estado_db, leitura=True)
        con.executemany(
            "INSERT INTO evento VALUES(?,?,?,?,?,?)",
            est.execute("SELECT id, quando, fonte, tipo, cve, detalhe FROM evento WHERE quando >= "
                        f"strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-{DIAS_EVENTOS} days')"),
        )
        con.executemany("INSERT INTO fonte VALUES(?,?,?,?,?)",
                        est.execute("SELECT nome, ultima_tentativa, ultimo_ok, erro, info FROM fonte"))
    else:
        est = None
    hoje = date.fromisoformat(data) if data else date.today()
    relatorios_novos = relatorio.publicar(con, src, est, hoje)
    if est is not None:
        est.close()
    con.executemany("INSERT INTO contagem VALUES(?, ?)", [
        ("cves", n),
        ("kev", con.execute("SELECT count(*) FROM cve WHERE kev=1").fetchone()[0]),
        ("rejeitados", con.execute("SELECT count(*) FROM cve WHERE status='Rejected'").fetchone()[0]),
        ("produtos", len(ids_produto)),
        ("itens", curados["itens"]), ("alertas", curados["alertas"]),
        *((f"distro.{rel}", c["cves"]) for rel, c in por_distro.items()),
    ])
    agora = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    con.executemany("INSERT INTO meta VALUES(?, ?)", [
        ("coleta", str(coleta)), ("gerado_em", agora), ("esquema", "3"), ("missao_padrao", missao),
        ("epss_modelo", banco.ler_cursor(src, "epss.modelo") or "") if "cursor" in tem else ("epss_modelo", ""),
    ])
    con.execute("COMMIT")
    src.close()
    t_carga = time.monotonic() - t0
    con.executescript(INDICES + correcoes.INDICES)
    con.execute("INSERT INTO cve_fts(cve_fts) VALUES('optimize')")
    con.execute("ANALYZE")
    con.close()
    return {"cves": n, "produtos": len(ids_produto), "itens": curados["itens"], "itens_estado": curados["estado"],
            "relatorios_novos": relatorios_novos,
            "segundos_carga": round(t_carga, 1),
            "segundos_total": round(time.monotonic() - t0, 1), "serve_mb": round(destino.stat().st_size / 2**20, 1)}


def publicar(serve_dir: Path, fontes_db: Path, estado_db: Path | None, coleta: int, log=print) -> dict:
    """Monta uma geração nova e troca o link "atual" para ela. Se a montagem falhar, nada muda no ar."""
    n, pasta = _nova_geracao(serve_dir)
    try:
        r = montar(pasta / "serve.db", fontes_db, estado_db, coleta, log)
        r["downloads"] = downloads.gerar(pasta / "serve.db", pasta / "downloads")
    except BaseException:
        shutil.rmtree(pasta, ignore_errors=True)
        raise
    _trocar_atual(serve_dir, n)
    return {"geracao": n, **r}
