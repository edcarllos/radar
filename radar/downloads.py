"""Arquivos completos gerados a cada publicação, ao lado do serve.db (`gen-N/downloads/`).

Só campos de resumo (nada do texto integral das fontes), mais o NOTICE com atribuição e licenças:
- cves.csv.gz      todos os CVEs: ID, publicação, status, CVSS, severidade, EPSS, KEV, ransomware, decisão
- kev-distros.csv  cada CVE do KEV × versão de sistema: estado (código da v1), versão ou KB, pacote
- itens.json       itens curados completos
- alertas.json     alertas nacionais: título, data, CVEs e link
"""

import csv
import gzip
import io
import json
import sqlite3
from pathlib import Path

from . import cve, distros

ARQUIVOS = ("cves.csv.gz", "kev-distros.csv", "itens.json", "alertas.json", "NOTICE.txt")

NOTICE = """Radar de Vulnerabilidades — arquivos completos
https://github.com/edcarllos/radar

Código sob licença MIT; textos e curadoria do Radar sob CC BY 4.0.
Decisão e prazos são sugestão do Radar (método SSVC), não norma.

Fontes e atribuição
- NVD (NIST): This product uses the NVD API but is not endorsed or certified by the NVD.
- CISA Known Exploited Vulnerabilities (KEV): CC0 1.0.
- EPSS: FIRST.org, https://www.first.org/epss — uso com atribuição.
- Debian Security Tracker e listas DSA/DLA: dados públicos do projeto Debian.
- Ubuntu OVAL, VEX, avisos USN e páginas por CVE: © Canonical Ltd.
- Red Hat Security Data (VEX): © Red Hat, Inc., CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/).
  O Radar resume os dados (RHEL comum, um estado por pacote).
- Microsoft Security Update Guide (CVRF): termos de uso da Microsoft.
- CTIR Gov (GSI) e CAIS/RNP: só título, data, CVEs citados e link; o conteúdo está na fonte.
"""


def gerar(serve_db: Path, pasta: Path) -> dict:
    pasta.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(f"file:{serve_db}?mode=ro", uri=True)
    tem = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    out = {}
    n = 0
    with gzip.open(pasta / "cves.csv.gz", "wt", encoding="utf-8", newline="", compresslevel=6) as f:
        w = csv.writer(f)
        w.writerow(["cve", "publicado", "status", "cvss", "cvss_versao", "severidade", "epss", "epss_percentil",
                    "kev", "kev_data", "ransomware", "decisao"])
        for r in con.execute("SELECT cve, publicado, status, cvss, cvss_versao, severidade, epss, epss_pct, kev, "
                             "kev_data, ransomware, decisao FROM cve ORDER BY cve"):
            w.writerow([cve.para_id(r[0]), r[1][:10], *r[2:]])
            n += 1
    out["cves"] = n
    if "cve_distro" in tem:
        n = 0
        buf = io.StringIO(newline="")
        w = csv.writer(buf)
        w.writerow(["cve", "kev_data", "versao_sistema", "estado", "versao_ou_kb", "pacote"])
        ordem = {rel: i for i, rel in enumerate(distros.VERSOES)}
        linhas = con.execute("SELECT d.cve, c.kev_data, d.rel, d.estado, d.versao, d.pacote FROM cve_distro d "
                             "JOIN cve c USING(cve) WHERE c.kev = 1").fetchall()
        linhas.sort(key=lambda r: (r[0], ordem.get(r[2], 99)))
        linhas.sort(key=lambda r: r[1] or "", reverse=True)  # mais recentes no KEV primeiro
        for r in linhas:
            w.writerow([cve.para_id(r[0]), r[1], r[2], r[3], r[4], r[5]])
            n += 1
        (pasta / "kev-distros.csv").write_text(buf.getvalue(), encoding="utf-8")
        out["kev_distros"] = n
    itens = [json.loads(r[0]) for r in con.execute("SELECT dados FROM item ORDER BY ordem")] if "item" in tem else []
    for i in itens:
        i.pop("revisao", None)
    (pasta / "itens.json").write_text(json.dumps({"itens": itens, "aviso": "Decisão e prazo: sugestão do Radar."},
                                                 ensure_ascii=False), encoding="utf-8")
    alertas = [{"url": r[0], "fonte": r[1], "data": r[2], "titulo": r[3], "cves": json.loads(r[4])}
               for r in con.execute("SELECT url, fonte, data, titulo, cves FROM alerta ORDER BY data DESC, url")
               ] if "alerta" in tem else []
    (pasta / "alertas.json").write_text(json.dumps({"alertas": alertas}, ensure_ascii=False), encoding="utf-8")
    (pasta / "NOTICE.txt").write_text(NOTICE, encoding="utf-8")
    out["itens"], out["alertas"] = len(itens), len(alertas)
    con.close()
    return out
