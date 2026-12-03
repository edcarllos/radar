"""Fase 0: tempo das consultas típicas do site no serve.db, abertas só para leitura.

Uso: python -m radar.bench /data/serve.db [repetições]
Roda num container com o limite da API (512 MB, 1 CPU). Mede a primeira execução (fria) e p50/p95.
"""

import json
import statistics
import sys
import time

from . import banco, cve

C = cve.para_int

CONSULTAS = {
    "hoje_kev_recentes": (
        "SELECT cve, kev_data FROM cve WHERE kev=1 ORDER BY kev_data DESC, cve DESC LIMIT 50", ()),
    "lista_prioridade": (
        "SELECT cve, prio FROM cve WHERE status != 'Rejected' ORDER BY prio DESC, cve DESC LIMIT 50", ()),
    "lista_epss": ("SELECT cve FROM cve WHERE epss IS NOT NULL ORDER BY epss DESC, cve DESC LIMIT 50", ()),
    "lista_cvss": ("SELECT cve FROM cve WHERE cvss IS NOT NULL ORDER BY cvss DESC, cve DESC LIMIT 50", ()),
    "lista_recentes": ("SELECT cve FROM cve ORDER BY publicado DESC, cve DESC LIMIT 50", ()),
    "pagina_profunda_cursor": (
        "SELECT cve, prio FROM cve WHERE (prio, cve) < (SELECT prio, cve FROM cve ORDER BY prio DESC, cve DESC "
        "LIMIT 1 OFFSET 20000) ORDER BY prio DESC, cve DESC LIMIT 50", ()),
    "busca_openssl": ("SELECT c.cve FROM cve_fts f JOIN cve c ON c.cve = f.rowid WHERE cve_fts MATCH ? "
                      "ORDER BY c.prio DESC LIMIT 50", ('"openssl"',)),
    "busca_frase_rce": ("SELECT c.cve FROM cve_fts f JOIN cve c ON c.cve = f.rowid WHERE cve_fts MATCH ? "
                        "ORDER BY c.prio DESC LIMIT 50", ('"remote code execution"',)),
    "busca_prefixo_moodl": ("SELECT c.cve FROM cve_fts f JOIN cve c ON c.cve = f.rowid WHERE cve_fts MATCH ? "
                            "ORDER BY c.prio DESC LIMIT 50", ('"moodl"*',)),
    "busca_mais_kev": ("SELECT c.cve FROM cve_fts f JOIN cve c ON c.cve = f.rowid WHERE cve_fts MATCH ? AND c.kev=1 "
                       "ORDER BY c.kev_data DESC LIMIT 50", ('"microsoft" "windows"',)),
    "busca_contagem_limitada": ("SELECT count(*) FROM (SELECT 1 FROM cve_fts WHERE cve_fts MATCH ? LIMIT 10001)",
                                ('"sql" "injection"',)),
    "produto_apache_httpd": (
        "SELECT c.cve FROM cve_produto cp JOIN cve c ON c.cve = cp.cve WHERE cp.produto = "
        "(SELECT id FROM produto WHERE fornecedor='apache' AND nome='http_server') "
        "ORDER BY c.publicado DESC LIMIT 50", ()),
    "produto_kernel_prio": (
        "SELECT c.cve FROM cve_produto cp JOIN cve c ON c.cve = cp.cve WHERE cp.produto = "
        "(SELECT id FROM produto WHERE fornecedor='linux' AND nome='linux_kernel') ORDER BY c.prio DESC LIMIT 50", ()),
    "cwe_79_recentes": ("SELECT c.cve FROM cve_cwe w JOIN cve c ON c.cve = w.cve WHERE w.cwe='CWE-79' "
                        "ORDER BY c.publicado DESC LIMIT 50", ()),
    "epss_acima_05": ("SELECT cve FROM cve WHERE epss >= 0.5 ORDER BY epss DESC, cve DESC LIMIT 50", ()),
    "cvss9_desde_2026": ("SELECT cve FROM cve WHERE cvss >= 9 AND publicado >= '2026-01-01' "
                         "ORDER BY publicado DESC, cve DESC LIMIT 50", ()),
    "contagem_cvss7_limitada": ("SELECT count(*) FROM (SELECT 1 FROM cve WHERE cvss >= 7 LIMIT 10001)", ()),
    "detalhe_cve": ("SELECT c.*, b.dados FROM cve c JOIN nvd_blob b USING(cve) WHERE c.cve = ?", (C("CVE-2024-3094"),)),
    "deb12_sem_correcao_prio": ("SELECT c.cve FROM correcao r JOIN cve c ON c.cve = r.cve WHERE r.release='deb12' "
                                "AND r.codigo='a' ORDER BY c.prio DESC LIMIT 50", ()),
    "kev_por_distro_u2404": ("SELECT c.cve, r.codigo, r.versao FROM cve c JOIN correcao r ON r.cve = c.cve "
                             "WHERE c.kev=1 AND r.release='u2404' ORDER BY c.kev_data DESC LIMIT 50", ()),
}


def main(argv: list[str]) -> int:
    caminho = argv[1]
    reps = int(argv[2]) if len(argv) > 2 else 20
    con = banco.abrir(caminho, leitura=True)
    con.execute("PRAGMA mmap_size=268435456")
    out = {}
    for nome, (sql, args) in CONSULTAS.items():
        tempos = []
        for _ in range(reps):
            t = time.perf_counter()
            con.execute(sql, args).fetchall()
            tempos.append((time.perf_counter() - t) * 1000)
        q = statistics.quantiles(tempos, n=20) if len(tempos) > 1 else tempos * 19
        out[nome] = {"fria_ms": round(tempos[0], 1), "p50_ms": round(statistics.median(tempos), 1),
                     "p95_ms": round(q[18], 1)}
        print(nome, json.dumps(out[nome]), flush=True)
    todas = [v["p95_ms"] for v in out.values()]
    print(json.dumps({"pior_p95_ms": max(todas), "pior_fria_ms": max(v["fria_ms"] for v in out.values())}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
