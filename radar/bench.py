"""Tempo das consultas do site no serve.db, pelo mesmo caminho da API (lista com contagem, detalhe, itens).

Uso: python -m radar.bench /data/serve.db [repetições] [--planos]
Rode num container com o limite da API (512 MB, 1 CPU) e compare duas versões do código sobre o MESMO serve.db
(ver docs/desempenho.md). Mede a primeira execução (fria) e p50/p95 de cada consulta, e a soma dos p50.
`--planos` mostra o EXPLAIN QUERY PLAN da lista e da contagem de cada filtro.
"""

import json
import statistics
import sys
import time
from pathlib import Path

from . import config
from .web import app as webapp
from .web import consultas

# filtros típicos e os casos-limite do plano adaptativo (conjunto grande, conjunto minúsculo, conjunto + coluna)
FILTROS = [
    "", "ordem=recentes", "ordem=epss", "kev=1", "ransomware=1", "decisao=agir_agora", "decisao=acompanhar",
    "epss=0.5", "cvss=9&desde=2026-01-01", "desde=2026-11-01&ordem=recentes",
    "q=openssl", "q=remote+code+execution", "q=sql+injection", "q=windows&kev=1",
    "cwe=CWE-79", "cwe=CWE-79&ordem=recentes", "cwe=CWE-79&kev=1", "cwe=CWE-1333",
    "produto=linux%3Alinux_kernel", "produto=apache%3Ahttp_server",
    "distro=u2404", "distro=deb12&situacao=sem_correcao", "distro=u2404&decisao=agir_agora", "distro=ws2025",
    "distro=deb12&ordem=cvss&q=linux", "cwe=CWE-79&rejeitados=1",
    # um conjunto grande de cada tipo nas outras ordens (cada uma percorre o próprio índice)
    "ordem=recentes&q=remote+code+execution", "ordem=epss&q=sql+injection", "ordem=cvss&q=remote+code+execution",
    "ordem=recentes&produto=linux%3Alinux_kernel", "ordem=cvss&produto=linux%3Alinux_kernel",
    "cwe=CWE-79&ordem=cvss", "cwe=CWE-79&ordem=epss", "distro=u2404&ordem=recentes", "distro=u2404&ordem=cvss",
    "distro=u2404&ordem=epss", "ordem=kev&q=windows",
]


def _medir(f, reps: int) -> tuple[float, float, float]:
    tempos = []
    for _ in range(reps):
        t = time.perf_counter()
        f()
        tempos.append((time.perf_counter() - t) * 1000)
    q = statistics.quantiles(tempos, n=20)[18] if len(tempos) > 1 else tempos[0]
    return round(tempos[0], 1), round(statistics.median(tempos), 1), round(q, 1)


def main(argv: list[str]) -> int:
    caminho = Path(argv[1])
    reps = int(argv[2]) if len(argv) > 2 and argv[2].isdigit() else 15
    config.serve_atual = lambda: caminho  # o Banco da API abre este arquivo, só leitura e imutável
    db = webapp.Banco()
    db.conexao()
    def caso_lista(f):
        return lambda: webapp.lista(db, f, consultas.POR_PAGINA)

    casos = {f"lista?{qs}": caso_lista(consultas.ler(qs)) for qs in FILTROS}
    # página profunda: o cursor da 40ª página da lista por prioridade e de um filtro de conjunto
    for qs in ("", "cwe=CWE-79"):
        f = consultas.ler(qs)
        for _ in range(40):
            d = webapp.lista(db, f, consultas.POR_PAGINA)
            f = consultas.ler("&".join(x for x in (qs, f"depois={d['proxima']}") if x))
        casos[f"lista?{qs}&depois(40ª página)"] = caso_lista(f)
    casos["detalhe CVE-2024-3094"] = lambda: webapp.detalhe(db, "CVE-2024-3094")
    casos["detalhe CVE-2021-44228"] = lambda: webapp.detalhe(db, "CVE-2021-44228")
    casos["itens"] = lambda: webapp.lista_itens(db)
    casos["alertas"] = lambda: webapp.lista_alertas(db)
    casos["exploradas"] = lambda: webapp.exploradas(db, 1, None)
    out = {}
    for nome, f in casos.items():
        fria, p50, p95 = _medir(f, reps)
        out[nome] = {"fria_ms": fria, "p50_ms": p50, "p95_ms": p95}
        print(f"{nome:52} fria {fria:7.1f}  p50 {p50:7.1f}  p95 {p95:7.1f}", flush=True)
    if "--planos" in argv:
        con = db.conexao()
        for qs in FILTROS:
            f = consultas.ler(qs)
            print(f"## {qs}")
            planos = (("lista", lambda f=f: consultas.sql_lista(f, consultas.POR_PAGINA)),
                      ("varrendo", lambda f=f: consultas.sql_lista(f, consultas.POR_PAGINA, varrer=True)),
                      ("contagem", lambda f=f: consultas.sql_contagem(f)))
            for nome, gerar in planos:
                try:
                    sql, args = gerar()
                    plano = " | ".join(r[3] for r in con.execute("EXPLAIN QUERY PLAN " + sql, args))
                except Exception as e:  # noqa: BLE001 - versão antiga sem varrer ou índice ausente
                    plano = f"({type(e).__name__}: {e})"
                print(f"   {nome:8} {plano}")
    print(json.dumps({"soma_p50_ms": round(sum(v["p50_ms"] for v in out.values()), 1),
                      "pior_p95_ms": max(v["p95_ms"] for v in out.values())}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
