"""Benchmark HTTP da API: URLs fixas, sem cache (sem If-None-Match), sequencial e depois concorrente.

Uso: python3 ferramentas/bench_http.py PORTA [repetições] [clientes] [segundos]
Roda fora do container da API (só biblioteca padrão). Compare duas versões sobre os mesmos dados, nunca contra a
produção (ver docs/desempenho.md). Na fase concorrente, cada cliente percorre as URLs em rodízio.
"""

import http.client
import json
import statistics
import sys
import threading
import time

URLS = [
    "/pt/", "/en/", "/pt/cves", "/pt/cves?ordem=recentes", "/pt/cves?ordem=epss", "/pt/cves?kev=1",
    "/pt/cves?q=openssl", "/pt/cves?q=remote+code+execution", "/pt/cves?q=sql+injection", "/pt/cves?cwe=CWE-79",
    "/pt/cves?produto=linux%3Alinux_kernel", "/pt/cves?distro=deb12&situacao=sem_correcao",
    "/pt/cves?cvss=9&desde=2026-01-01", "/pt/cves?decisao=agir_agora", "/pt/cves?ransomware=1",
    "/pt/cves?cwe=CWE-79&kev=1", "/pt/cves?decisao=agir_agora&distro=u2404", "/pt/cves?distro=u2404",
    "/pt/cve/CVE-2024-3094", "/pt/cve/CVE-2021-44228", "/pt/itens", "/pt/item/chromium-125350",
    "/pt/alertas", "/pt/exploradas", "/pt/exploradas?todos=1", "/pt/fontes", "/pt/relatorio",
    "/pt/feeds/itens.atom", "/pt/feeds/kev.atom", "/pt/feeds/alertas.atom",
    "/api/v1/cves", "/api/v1/cves?limite=200", "/api/v1/cve/CVE-2024-3094", "/api/v1/itens", "/api/v1/alertas",
    "/api/v1/estado",
]


def obter(con: http.client.HTTPConnection, url: str) -> tuple[float, int]:
    t = time.perf_counter()
    con.request("GET", url)
    r = con.getresponse()
    r.read()
    return (time.perf_counter() - t) * 1000, r.status


def p95(v: list[float]) -> float:
    return statistics.quantiles(v, n=20)[18] if len(v) > 1 else v[0]


def sequencial(porta: int, reps: int) -> dict:
    con = http.client.HTTPConnection("127.0.0.1", porta, timeout=30)
    for u in URLS:  # aquecimento, e confere que nenhuma URL redireciona ou falha
        if (st := obter(con, u)[1]) != 200:
            sys.exit(f"{u} respondeu {st}: corrija a lista antes de medir")
    res = {}
    for u in URLS:
        ts = [obter(con, u)[0] for _ in range(reps)]
        res[u] = {"p50": round(statistics.median(ts), 1), "p95": round(p95(ts), 1)}
        print(f"{u:48} p50 {res[u]['p50']:7.1f}  p95 {res[u]['p95']:7.1f}", flush=True)
    return res


def concorrente(porta: int, clientes: int, segundos: int) -> dict:
    tempos, erros, trava = [], {}, threading.Lock()
    lentas: dict[str, int] = {}
    fim = time.time() + segundos

    def cliente(i: int) -> None:
        con, k = http.client.HTTPConnection("127.0.0.1", porta, timeout=30), i
        while time.time() < fim:
            u = URLS[k % len(URLS)]
            k += 1
            try:
                t, st = obter(con, u)
            except (OSError, http.client.HTTPException) as e:
                t, st = 0.0, type(e).__name__
                con = http.client.HTTPConnection("127.0.0.1", porta, timeout=30)
            with trava:
                if st == 200:
                    tempos.append(t)
                    if t > 300:
                        lentas[u] = lentas.get(u, 0) + 1
                else:
                    erros[f"{st} {u}"] = erros.get(f"{st} {u}", 0) + 1

    threads = [threading.Thread(target=cliente, args=(i,)) for i in range(clientes)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return {"clientes": clientes, "segundos": segundos, "pedidos_200": len(tempos),
            "por_segundo": round(len(tempos) / segundos, 1), "p50": round(statistics.median(tempos), 1),
            "p95": round(p95(tempos), 1), "p99": round(statistics.quantiles(tempos, n=100)[98], 1),
            "erros": erros, "acima_de_300ms": dict(sorted(lentas.items(), key=lambda x: -x[1])[:5])}


def main(argv: list[str]) -> int:
    porta = int(argv[1])
    reps = int(argv[2]) if len(argv) > 2 else 15
    clientes = int(argv[3]) if len(argv) > 3 else 8
    segundos = int(argv[4]) if len(argv) > 4 else 30
    res = sequencial(porta, reps)
    print(json.dumps({"soma_p50_ms": round(sum(v["p50"] for v in res.values()), 1),
                      "concorrente": concorrente(porta, clientes, segundos)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
