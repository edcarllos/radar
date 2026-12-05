"""Tempo e memória da publicação completa (montar + downloads), por etapa.

Uso (dentro de um container com a imagem da v2, limites do coletor e 1 CPU; ver docs/desempenho.md):
    python ferramentas/bench_publicar.py SAIDA_DIR SOURCES_DB STATE_DB DATA [--perfil]
SAIDA_DIR recebe serve.db e downloads/ (para conferir com ferramentas/conferir_publicacao.py).
Cada linha de log traz o tempo desde o início e o pico de memória do processo (ru_maxrss) até ali.
"""

import cProfile
import pstats
import resource
import shutil
import sys
import time
from pathlib import Path

from radar import downloads, publicar


def main(argv: list[str]) -> int:
    saida, fontes, estado, data = Path(argv[1]), Path(argv[2]), Path(argv[3]), argv[4]
    shutil.rmtree(saida, ignore_errors=True)
    saida.mkdir(parents=True)
    t0 = time.monotonic()

    def log(msg: str) -> None:
        pico = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024
        print(f"{time.monotonic() - t0:7.1f} s  pico {pico:5} MB  {msg[:160]}", flush=True)

    perfil = cProfile.Profile() if "--perfil" in argv else None
    if perfil:
        perfil.enable()
    r = publicar.montar(saida / "serve.db", fontes, estado, 0, log, data=data)
    log(f"montar: carga {r['segundos_carga']} s, total {r['segundos_total']} s, serve {r['serve_mb']} MB")
    downloads.gerar(saida / "serve.db", saida / "downloads")
    log("downloads")
    if perfil:
        perfil.disable()
        pstats.Stats(perfil).sort_stats("cumulative").print_stats(30)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
