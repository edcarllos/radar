"""Despeja o resultado da lista de CVEs (total e ids das 3 primeiras páginas) para cada filtro de radar.bench.

Uso (no container da bancada, com a versão do código montada): python ferramentas/conferir_consultas.py serve.db
Rode com duas versões e compare as saídas com `diff`: precisam ser iguais (ver docs/desempenho.md).
"""

import json
import sys
from pathlib import Path

from radar import bench, config
from radar.web import app as webapp
from radar.web import consultas


def main(argv: list[str]) -> int:
    caminho = Path(argv[1])
    config.serve_atual = lambda: caminho
    db = webapp.Banco()
    db.conexao()
    for qs in bench.FILTROS:
        f, paginas = consultas.ler(qs), []
        d = {}
        for _ in range(3):
            d = webapp.lista(db, f, consultas.POR_PAGINA)
            paginas.append([x["id"] for x in d["itens"]])
            if not d["proxima"]:
                break
            f = consultas.ler("&".join(x for x in (qs, f"depois={d['proxima']}") if x))
        print(json.dumps({"filtro": qs, "total": d["total"], "total_mais": d["total_mais"], "paginas": paginas}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
