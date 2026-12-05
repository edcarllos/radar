"""Confere que duas publicações montadas das MESMAS fontes são iguais, tabela por tabela, e os downloads.

Uso: python3 ferramentas/conferir_publicacao.py PASTA_A PASTA_B
Cada pasta tem serve.db e downloads/. Só podem diferir meta.gerado_em e sqlite_stat1 (estatísticas do ANALYZE).
Sai com código 1 se houver qualquer outra diferença.
"""

import gzip
import hashlib
import sqlite3
import sys
from pathlib import Path

IGNORAR = {"sqlite_stat1", "sqlite_stat4"}


def _hash_tabela(con: sqlite3.Connection, tabela: str) -> tuple[int, str]:
    cols = [r[1] for r in con.execute(f'PRAGMA table_info("{tabela}")')]
    ordem = ", ".join(f'"{c}"' for c in cols)
    filtro = " WHERE chave != 'gerado_em'" if tabela == "meta" else ""
    h, n = hashlib.sha256(), 0
    for linha in con.execute(f'SELECT * FROM "{tabela}"{filtro} ORDER BY {ordem}'):
        h.update(repr(linha).encode())
        n += 1
    return n, h.hexdigest()[:16]


def _tabelas(con: sqlite3.Connection) -> set[str]:
    return {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")
            if r[0] not in IGNORAR and not r[0].startswith("sqlite_") and r[0] != "cve_fts"}


def _conteudo(arq: Path) -> str:
    dados = arq.read_bytes()
    if arq.suffix == ".gz":
        dados = gzip.decompress(dados)
    return hashlib.sha256(dados).hexdigest()[:16]


def main(argv: list[str]) -> int:
    a, b = Path(argv[1]), Path(argv[2])
    ca = sqlite3.connect(f"file:{a / 'serve.db'}?mode=ro&immutable=1", uri=True)
    cb = sqlite3.connect(f"file:{b / 'serve.db'}?mode=ro&immutable=1", uri=True)
    diferencas = 0
    ta, tb = _tabelas(ca), _tabelas(cb)
    for t in sorted(ta ^ tb):
        print(f"DIFERENTE tabela só em {'A' if t in ta else 'B'}: {t}")
        diferencas += 1
    for t in sorted(ta & tb):
        ha, hb = _hash_tabela(ca, t), _hash_tabela(cb, t)
        igual = ha == hb
        diferencas += not igual
        print(f"{'igual    ' if igual else 'DIFERENTE'} {t:22} {ha[0]:>9} linhas" + ("" if igual else f" vs {hb[0]}"))
    for arq in sorted((a / "downloads").iterdir()):
        outro = b / "downloads" / arq.name
        igual = outro.exists() and _conteudo(arq) == _conteudo(outro)
        diferencas += not igual
        print(f"{'igual    ' if igual else 'DIFERENTE'} downloads/{arq.name}")
    print("RESULTADO:", "idênticas" if not diferencas else f"{diferencas} diferença(s)")
    return 1 if diferencas else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
