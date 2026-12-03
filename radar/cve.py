"""IDs de CVE como inteiros compactos: CVE-2024-3094 -> 2024 * 10^8 + 3094.

O número de sequência tem 4 dígitos com zeros à esquerda ou 5 a 7 dígitos sem zeros à esquerda,
então a conversão é reversível. Inteiro ocupa menos espaço e deixa os índices do SQLite menores.
"""

import re

RE_CVE = re.compile(r"^CVE-(\d{4})-(\d{4,7})$")
_BASE = 100_000_000


def para_int(cve_id: str) -> int:
    m = RE_CVE.match(cve_id)
    if not m:
        raise ValueError(f"ID de CVE inválido: {cve_id!r}")
    n = int(m[1]) * _BASE + int(m[2])
    if para_id(n) != cve_id:  # ex.: CVE-2024-01234 (zeros à esquerda com 5 dígitos)
        raise ValueError(f"ID de CVE fora do padrão: {cve_id!r}")
    return n


def para_id(n: int) -> str:
    ano, seq = divmod(n, _BASE)
    return f"CVE-{ano}-{seq:04d}"


def valido(cve_id: str) -> bool:
    try:
        para_int(cve_id)
    except ValueError:
        return False
    return True
